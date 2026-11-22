package core

// server.state_dir: what a nvelox notes so that the next one takes no
// datagram it took. Without it a restart goes by the clock alone: a copy
// passes once where it was signed after the time the new nvelox's clock
// showed at its start (the clock was set back before the restart, or the
// relay's runs ahead: TestReplayWindow_AfterRestartSignedPastTheNewStart).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/replaystate"
	"nvelox/proxy"
)

func stStateDir(t *testing.T) string {
	t.Helper()
	// For this user alone, and so is the directory above it: what the
	// testing package makes may be writable by the user's group, and a
	// state directory is refused below such a one.
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// stNotedIn returns what a notes' file with the content data holds for key
// (0: nothing), and how many notes it holds in all. A note is a key's ID
// and a time, and nothing else.
func stNotedIn(t *testing.T, data, key []byte) (noted uint64, notes int) {
	t.Helper()
	var f struct {
		Version int
		Notes   []struct {
			Key  string
			Time uint64
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != 1 {
		t.Fatalf("the notes' file: %v (version %d): %s", err, f.Version, data)
	}
	id := proxy.KeyIDOf(key)
	for _, n := range f.Notes {
		if n.Key == hex.EncodeToString(id[:]) {
			noted = n.Time
		}
	}
	return noted, len(f.Notes)
}

// stNoted is stNotedIn of the notes' file in dir (nothing when there is
// none).
func stNoted(t *testing.T, dir string, key []byte) (noted uint64, notes int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "proxy-replay.json"))
	if os.IsNotExist(err) {
		return 0, 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return stNotedIn(t, data, key)
}

func stStateConfig(dir, addr, be string, keys ...[]byte) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{StateDir: dir},
		Listeners: []config.Listener{{Name: "noted", Bind: addr, Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: keys, AcceptProxyReplayWindow: "required"}},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}
}

// A restart with the notes. The nvelox before took a datagram signed 20 s
// past the time the next one's clock shows at its start: its relay's clock
// runs ahead, or nvelox's own was set back before the restart. The copy
// passed once without the notes; with them it is refused, and so is what a
// relay signs at or before the noted time. A new key starts clean.
func TestReplayState_AfterRestart(t *testing.T) {
	stUDPEngines(t, udpTestReplayState_AfterRestart)
}

func udpTestReplayState_AfterRestart(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	dir := stStateDir(t)
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	dropped := func(e *Engine, reason string) func() uint64 {
		return e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": reason}).Get
	}
	forwarded := func(what, payload string) {
		t.Helper()
		if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != payload {
			t.Fatalf("%s: backend got %q (ok=%v), want %q", what, b, ok, payload)
		}
	}
	refused := func(what string, count func() uint64, n uint64) {
		t.Helper()
		if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
			t.Fatalf("%s was forwarded: %q", what, b)
		}
		waitFor(t, what+" counted", func() bool { return count() == n })
	}
	const client = "198.51.100.84:4000"

	first, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now().Add(20 * time.Second)
	ahead := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("taken before the restart"), ends, 3000, signed)
	stSend(t, relay, ahead)
	forwarded("a datagram signed 20 s ahead", "taken before the restart")
	replayed := dropped(first, udpDropReplayed)
	n := replayed()
	stSend(t, relay, ahead)
	refused("a copy, before the restart", replayed, n+1)
	stop()
	// A clean stop leaves the time as it is.
	if noted, notes := stNoted(t, dir, sigKeyA); noted != uint64(signed.Unix()) || notes != 1 {
		t.Fatalf("after a clean stop the file holds %d notes, and for the key the time %d; want one note with %d, when the newest datagram taken was signed", notes, noted, signed.Unix())
	}

	second, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	beforeStart := dropped(second, udpDropBeforeStart)
	n = beforeStart()
	stSend(t, relay, ahead)
	refused("after the restart, a copy of a datagram signed past the new start", beforeStart, n+1)
	// What a relay signs by a clock that is not past the noted time cannot
	// be told from such a copy.
	stSend(t, relay, signedUDPDatagramV2(t, sigKeyA, client, addr, []byte("signed by the clock"), ends, 3001))
	refused("a datagram signed before the noted time", beforeStart, n+2)
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("at the noted time"), ends, 3002, signed))
	refused("a datagram signed at the noted time", beforeStart, n+3)
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("past the noted time"), ends, 3003, signed.Add(time.Second)))
	forwarded("a datagram signed a second past the noted time", "past the noted time")
	stop()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != uint64(signed.Unix())+1 {
		t.Fatalf("after the second nvelox the file holds the time %d for the key, want %d", noted, signed.Unix()+1)
	}

	// A new key: the relays' datagrams are taken at once, and the old
	// key's are no relay's any more. Its note stays in the file.
	third, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyB), quick)
	stSend(t, relay, signedUDPDatagramV2(t, sigKeyB, client, addr, []byte("signed with the new key"), ends, 10))
	forwarded("a datagram signed with a new key, by the clock", "signed with the new key")
	badSignature := dropped(third, udpDropBadSignature)
	n = badSignature()
	stSend(t, relay, ahead)
	refused("the old key's copy, once the key is out", badSignature, n+1)
	stop()
	if noted, notes := stNoted(t, dir, sigKeyA); noted != uint64(signed.Unix())+1 || notes != 2 {
		t.Fatalf("with the key taken out, the file holds %d notes and the time %d for that key; want both keys' notes, the old one's time still %d", notes, noted, signed.Unix()+1)
	}
}

// A nvelox that is killed writes no last note. While it runs, its notes
// reach replayNoteAhead past the newest time it took: the next one refuses
// what was signed up to then, and takes what was signed after.
func TestReplayState_AKilledProcess(t *testing.T) {
	stUDPEngines(t, udpTestReplayState_AKilledProcess)
}

func udpTestReplayState_AKilledProcess(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	dir := stStateDir(t)
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	const client = "198.51.100.85:4000"

	_, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	relay, ends := stRelaySocket(t, addr)
	taken := time.Now()
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("taken"), ends, 4000, taken))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken" {
		t.Fatalf("the datagram: backend got %q (ok=%v)", b, ok)
	}
	// The running nvelox notes within replayNoteEvery, replayNoteAhead
	// past what it took.
	ahead := uint64(taken.Unix()) + replayNoteAhead
	waitFor(t, "the running nvelox to note the datagram it took", func() bool {
		noted, _ := stNoted(t, dir, sigKeyA)
		return noted == ahead
	})
	asKilled, err := os.ReadFile(filepath.Join(dir, "proxy-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != uint64(taken.Unix()) {
		t.Fatalf("a clean stop left the time %d, want %d, when the newest datagram taken was signed", noted, taken.Unix())
	}
	// Killed instead: the file is as the last write of the running
	// nvelox left it.
	if err := os.WriteFile(filepath.Join(dir, "proxy-replay.json"), asKilled, 0o600); err != nil {
		t.Fatal(err)
	}

	second := stStart(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	beforeStart := second.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	n := beforeStart()
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("within the note"), ends, 4001, taken.Add(3*time.Second)))
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("after a kill, a datagram signed 3 s past the newest one taken (the note reaches %d s past it) was forwarded: %q", replayNoteAhead, b)
	}
	waitFor(t, "it counted as signed_before_start", func() bool { return beforeStart() == n+1 })
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("past the note"), ends, 4002, time.Now().Add(8*time.Second)))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "past the note" {
		t.Fatalf("after a kill, a datagram signed past the note: backend got %q (ok=%v)", b, ok)
	}
}

// What stops a start: notes that cannot be read, a directory another
// nvelox holds, one that others can write, one that is not there. A start
// that was refused holds nothing.
func TestReplayState_RefusedStarts(t *testing.T) {
	be, _ := stUDPBackend(t, nil)
	start := func(dir, addr string) error {
		cfg := stStateConfig(dir, addr, be, sigKeyA)
		cfg.Version = "2"
		exp, err := ExpandListeners(cfg.Listeners)
		if err != nil {
			t.Fatal(err)
		}
		e := NewEngine(cfg)
		e.Listeners = exp
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- e.Start(ctx) }()
		select {
		case err := <-done:
			return err
		case <-e.Ready():
			cancel()
			<-done
			return nil
		case <-time.After(10 * time.Second):
			t.Fatal("the engine neither started nor failed")
			return nil
		}
	}
	damaged := stStateDir(t)
	if err := os.WriteFile(filepath.Join(damaged, "proxy-replay.json"), []byte("not the notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := start(damaged, stFreeUDPAddr(t)); err == nil || !strings.Contains(err.Error(), "server.state_dir") || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("notes that cannot be read: %v; want the start refused for server.state_dir", err)
	}
	if err := start(filepath.Join(damaged, "missing"), stFreeUDPAddr(t)); err == nil || !strings.Contains(err.Error(), "server.state_dir") {
		t.Errorf("a directory that is not there: %v; want the start refused", err)
	}
	open := stStateDir(t)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := start(open, stFreeUDPAddr(t)); err == nil || !strings.Contains(err.Error(), "others can write it") {
		t.Errorf("a directory others can write: %v; want the start refused", err)
	}
	// A directory a running nvelox holds; free again once it has stopped,
	// and after a start that failed for another reason (an address that
	// is not this machine's).
	held := stStateDir(t)
	_, stop := stStartStop(t, stStateConfig(held, stFreeUDPAddr(t), be, sigKeyA), nil)
	if err := start(held, stFreeUDPAddr(t)); err == nil || !strings.Contains(err.Error(), "another nvelox uses this directory") {
		t.Errorf("a directory another nvelox holds: %v; want the start refused", err)
	}
	other := stStateDir(t)
	if err := start(other, "192.0.2.123:9"); err == nil {
		t.Error("a start on an address that is not this machine's: no error")
	}
	if s, _, err := replaystate.Open(other); err != nil {
		t.Errorf("after a start that failed, its directory: %v; want it free", err)
	} else {
		s.Close()
	}
	stop()
	if err := start(held, stFreeUDPAddr(t)); err != nil {
		t.Errorf("the directory, once the nvelox that held it has stopped: %v", err)
	}
	// Where nothing is noted, nothing is opened.
	if err := start("", stFreeUDPAddr(t)); err != nil {
		t.Errorf("without server.state_dir: %v", err)
	}
}

// Started as root, nvelox binds its sockets, switches to server.user and
// serves only then (HoldServing, Serve): the directory is opened by Serve,
// as the user that serves, and a directory that cannot be used leaves
// nothing served.
func TestReplayState_OpenedBeforeServing(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	hold := func(dir, addr string) (*Engine, func()) {
		cfg := stStateConfig(dir, addr, be, sigKeyA)
		cfg.Version = "2"
		exp, err := ExpandListeners(cfg.Listeners)
		if err != nil {
			t.Fatal(err)
		}
		e := NewEngine(cfg)
		e.Listeners = exp
		e.udpNoReplyTimeout = 300 * time.Millisecond
		e.HoldServing()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- e.Start(ctx) }()
		select {
		case <-e.Ready():
		case err := <-done:
			t.Fatalf("the engine did not bind: %v", err)
		}
		return e, func() { cancel(); <-done }
	}
	dir := stStateDir(t)
	addr := stFreeUDPAddr(t)
	e, stop := hold(dir, addr)
	// Bound, not serving: the directory is not opened yet.
	if s, _, err := replaystate.Open(dir); err != nil {
		t.Fatalf("before Serve the directory is held: %v", err)
	} else {
		s.Close()
	}
	if err := e.Serve(); err != nil {
		t.Fatal(err)
	}
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now()
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.86:4000", addr, []byte("served"), ends, 5000, signed))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "served" {
		t.Fatalf("after Serve: backend got %q (ok=%v)", b, ok)
	}
	stop()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != uint64(signed.Unix()) {
		t.Fatalf("the nvelox that Serve let serve noted %d, want %d", noted, signed.Unix())
	}

	// A directory that cannot be taken (another nvelox holds it, which
	// shows only when it is opened): Serve fails, and nothing is served.
	other, _, err := replaystate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	addr = stFreeUDPAddr(t)
	e, stop = hold(dir, addr)
	defer stop()
	if err := e.Serve(); err == nil || !strings.Contains(err.Error(), "server.state_dir") || !strings.Contains(err.Error(), "another nvelox uses this directory") {
		t.Fatalf("Serve with a directory another nvelox holds: %v; want an error for server.state_dir", err)
	}
	relay, ends = stRelaySocket(t, addr)
	stSend(t, relay, signedUDPDatagramV2(t, sigKeyA, "198.51.100.86:4000", addr, []byte("not served"), ends, 5001))
	if b, ok := stWaitGot(got, 500*time.Millisecond); ok {
		t.Fatalf("Serve failed, and a datagram was forwarded: %q", b)
	}
}

// What can be said of the directory before it is taken is said before a
// port is bound, by a start that holds its serving back as by a check of
// the configuration (nvelox --check): a directory that is not there, notes
// that cannot be read.
func TestReplayState_LookedAtBeforeAPortIsBound(t *testing.T) {
	be, _ := stUDPBackend(t, nil)
	damaged := stStateDir(t)
	if err := os.WriteFile(filepath.Join(damaged, "proxy-replay.json"), []byte("not the notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	for what, dir := range map[string]string{"a directory that is not there": filepath.Join(damaged, "missing"), "notes that cannot be read": damaged} {
		addr := stFreeUDPAddr(t)
		cfg := stStateConfig(dir, addr, be, sigKeyA)
		cfg.Version = "2"
		if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "server.state_dir") {
			t.Errorf("a check of the configuration, %s: %v; want it refused for server.state_dir", what, err)
		}
		exp, err := ExpandListeners(cfg.Listeners)
		if err != nil {
			t.Fatal(err)
		}
		e := NewEngine(cfg)
		e.Listeners = exp
		e.HoldServing()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- e.Start(ctx) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "server.state_dir") {
				t.Errorf("a start that holds its serving back, %s: %v; want it refused for server.state_dir", what, err)
			}
		case <-e.Ready():
			t.Errorf("a start that holds its serving back, %s: it bound its ports", what)
			cancel()
			<-done
		}
		cancel()
		// No port was bound: the address is free.
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Errorf("%s: the listener's address is taken after the start that was refused: %v", what, err)
		} else {
			c.Close()
		}
	}
	good := stStateDir(t)
	cfg := stStateConfig(good, stFreeUDPAddr(t), be, sigKeyA)
	cfg.Version = "2"
	if err := Check(cfg); err != nil {
		t.Errorf("a check of the configuration, a directory that can be used: %v", err)
	}
	if entries, _ := os.ReadDir(good); len(entries) != 0 {
		t.Errorf("the check left %d entries in the directory: it takes nothing and writes nothing", len(entries))
	}
}

// A note belongs to its key, whichever listeners have the key: a listener
// that is renamed, or moved to another port, takes none of what the nvelox
// before took under the old name, and the file holds no name of the
// configuration. Listeners that share a key share its note: what one of
// them took, signed ahead of the clock, the others refuse after the
// restart as well.
func TestReplayState_ANoteBelongsToItsKey(t *testing.T) {
	stUDPEngines(t, udpTestReplayState_ANoteBelongsToItsKey)
}

func udpTestReplayState_ANoteBelongsToItsKey(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr, moved := stFreeUDPAddr(t), stFreeUDPAddr(t)
	dir := stStateDir(t)
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	relayed := func(name, bind string) config.Listener {
		return config.Listener{Name: name, Bind: bind, Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}
	}
	mk := func(listeners ...config.Listener) *config.Config {
		return &config.Config{Server: config.ServerConfig{StateDir: dir}, Listeners: listeners,
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}}}
	}
	const client = "198.51.100.88:4000"

	_, stop := stStartStop(t, mk(relayed("relayed-first", addr)), quick)
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now().Add(20 * time.Second)
	ahead := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("taken under the first name"), ends, 7000, signed)
	stSend(t, relay, ahead)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken under the first name" {
		t.Fatalf("the datagram signed 20 s ahead: backend got %q (ok=%v)", b, ok)
	}
	stop()
	data, err := os.ReadFile(filepath.Join(dir, "proxy-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	if noted, notes := stNotedIn(t, data, sigKeyA); noted != uint64(signed.Unix()) || notes != 1 {
		t.Fatalf("the file holds %d notes, for the key the time %d; want one, with %d", notes, noted, signed.Unix())
	}
	if bytes.Contains(data, []byte("relayed-first")) {
		t.Fatalf("the file holds the listener's name: %s", data)
	}

	// The listener under another name, and a second one with the same key
	// on another port.
	second, stop := stStartStop(t, mk(relayed("renamed", addr), relayed("another-port", moved)), quick)
	defer stop()
	beforeStart := second.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	n := beforeStart()
	refused := func(what string, to uint64) {
		t.Helper()
		if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
			t.Fatalf("%s was forwarded: %q", what, b)
		}
		waitFor(t, what+" counted as signed_before_start", func() bool { return beforeStart() == to })
	}
	stSend(t, relay, ahead)
	refused("after the listener was renamed, the copy of what it took under its first name", n+1)
	other, otherEnds := stRelaySocket(t, moved)
	stSend(t, other, signedUDPDatagramV2At(t, sigKeyA, client, moved, []byte("at the noted time, on the other port"), otherEnds, 7001, signed))
	refused("on another port, a datagram signed with the key at its noted time", n+2)
	// What sharing a note costs: the other listener's relays are refused
	// too, until the clock has passed what the first one's relay signed.
	stSend(t, other, signedUDPDatagramV2(t, sigKeyA, client, moved, []byte("signed by the clock, on the other port"), otherEnds, 7002))
	refused("on another port, a datagram signed by the clock, which is before the key's noted time", n+3)
}

// Every listener's trust notes for its keys, also the ones a reload
// brings; listeners that have the same key note in one place.
func TestReplayState_EveryListenerNotes(t *testing.T) {
	be, _ := stUDPBackend(t, nil)
	web, _ := stTCPEchoBackend(t)
	dir := stStateDir(t)
	udpAddr, httpAddr := stFreeUDPAddr(t), stFreeTCPAddr(t)
	mk := func(site string, keys ...[]byte) *config.Config {
		return &config.Config{Version: "2",
			Server: config.ServerConfig{StateDir: dir},
			Listeners: []config.Listener{
				{Name: "relayed-udp", Bind: udpAddr, Protocol: "udp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: keys},
				{Name: site, Bind: httpAddr, Protocol: "http", Backend: "web", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: keys},
			},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}, {Name: "web", Servers: []string{web}}},
		}
	}
	e := stStart(t, mk("site", sigKeyA), nil)
	inUse := func() map[proxy.KeyID]bool {
		e.reloadMu.Lock()
		n := e.notes
		e.reloadMu.Unlock()
		if n == nil {
			t.Fatal("server.state_dir is not open")
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		out := map[proxy.KeyID]bool{}
		for id, note := range n.m {
			if note.used {
				out[id] = true
			}
		}
		return out
	}
	if got := inUse(); len(got) != 1 || !got[proxy.KeyIDOf(sigKeyA)] {
		t.Fatalf("after the start %d keys are noted; want one, the key both listeners have", len(got))
	}
	// A reload that rotates the keys and replaces the site.
	if err := e.Reload(mk("site-2", sigKeyB, sigKeyA)); err != nil {
		t.Fatal(err)
	}
	if got := inUse(); len(got) != 2 || !got[proxy.KeyIDOf(sigKeyB)] {
		t.Fatalf("after a reload with a second key %d keys are noted; want two, the new one among them", len(got))
	}
	// What a trust notes reaches the table: the running udp listener's,
	// for the key the reload brought.
	var tr *proxy.Trust
	e.reloadMu.Lock()
	for _, l := range e.l4Running {
		if l.Name == "relayed-udp" {
			tr = l.proxyTrust.shared()
		}
	}
	n := e.notes
	e.reloadMu.Unlock()
	_, ends := stRelaySocket(t, udpAddr)
	now := time.Now()
	d := signedUDPDatagramV2At(t, sigKeyB, "198.51.100.87:4000", udpAddr, []byte("x"), ends, 6000, now)
	h, consumed, err := proxy.ParseDatagramStrict(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.VerifyFromAt(h, d[consumed:], true, ends, now); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	note := n.m[proxy.KeyIDOf(sigKeyB)]
	n.mu.Unlock()
	if note == nil || note.newest.Load() != uint64(now.Unix()) {
		t.Fatalf("the running udp listener took a datagram signed with the key the reload brought: its note is %v, want the time %d", note, now.Unix())
	}
}

// The table behind the file. A key has one note: a time the process before
// noted stays until this one takes a newer; a running process writes
// replayNoteAhead past what it took, a stop the times as they are; what
// the file holds already is not written again; and the notes of keys no
// listener has are kept, up to replayNotesUnused of them.
func TestReplayNotes(t *testing.T) {
	dir := stStateDir(t)
	keyC := []byte("signing-key-C-0123456789abcdef0123456789")
	idA, idB, idC := proxy.KeyIDOf(sigKeyA), proxy.KeyIDOf(sigKeyB), proxy.KeyIDOf(keyC)
	seed, _, err := replaystate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Save([]replaystate.Note{{Key: idA, Time: 1000}, {Key: idB, Time: 900}}); err != nil {
		t.Fatal(err)
	}
	seed.Close()

	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, c := n.of(idA), n.of(idC)
	if a.Floor != 1000 || c.Floor != 0 || a.Newest == nil || c.Newest == a.Newest {
		t.Fatalf("the notes of two keys: %+v and %+v; want the floor 1000 for the first, none for the second, and a place of its own for each", a, c)
	}
	// How long the relays that sign with a key are refused for its note:
	// until the clock has passed it.
	for at, want := range map[int64]time.Duration{990: 11 * time.Second, 1000: time.Second, 1001: 0, 5000: 0} {
		if got := n.refusedFor(time.Unix(at, 0), [][]byte{keyC, sigKeyA}); got != want {
			t.Errorf("the clock at %d, a note of 1000: the relays are refused for %v, want %v", at, got, want)
		}
	}
	if got := n.refusedFor(time.Unix(0, 0), [][]byte{keyC}); got != 0 {
		t.Errorf("a key without a note: its relays are refused for %v", got)
	}
	// Asked again (a second listener with the key, a reload), a key's
	// note is the same one.
	if again := n.of(idA); again.Newest != a.Newest || again.Floor != 1000 {
		t.Fatal("asked again, a key's note is another")
	}
	times := func(ahead uint64) (map[proxy.KeyID]uint64, bool) {
		notes, changed := n.notes(ahead)
		out := make(map[proxy.KeyID]uint64, len(notes))
		for _, note := range notes {
			out[note.Key] = note.Time
		}
		return out, changed
	}
	// Nothing taken yet: the file is as it should be.
	if got, changed := times(replayNoteAhead); changed || len(got) != 2 || got[idA] != 1000 || got[idB] != 900 {
		t.Fatalf("before anything is taken: %v (changed: %v); want the two notes of the process before, unchanged", got, changed)
	}
	a.Newest.Store(1010)
	c.Newest.Store(1007)
	got, changed := times(replayNoteAhead)
	if !changed || got[idA] != 1010+replayNoteAhead || got[idC] != 1007+replayNoteAhead || got[idB] != 900 {
		t.Fatalf("while running, after headers of 1010 and 1007: %v (changed: %v); want %d and %d, and the note of the key no listener has still 900", got, changed, 1010+replayNoteAhead, 1007+replayNoteAhead)
	}
	n.save(replayNoteAhead)
	if _, changed := times(replayNoteAhead); changed {
		t.Fatal("written, and nothing taken since: the notes count as changed")
	}
	// The file is written while the notes change, and left alone while
	// they do not.
	written, err := os.Stat(filepath.Join(dir, "proxy-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	n.save(replayNoteAhead)
	if again, err := os.Stat(filepath.Join(dir, "proxy-replay.json")); err != nil || !os.SameFile(written, again) {
		t.Fatalf("nothing taken since the last write, and the file was written again (%v)", err)
	}
	if got, changed := times(0); !changed || got[idA] != 1010 || got[idC] != 1007 {
		t.Fatalf("at a stop: %v (changed: %v); want the times as they are, 1010 and 1007", got, changed)
	}
	go n.run()
	n.close()
	if noted, notes := stNoted(t, dir, sigKeyA); noted != 1010 || notes != 3 {
		t.Fatalf("after the stop the file holds %d notes, the first key at %d; want 3 and 1010", notes, noted)
	}

	// A write that fails is counted, and leaves the notes as they were.
	if os.Geteuid() != 0 {
		n, err = openReplayNotes(dir)
		if err != nil {
			t.Fatal(err)
		}
		failures := 0
		n.failed = func() { failures++ }
		n.of(idA).Newest.Store(3000)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		n.save(replayNoteAhead)
		n.save(replayNoteAhead)
		os.Chmod(dir, 0o700)
		if failures != 2 {
			t.Errorf("two writes into a directory that cannot be written: %d counted", failures)
		}
		if noted, _ := stNoted(t, dir, sigKeyA); noted != 1010 {
			t.Errorf("after the writes that failed the file holds %d for the key, want 1010 still", noted)
		}
		go n.run()
		n.close()
	}

	// More notes of keys no listener has than are kept: the oldest go.
	seed, _, err = replaystate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	many := make([]replaystate.Note, replayNotesUnused+10)
	for i := range many {
		many[i] = replaystate.Note{Time: uint64(2000 + i)}
		many[i].Key[0], many[i].Key[1], many[i].Key[15] = byte(i), byte(i>>8), 0xff
	}
	if err := seed.Save(many); err != nil {
		t.Fatal(err)
	}
	seed.Close()
	n, err = openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	n.of(idA).Newest.Store(5000)
	notes, _ := n.notes(0)
	oldest := uint64(1 << 62)
	for _, note := range notes {
		if note.Key != idA {
			oldest = min(oldest, note.Time)
		}
	}
	if len(notes) != replayNotesUnused+1 || oldest != 2010 {
		t.Fatalf("%d notes kept, the oldest of the keys no listener has at %d; want %d and 2010 (the ten oldest gone)", len(notes), oldest, replayNotesUnused+1)
	}
	go n.run()
	n.close()
}
