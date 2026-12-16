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
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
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

// stNoteReaches waits until e takes the datagrams signed with key at
// signed: the notes' file in dir holds that time, and e goes by it (which
// it does once the write is through, a moment after the file shows it).
func stNoteReaches(t *testing.T, e *Engine, dir string, key []byte, signed time.Time) {
	t.Helper()
	waitFor(t, "the note to reach the time the datagram was signed at", func() bool {
		e.reloadMu.Lock()
		n := e.notes
		e.reloadMu.Unlock()
		if n == nil {
			return false
		}
		n.mu.Lock()
		note := n.m[proxy.KeyIDOf(key)]
		n.mu.Unlock()
		return note != nil && note.noted.Load() >= uint64(signed.Unix())
	})
	// What nvelox goes by is in the file.
	if noted, _ := stNoted(t, dir, key); noted < uint64(signed.Unix()) {
		t.Fatalf("nvelox takes datagrams signed at %d, and the file holds %d", signed.Unix(), noted)
	}
}

// stFirstRelayed sends d, the first datagram a relay signs with key for a
// listener of e since e started, signed at signed. nvelox does not go by
// its own clock until a relay's datagram was signed by it, so the note
// does not hold this one's time: it is refused, as signed past its note,
// and the helper waits until the notes hold its time. Sent again, d
// passes.
func stFirstRelayed(t *testing.T, e *Engine, dir string, relay *net.UDPConn, key, d []byte, signed time.Time) {
	t.Helper()
	pastNote := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropPastNote}).Get
	n := pastNote()
	stSend(t, relay, d)
	waitFor(t, "the first datagram a relay signs after a start to count as signed_past_note", func() bool { return pastNote() > n })
	stNoteReaches(t, e, dir, key, signed)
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
//
// A datagram signed past what the file holds is not taken before the file
// holds its time: the note is extended at once, and the datagram passes
// when it comes again.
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
	// The file holds replayNoteAhead past the clock: signed 20 s ahead,
	// the datagram waits for its note.
	pastNote := dropped(first, udpDropPastNote)
	n := pastNote()
	stSend(t, relay, ahead)
	refused("a datagram signed 20 s ahead, before the file holds its time", pastNote, n+1)
	stNoteReaches(t, first, dir, sigKeyA, signed)
	stSend(t, relay, ahead)
	forwarded("the datagram again, once the file holds its time", "taken before the restart")
	replayed := dropped(first, udpDropReplayed)
	n = replayed()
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
	// A second past the noted time is new; it is past what the file
	// holds, too, and waits for its note like the first.
	late := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("past the noted time"), ends, 3003, signed.Add(time.Second))
	pastNote = dropped(second, udpDropPastNote)
	n = pastNote()
	stSend(t, relay, late)
	refused("a datagram signed a second past the noted time, before the file holds its time", pastNote, n+1)
	stNoteReaches(t, second, dir, sigKeyA, signed.Add(time.Second))
	stSend(t, relay, late)
	forwarded("a datagram signed a second past the noted time", "past the noted time")
	stop()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != uint64(signed.Unix())+1 {
		t.Fatalf("after the second nvelox the file holds the time %d for the key, want %d", noted, signed.Unix()+1)
	}

	// A new key: the relays' datagrams are taken at once, and the old
	// key's are no relay's any more. Its note stays in the file.
	third, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyB), quick)
	byTheClock := time.Now()
	newKey := signedUDPDatagramV2At(t, sigKeyB, client, addr, []byte("signed with the new key"), ends, 10, byTheClock)
	stFirstRelayed(t, third, dir, relay, sigKeyB, newKey, byTheClock)
	stSend(t, relay, newKey)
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

// A nvelox that is killed writes no last note. So the file holds a key's
// note before nvelox takes a datagram signed with it: from the first
// datagram a relay signs on, replayNoteAhead past the clock, whether
// datagrams come or not. Killed right after it took one, it leaves a note
// that holds: the next nvelox refuses what was signed up to then, and
// takes what was signed after.
func TestReplayState_AKilledProcess(t *testing.T) {
	stUDPEngines(t, udpTestReplayState_AKilledProcess)
}

func udpTestReplayState_AKilledProcess(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	dir := stStateDir(t)
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	const client = "198.51.100.85:4000"

	running, stop := stStartStop(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	relay, ends := stRelaySocket(t, addr)
	began := time.Now()
	stFirstRelayed(t, running, dir, relay, sigKeyA, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("the first"), ends, 3999, began), began)
	// The note is there now, ahead of the clock, and stays ahead of it.
	if noted, notes := stNoted(t, dir, sigKeyA); notes != 1 || noted < uint64(time.Now().Unix())+2 {
		t.Fatalf("once a relay's datagram came the file holds %d notes, for the key the time %d; want one, ahead of the clock (%d)", notes, noted, time.Now().Unix())
	}
	taken := time.Now()
	first := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("taken"), ends, 4000, taken)
	stSend(t, relay, first)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken" {
		t.Fatalf("the datagram: backend got %q (ok=%v)", b, ok)
	}
	// Killed now: the file as it is at this moment.
	asKilled, err := os.ReadFile(filepath.Join(dir, "proxy-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	left, _ := stNotedIn(t, asKilled, sigKeyA)
	if left < uint64(taken.Unix()) {
		t.Fatalf("killed right after it took a datagram signed at %d, nvelox leaves the note %d: the copy passes after the restart", taken.Unix(), left)
	}
	stop()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != uint64(taken.Unix()) {
		t.Fatalf("a clean stop left the time %d, want %d, when the newest datagram taken was signed", noted, taken.Unix())
	}
	// Killed instead: the file is as the running nvelox left it.
	if err := os.WriteFile(filepath.Join(dir, "proxy-replay.json"), asKilled, 0o600); err != nil {
		t.Fatal(err)
	}

	second := stStart(t, stStateConfig(dir, addr, be, sigKeyA), quick)
	beforeStart := second.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	n := beforeStart()
	stSend(t, relay, first)
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("after a kill, the copy of the datagram the killed nvelox took was forwarded: %q", b)
	}
	waitFor(t, "the copy counted as signed_before_start", func() bool { return beforeStart() == n+1 })
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("within the note"), ends, 4001, time.Unix(int64(left), 0)))
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("after a kill, a datagram signed at the time the note reaches was forwarded: %q", b)
	}
	waitFor(t, "it counted as signed_before_start", func() bool { return beforeStart() == n+2 })
	// Past the note: new. It is this nvelox's first, and waits for its
	// own note.
	past := time.Unix(int64(left)+1, 0)
	pastNote := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("past the note"), ends, 4002, past)
	stFirstRelayed(t, second, dir, relay, sigKeyA, pastNote, past)
	stSend(t, relay, pastNote)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "past the note" {
		t.Fatalf("after a kill, a datagram signed past the note: backend got %q (ok=%v)", b, ok)
	}
}

// A start notes nothing by its own clock: nvelox does not go by it until
// a relay's datagram was signed by it. A clock that is ahead at a start so
// leaves no note for a time no relay signed at, which after a kill would
// refuse the relays until the clock had passed it. The first datagram a
// relay signs after a start waits for its note: it is refused once, and
// taken when it comes again; from then on the note is kept ahead of the
// clock, whether datagrams come or not.
func TestReplayState_AStartNotesNothingByItsClock(t *testing.T) {
	stUDPEngines(t, udpTestReplayState_AStartNotesNothingByItsClock)
}

func udpTestReplayState_AStartNotesNothingByItsClock(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	dir := stStateDir(t)
	e := stStart(t, stStateConfig(dir, addr, be, sigKeyA), func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
	// More than a turn of the writer, and no datagram.
	time.Sleep(replayNoteEvery + 300*time.Millisecond)
	if noted, notes := stNoted(t, dir, sigKeyA); notes != 0 {
		t.Fatalf("no datagram has come since the start, and the file holds %d notes, the key's at %d: nvelox noted by its own clock alone", notes, noted)
	}
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now()
	d := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.93:4000", addr, []byte("the first after the start"), ends, 9200, signed)
	pastNote := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropPastNote}).Get
	n := pastNote()
	stSend(t, relay, d)
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("the first datagram a relay signed after the start was forwarded at once: %q (no note held its time)", b)
	}
	waitFor(t, "it counted as signed_past_note", func() bool { return pastNote() == n+1 })
	stNoteReaches(t, e, dir, sigKeyA, signed)
	stSend(t, relay, d)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "the first after the start" {
		t.Fatalf("the datagram again, once the file holds its time: backend got %q (ok=%v)", b, ok)
	}
	// From here on the clock leads the note, datagrams or none.
	now, _ := stNoted(t, dir, sigKeyA)
	waitFor(t, "the note to go on with the clock", func() bool {
		later, _ := stNoted(t, dir, sigKeyA)
		return later >= now+2
	})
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
	served := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.86:4000", addr, []byte("served"), ends, 5000, signed)
	stFirstRelayed(t, e, dir, relay, sigKeyA, served, signed)
	stSend(t, relay, served)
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

	first, stop := stStartStop(t, mk(relayed("relayed-first", addr)), quick)
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now().Add(20 * time.Second)
	ahead := signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("taken under the first name"), ends, 7000, signed)
	stSend(t, relay, ahead) // waits for its note
	stNoteReaches(t, first, dir, sigKeyA, signed)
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

// Only the keys of listeners that take datagrams from relays are noted (a
// connection's header has no window to have lost). A key a reload brings
// is noted before a relay signs with it.
func TestReplayState_AKeyAReloadBrings(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	web, _ := stTCPEchoBackend(t)
	dir := stStateDir(t)
	udpAddr, httpAddr := stFreeUDPAddr(t), stFreeTCPAddr(t)
	keyC := []byte("signing-key-C-0123456789abcdef0123456789")
	mk := func(keys ...[]byte) *config.Config {
		return &config.Config{Version: "2",
			Server: config.ServerConfig{StateDir: dir},
			Listeners: []config.Listener{
				{Name: "relayed-udp", Bind: udpAddr, Protocol: "udp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: keys, AcceptProxyReplayWindow: "required"},
				{Name: "site", Bind: httpAddr, Protocol: "http", Backend: "web", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{keyC}},
			},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}, {Name: "web", Servers: []string{web}}},
		}
	}
	e := stStart(t, mk(sigKeyA), func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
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
		t.Fatalf("after the start %d keys are noted; want one, the udp listener's (the http listener takes no datagram)", len(got))
	}
	relay, ends := stRelaySocket(t, udpAddr)
	began := time.Now()
	first := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.87:4000", udpAddr, []byte("signed with the first key"), ends, 5999, began)
	stFirstRelayed(t, e, dir, relay, sigKeyA, first, began)
	// A reload that brings a second key.
	if err := e.Reload(mk(sigKeyB, sigKeyA)); err != nil {
		t.Fatal(err)
	}
	if got := inUse(); len(got) != 2 || !got[proxy.KeyIDOf(sigKeyB)] {
		t.Fatalf("after a reload with a second key %d keys are noted; want two, the new one among them", len(got))
	}
	// Its relays' first datagram waits for its note, like the first key's
	// did: a key goes by the clock only once its own relays signed by it.
	if noted, notes := stNoted(t, dir, sigKeyB); noted != 0 || notes != 1 {
		t.Fatalf("before a relay signed with the key the reload brought, the file holds %d notes, that key's at %d; want the first key's note alone", notes, noted)
	}
	now := time.Now()
	d := signedUDPDatagramV2At(t, sigKeyB, "198.51.100.87:4000", udpAddr, []byte("signed with the key the reload brought"), ends, 6000, now)
	stFirstRelayed(t, e, dir, relay, sigKeyB, d, now)
	stSend(t, relay, d)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "signed with the key the reload brought" {
		t.Fatalf("a datagram signed with the key the reload brought: backend got %q (ok=%v)", b, ok)
	}
	// The file holds a note for each key of the udp listener, and none
	// for the http listener's.
	if noted, notes := stNoted(t, dir, keyC); noted != 0 || notes != 2 {
		t.Fatalf("the file holds %d notes, and for the http listener's key the time %d; want the udp listener's two, and none for that key", notes, noted)
	}
}

// A disk that cannot be written costs no traffic: nvelox goes on taking
// its relays' datagrams, also the ones signed past the last notes it
// wrote, and counts the writes that fail. Once the notes can be written
// again, the file holds what was taken meanwhile.
func TestReplayState_WhenTheNotesCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whatever its mode")
	}
	stUDPEngines(t, udpTestReplayState_WhenTheNotesCannotBeWritten)
}

func udpTestReplayState_WhenTheNotesCannotBeWritten(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	dir := stStateDir(t)
	e := stStart(t, stStateConfig(dir, addr, be, sigKeyA), func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	relay, ends := stRelaySocket(t, addr)
	began := time.Now()
	first := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.89:4000", addr, []byte("the first"), ends, 7999, began)
	stFirstRelayed(t, e, dir, relay, sigKeyA, first, began)
	failures := e.Metrics.GetCounter("nvelox_state_dir_write_errors_total", nil).Get
	before := failures()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a write that failed to be counted", func() bool { return failures() > before })
	held, _ := stNoted(t, dir, sigKeyA)
	signed := time.Now().Add(20 * time.Second)
	if uint64(signed.Unix()) <= held {
		t.Fatalf("the file holds %d, which is not before %d: the datagram would not be past its note", held, signed.Unix())
	}
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.89:4000", addr, []byte("taken while the notes cannot be written"), ends, 8000, signed))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken while the notes cannot be written" {
		t.Fatalf("a datagram signed past the last notes, while they cannot be written: backend got %q (ok=%v); want it taken", b, ok)
	}
	if noted, _ := stNoted(t, dir, sigKeyA); noted != held {
		t.Fatalf("the directory cannot be written, and the file went from %d to %d", held, noted)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stNoteReaches(t, e, dir, sigKeyA, signed)
}

// The trusts that datagrams from relays are checked with, and so the keys
// that are noted: those of the udp listeners that run, and of every
// listener of an address that has had http3 set since the start. A reload
// neither starts nor stops HTTP/3 on an address: one that had it may
// still serve it when the configuration in force no longer says so, or
// makes its listener an http one.
func TestRelayTrusts(t *testing.T) {
	trusted := func(name, protocol, addr string, http3 bool) *ListenerConfig {
		return &ListenerConfig{Name: name, Protocol: protocol, Addr: addr, HTTP3: http3, rangeSize: 1,
			proxyTrust: newProxyTrust([]string{"127.0.0.0/8"}, [][]byte{sigKeyA}, true, time.Second)}
	}
	names := func(e *Engine, listeners []*ListenerConfig) string {
		var out []string
		for _, rt := range e.relayTrusts(listeners) {
			out = append(out, rt.name)
		}
		return strings.Join(out, ", ")
	}
	portA, portB := trusted("range-7300", "udp", "127.0.0.1:7300", false), trusted("range-7301", "udp", "127.0.0.1:7301", false)
	portA.rangeSize, portA.Port, portB.rangeSize, portB.Port = 2, 7300, 2, 7301
	portB.proxyTrust = portA.proxyTrust // the ports of a range share their trust
	start := []*ListenerConfig{
		trusted("udp", "udp", "127.0.0.1:5300", false),
		portA, portB,
		trusted("tcp", "tcp", "127.0.0.1:5301", false),
		trusted("http", "http", "127.0.0.1:8080", false),
		trusted("https without http3", "https", "127.0.0.1:8443", false),
		trusted("first site of an http3 address", "https", "127.0.0.1:9443", false),
		trusted("the site that has http3", "https", "127.0.0.1:9443", true),
		trusted("another http3 address", "https", "127.0.0.1:9444", true),
		{Name: "udp without relays", Protocol: "udp", Addr: "127.0.0.1:5302"},
	}
	e := NewEngine(&config.Config{})
	e.beginTrust(start)
	if got, want := names(e, start), "udp, range, first site of an http3 address, the site that has http3, another http3 address"; got != want {
		t.Fatalf("at the start, the listeners whose trusts note: %s; want %s", got, want)
	}
	// The udp listeners run with the trusts they started with. A reload
	// reads the configuration again: its udp listeners are others, with
	// trusts of their own that check no datagram. It takes http3 off one
	// address that had it, and makes the listener of the other an http
	// one; both addresses go on serving HTTP/3 until the restart.
	e.l4Running = map[string]*ListenerConfig{}
	for _, l := range start {
		if l.Protocol == "udp" || l.Protocol == "tcp" {
			e.l4Running[l4Key(l)] = l
		}
	}
	reloaded := []*ListenerConfig{
		trusted("udp", "udp", "127.0.0.1:5300", false),
		trusted("a udp listener the reload brings, which does not run", "udp", "127.0.0.1:5303", false),
		trusted("http", "http", "127.0.0.1:8080", false),
		trusted("https without http3", "https", "127.0.0.1:8443", false),
		trusted("first site of an http3 address", "https", "127.0.0.1:9443", false),
		trusted("the site that had http3", "https", "127.0.0.1:9443", false),
		trusted("the http3 address made an http one", "http", "127.0.0.1:9444", false),
	}
	e.beginTrust(reloaded)
	got := e.relayTrusts(reloaded)
	if names := names(e, reloaded); names != "range, udp, first site of an http3 address, the site that had http3, the http3 address made an http one" {
		t.Fatalf("after a reload that took http3 off its addresses, the listeners whose trusts note: %s; want the two udp listeners that run, and every listener of the two addresses that had http3", names)
	}
	for _, rt := range got {
		if rt.name == "udp" && rt.trust != start[0].proxyTrust.shared() {
			t.Fatal("after a reload, the trust that notes for the udp listener is the one the reload read, not the one that runs")
		}
	}
	// An engine that started without a udp listener has none that runs:
	// one that a reload names does not run either, and notes nothing.
	none := NewEngine(&config.Config{})
	none.beginTrust(nil)
	none.l4Running = map[string]*ListenerConfig{}
	if names := names(none, reloaded); strings.Contains(names, "udp") {
		t.Fatalf("an engine that started without a udp listener, after a reload that names two: the listeners whose trusts note: %q; want no udp listener among them", names)
	}
}

// An address that serves HTTP/3 through relays, and a reload that takes
// http3 from its sites: HTTP/3 goes on being served there until the
// restart, and its datagrams go on being held to the file and noted.
func TestReplayState_AnAddressThatHadHTTP3KeepsItsNotes(t *testing.T) {
	pki := newSTPKI(t, "notes-h3")
	web, _ := stTCPEchoBackend(t)
	dir := stStateDir(t)
	addr := stFreeTCPAddr(t)
	mk := func(http3 bool) *config.Config {
		return &config.Config{Version: "2", Server: config.ServerConfig{StateDir: dir, ShutdownTimeout: "1s"},
			Listeners: []config.Listener{{Name: "site", Bind: addr, Protocol: "https", HTTP3: http3, Backend: "web",
				TLS:             config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey},
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
			Backends: []config.Backend{{Name: "web", Servers: []string{web}}}}
	}
	e := stStart(t, mk(true), nil)
	// The trust the address checks its relays' datagrams with now.
	trust := func() *proxy.Trust {
		e.reloadMu.Lock()
		defer e.reloadMu.Unlock()
		return e.Listeners[0].proxyTrust.shared()
	}
	_, ends := stRelaySocket(t, stFreeUDPAddr(t))
	counter := uint64(0)
	ahead := func(seconds int) (time.Time, error) {
		counter++
		now := time.Now()
		signed := now.Add(time.Duration(seconds) * time.Second)
		d := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.90:4000", ends.Receiver.String(), []byte("x"), ends, counter, signed)
		h, consumed, err := proxy.ParseDatagramStrict(d)
		if err != nil {
			t.Fatal(err)
		}
		_, err = trust().VerifyFromAt(h, d[consumed:], true, ends, now)
		return signed, err
	}
	signed, err := ahead(10)
	if !errors.Is(err, proxy.ErrSignedPastNote) {
		t.Fatalf("http3 on, a datagram signed 10 s ahead: %v; want it to wait for its note", err)
	}
	stNoteReaches(t, e, dir, sigKeyA, signed)

	before := trust()
	if err := e.Reload(mk(false)); err != nil {
		t.Fatal(err)
	}
	if trust() == before {
		t.Fatal("the reload left the address its trust: the test shows nothing")
	}
	signed, err = ahead(20)
	if !errors.Is(err, proxy.ErrSignedPastNote) {
		t.Fatalf("http3 taken off by a reload, a datagram signed 20 s ahead, checked with the trust the address has now: %v; want it to wait for its note as before the reload", err)
	}
	stNoteReaches(t, e, dir, sigKeyA, signed)

	// A second reload that tries to change the bind address's protocol from
	// https to http is rejected before mutating state: the address keeps its
	// existing trust and its HTTP/3 notes intact.
	plain := mk(false)
	plain.Listeners[0].Protocol, plain.Listeners[0].TLS = "http", config.TLSConfig{}
	before = trust()
	if err := e.Reload(plain); err == nil {
		t.Fatal("reloading https -> http on an existing bind address must fail")
	}
	if trust() != before {
		t.Fatal("a rejected protocol-change reload must keep the existing trust unchanged")
	}
	signed, err = ahead(29)
	if !errors.Is(err, proxy.ErrSignedPastNote) {
		t.Fatalf("after rejected protocol-change reload, a datagram signed 29 s ahead: %v; want it to wait for its note still", err)
	}
	stNoteReaches(t, e, dir, sigKeyA, signed)
}

// A key that a reload takes out is a key no listener has: it is led by
// the clock no further and keeps what was noted for it; when a reload
// brings it back, its datagrams signed up to then are refused. However
// many keys the reloads of one nvelox rotate through, the keys in use
// are the ones its listeners have.
func TestReplayState_AKeyAReloadTakesOut(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	dir := stStateDir(t)
	addr := stFreeUDPAddr(t)
	keyOf := func(i int) []byte { return fmt.Appendf(nil, "signing-key-rotated-%02d-0123456789abcdef", i) }
	e := stStart(t, stStateConfig(dir, addr, be, sigKeyA), func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
	table := func() (inUse, all int, a *replayNote) {
		e.reloadMu.Lock()
		n := e.notes
		e.reloadMu.Unlock()
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, note := range n.m {
			if note.used {
				inUse++
			}
		}
		return inUse, len(n.m), n.m[proxy.KeyIDOf(sigKeyA)]
	}
	relay, ends := stRelaySocket(t, addr)
	taken := time.Now()
	with := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.91:4000", addr, []byte("taken with the first key"), ends, 9000, taken)
	stFirstRelayed(t, e, dir, relay, sigKeyA, with, taken)
	stSend(t, relay, with)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken with the first key" {
		t.Fatalf("the datagram: backend got %q (ok=%v)", b, ok)
	}
	// Twenty reloads, each with a new key in the place of the one before.
	for i := range 20 {
		if err := e.Reload(stStateConfig(dir, addr, be, keyOf(i))); err != nil {
			t.Fatal(err)
		}
		if inUse, _, _ := table(); inUse != 1 {
			t.Fatalf("after reload %d, which put one key in the place of another, %d keys are in use; want the one the listener has", i+1, inUse)
		}
	}
	inUse, all, a := table()
	if inUse != 1 || all != 21 || a == nil || a.used {
		t.Fatalf("after the reloads %d keys are in use of %d noted; want 1 of 21, and the first key not among those in use", inUse, all)
	}
	// The key that is out keeps a note that holds what was taken with it,
	// and the note stands still.
	held, _ := stNoted(t, dir, sigKeyA)
	if held < uint64(taken.Unix()) {
		t.Fatalf("the key that was taken out is noted at %d; a datagram signed at %d was taken with it", held, taken.Unix())
	}
	last := keyOf(19)
	signedLast := time.Now()
	stFirstRelayed(t, e, dir, relay, last, signedUDPDatagramV2At(t, last, "198.51.100.91:4000", addr, []byte("signed with the key in use"), ends, 9050, signedLast), signedLast)
	now, _ := stNoted(t, dir, last)
	waitFor(t, "the note of the key in use to go on with the clock", func() bool {
		later, _ := stNoted(t, dir, last)
		return later >= now+2
	})
	if still, _ := stNoted(t, dir, sigKeyA); still != held {
		t.Fatalf("no listener has the key, and its note went from %d to %d", held, still)
	}
	// It comes back: what was signed with it up to the newest datagram
	// taken with it is refused, from another relay socket too (which has
	// no window to say so). What a relay signs by the clock is taken: the
	// time the key was out, and the seconds its note was ahead when it
	// went, cost its relays nothing.
	if err := e.Reload(stStateConfig(dir, addr, be, sigKeyA)); err != nil {
		t.Fatal(err)
	}
	beforeStart := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	n := beforeStart()
	other, otherEnds := stRelaySocket(t, addr)
	stSend(t, other, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.91:4000", addr, []byte("signed when the key was in use before"), otherEnds, 9001, taken))
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("the key came back, and a datagram signed with it when it was in use before was forwarded: %q", b)
	}
	waitFor(t, "it counted as signed_before_start", func() bool { return beforeStart() == n+1 })
	// A second after the newest one taken with it: less than its note
	// was ahead when it went.
	after := taken.Add(time.Second)
	if uint64(after.Unix()) > held {
		t.Fatalf("the key's note (%d) is not ahead of the second after the datagram taken with it (%d): the test shows nothing", held, after.Unix())
	}
	stSend(t, other, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.91:4000", addr, []byte("signed a second after the newest one taken"), otherEnds, 9002, after))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "signed a second after the newest one taken" {
		t.Fatalf("the key came back, a datagram signed a second after the newest one taken with it, which is before what its note held when it went: backend got %q (ok=%v); want it taken", b, ok)
	}
	if beforeStart() != n+1 {
		t.Fatalf("the key came back, and %d datagrams of its relays counted as signed_before_start; want the one signed when it was in use before", beforeStart()-n)
	}
}

// A reload before nvelox serves (it has bound its ports and not yet
// switched its user): the udp listeners that run are the ones the start
// made, and they note, not the ones the reload read.
func TestReplayState_AReloadBeforeServing(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	dir := stStateDir(t)
	addr := stFreeUDPAddr(t)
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
	defer func() { cancel(); <-done }()
	again := stStateConfig(dir, addr, be, sigKeyA)
	again.Version = "2"
	if err := e.Reload(again); err != nil {
		t.Fatal(err)
	}
	if err := e.Serve(); err != nil {
		t.Fatal(err)
	}
	relay, ends := stRelaySocket(t, addr)
	signed := time.Now().Add(20 * time.Second)
	d := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.92:4000", addr, []byte("signed 20 s ahead"), ends, 9100, signed)
	pastNote := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropPastNote}).Get
	n := pastNote()
	stSend(t, relay, d)
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("after a reload before serving, a datagram signed 20 s ahead was forwarded at once: %q (the listener that runs has no notes)", b)
	}
	waitFor(t, "it counted as signed_past_note", func() bool { return pastNote() == n+1 })
	stNoteReaches(t, e, dir, sigKeyA, signed)
	stSend(t, relay, d)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "signed 20 s ahead" {
		t.Fatalf("the datagram again, once the file holds its time: backend got %q (ok=%v)", b, ok)
	}
}

// What the log says of a note that is ahead of the clock: at the start,
// and at a reload that brings the key back.
func TestReplayState_ANoteAheadIsSaid(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "error.log")
	if err := logging.Init("info", filepath.Join(t.TempDir(), "access.log"), logPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logging.Init("warning", "", "") })
	said := func() (lines []string) {
		data, _ := os.ReadFile(logPath)
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "its relays' datagrams are refused for the next") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	be, _ := stUDPBackend(t, nil)
	dir := stStateDir(t)
	addr := stFreeUDPAddr(t)
	seed, _, err := replaystate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ahead := uint64(time.Now().Unix()) + 300
	if err := seed.Save([]replaystate.Note{{Key: proxy.KeyIDOf(sigKeyA), Time: ahead}, {Key: proxy.KeyIDOf(sigKeyB), Time: ahead}}); err != nil {
		t.Fatal(err)
	}
	seed.Close()
	e := stStart(t, stStateConfig(dir, addr, be, sigKeyA), nil)
	lines := said()
	if len(lines) != 1 || !strings.Contains(lines[0], "listener noted") || !strings.Contains(lines[0], "[WARN]") {
		t.Fatalf("a start with a note 300 s ahead of the clock: the log says %q; want one warning that names the listener", lines)
	}
	// A reload that changes nothing says nothing again; one that brings
	// the second key, whose note is ahead too, says so.
	if err := e.Reload(stStateConfig(dir, addr, be, sigKeyA)); err != nil {
		t.Fatal(err)
	}
	if lines := said(); len(lines) != 1 {
		t.Fatalf("a reload that brought no key: the log says %q; want nothing more", lines[1:])
	}
	if err := e.Reload(stStateConfig(dir, addr, be, sigKeyA, sigKeyB)); err != nil {
		t.Fatal(err)
	}
	if lines := said(); len(lines) != 2 || !strings.Contains(lines[1], "listener noted") {
		t.Fatalf("a reload that brought a key whose note is 300 s ahead: the log says %q; want a second line for the listener", lines)
	}
}

// stNoteTime is a reading of both clocks: the system's at wall seconds,
// the process's own at since seconds.
func stNoteTime(wall, since int64) relayTime {
	return relayTime{wall: wall * int64(time.Second), since: since * int64(time.Second)}
}

// stNoteStore stands before the notes' file: its writes can be made to
// fail, and not to end.
type stNoteStore struct {
	replayNoteStore
	mu     sync.Mutex
	err    error
	hold   chan struct{}
	begun  chan struct{} // gets one value for each write that begins
	saves  atomic.Int64  // the writes that began
	closed atomic.Bool   // the directory was given up
}

func (s *stNoteStore) Close() error {
	s.closed.Store(true)
	return s.replayNoteStore.Close()
}

func (s *stNoteStore) fail(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

// block makes the writes wait until the channel it returns is closed.
func (s *stNoteStore) block() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = make(chan struct{})
	return s.hold
}

func (s *stNoteStore) Save(notes []replaystate.Note) error {
	s.mu.Lock()
	err, hold := s.err, s.hold
	s.hold = nil
	s.mu.Unlock()
	s.saves.Add(1)
	if s.begun != nil {
		s.begun <- struct{}{}
	}
	if hold != nil {
		<-hold
	}
	if err != nil {
		return err
	}
	return s.replayNoteStore.Save(notes)
}

// stFirstDatagram is, at the notes' table, the first datagram a relay
// signed since the start, at the time at: no note holds it, so it is not
// taken, and from the write it asks for on the notes are led by the clock.
func stFirstDatagram(t *testing.T, n *replayNotes, k proxy.KeyNote, at uint64) {
	t.Helper()
	if take := k.Past(at); take {
		t.Fatal("the first datagram a relay signed since the start, which no note holds: taken")
	}
	stKicked(n)
}

// stKicked reports whether the notes were asked to be written at once,
// and takes the asking away.
func stKicked(n *replayNotes) bool {
	select {
	case <-n.wake:
		return true
	default:
		return false
	}
}

// The table behind the file. A key has one note. While nvelox runs the
// file holds, for a key in use, replayNoteAhead past the clock, the newest
// time taken or the newest time asked for, whichever is latest, and never
// less than it held; for a key no listener has, what the process before
// noted. A stop writes the times as they are. What the file holds already
// is not written again.
func TestReplayNotes(t *testing.T) {
	dir := stStateDir(t)
	file := filepath.Join(dir, "proxy-replay.json")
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
	if a.Floor != 1000 || c.Floor != 0 || a.Newest == nil || c.Newest == a.Newest || a.Past == nil {
		t.Fatalf("the notes of two keys: %+v and %+v; want the floor 1000 for the first, none for the second, and a place of its own for each", a, c)
	}
	// What the file holds for a key is what its datagrams wait for.
	if a.Noted == nil || c.Noted == nil || a.Noted.Load() != 1000 || c.Noted.Load() != 0 {
		t.Fatalf("the times the file holds: %v and %v; want 1000 for the key the process before noted, none for the new one", a.Noted, c.Noted)
	}
	// A key that comes new has the notes written at once; one that is
	// asked for again (a second listener, a reload) is the same note.
	if !stKicked(n) {
		t.Fatal("a key the process did not have: the notes are not written before the next turn")
	}
	if again := n.of(idA); again.Newest != a.Newest || again.Noted != a.Noted || again.Floor != 1000 {
		t.Fatal("asked again, a key's note is another")
	}
	if stKicked(n) {
		t.Fatal("asked again for a key it has, the notes are written out of turn")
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

	at := func(s int64) relayTime { return stNoteTime(s, s-2000) }
	times := func(now relayTime, last bool) (map[proxy.KeyID]uint64, bool) {
		notes, changed := n.notes(now, last)
		out := make(map[proxy.KeyID]uint64, len(notes))
		for _, note := range notes {
			out[note.Key] = note.Time
		}
		return out, changed
	}
	// Nothing has come since the start: the clock alone notes nothing,
	// and the file is as the process before left it.
	got, changed := times(at(2000), false)
	if changed || len(got) != 2 || got[idA] != 1000 || got[idB] != 900 {
		t.Fatalf("the clock at 2000, before a relay's datagram came: %v (changed: %v); want the two notes of the process before, unchanged", got, changed)
	}
	// The first datagram a relay signs, by the clock, with one of the
	// keys: from then on that key is noted ahead of the clock, whether
	// datagrams come or not. A key goes by the clock only once its own
	// relays signed by it: the other key in use stays as it was.
	stFirstDatagram(t, n, c, 2000)
	got, changed = times(at(2000), false)
	if !changed || len(got) != 3 || got[idC] != 2000+replayNoteAhead || got[idA] != 1000 || got[idB] != 900 {
		t.Fatalf("the clock at 2000, once a relay's datagram came with one key: %v (changed: %v); want %d for that key, and the other two as they were", got, changed, 2000+replayNoteAhead)
	}
	// With the other key's first datagram, both are. The note of the key
	// no listener has stays.
	stFirstDatagram(t, n, a, 2000)
	got, changed = times(at(2000), false)
	if !changed || len(got) != 3 || got[idA] != 2000+replayNoteAhead || got[idC] != 2000+replayNoteAhead || got[idB] != 900 {
		t.Fatalf("the clock at 2000, once a relay's datagram came: %v (changed: %v); want %d for both keys in use, and 900 still for the other", got, changed, 2000+replayNoteAhead)
	}
	n.save(at(2000), false)
	if noted, notes := stNoted(t, dir, sigKeyA); noted != 2000+replayNoteAhead || notes != 3 {
		t.Fatalf("the file holds %d notes, the first key at %d; want 3 and %d", notes, noted, 2000+replayNoteAhead)
	}
	// Datagrams signed up to what the file holds are taken from now on.
	if a.Noted.Load() != 2000+replayNoteAhead || c.Noted.Load() != 2000+replayNoteAhead {
		t.Fatalf("once written, the times datagrams wait for: %d and %d, want %d", a.Noted.Load(), c.Noted.Load(), 2000+replayNoteAhead)
	}
	// The file is left alone while the notes do not change.
	written, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	half := at(2000)
	half.wall, half.since = half.wall+int64(time.Second/2), half.since+int64(time.Second/2)
	n.save(half, false)
	if again, err := os.Stat(file); err != nil || !os.SameFile(written, again) {
		t.Fatalf("half a second later the notes are the same, and the file was written again (%v)", err)
	}
	// A datagram taken ahead of the clock leads its key's note.
	a.Newest.Store(2003)
	n.save(at(2001), false)
	if a.Noted.Load() != 2003+replayNoteAhead || c.Noted.Load() != 2001+replayNoteAhead {
		t.Fatalf("a datagram of 2003 taken with the first key, the clock at 2001: the notes are %d and %d; want %d and %d", a.Noted.Load(), c.Noted.Load(), 2003+replayNoteAhead, 2001+replayNoteAhead)
	}
	// A datagram signed past its note is not taken; it has the note
	// written at once, to reach it.
	if take := a.Past(2030); take || !stKicked(n) {
		t.Fatalf("a datagram signed past its note: taken %v; want it refused, and the notes written at once", take)
	}
	// One signed earlier, refused after it, takes nothing back.
	if take := a.Past(2010); take {
		t.Fatal("a datagram signed past its note: taken")
	}
	stKicked(n)
	n.save(at(2001), false)
	if a.Noted.Load() != 2030+replayNoteAhead || c.Noted.Load() != 2001+replayNoteAhead {
		t.Fatalf("after datagrams of 2030 and 2010 were refused for the first key's note: the notes are %d and %d; want %d, and the other key's as it was", a.Noted.Load(), c.Noted.Load(), 2030+replayNoteAhead)
	}
	// The clock set back: a note does not go back while nvelox runs, as
	// datagrams signed up to it are taken.
	written, _ = os.Stat(file)
	n.save(stNoteTime(1500, 2), false)
	if again, err := os.Stat(file); err != nil || !os.SameFile(written, again) || a.Noted.Load() != 2030+replayNoteAhead || c.Noted.Load() != 2001+replayNoteAhead {
		t.Fatalf("the clock set back to 1500: the notes are %d and %d (%v); want them, and the file, as they were", a.Noted.Load(), c.Noted.Load(), err)
	}

	// The stop: the times as they are. A key nothing was taken with has
	// no note then.
	got, changed = times(at(2002), true)
	if !changed || len(got) != 2 || got[idA] != 2003 || got[idB] != 900 {
		t.Fatalf("at the stop: %v (changed: %v); want 2003 for the first key, 900 for the one no listener has, none for the third", got, changed)
	}
	go n.run()
	n.close()
	if noted, notes := stNoted(t, dir, sigKeyA); noted != 2003 || notes != 2 {
		t.Fatalf("after the stop the file holds %d notes, the first key at %d; want 2 and 2003", notes, noted)
	}
	// From the last write on, nothing signed past it is taken.
	if a.Noted.Load() != 2003 || c.Noted.Load() != 0 {
		t.Fatalf("after the last write, the times datagrams wait for: %d and %d; want 2003 and none", a.Noted.Load(), c.Noted.Load())
	}
	if take := a.Past(2004); take || stKicked(n) {
		t.Fatalf("after the last write, a datagram signed past it: taken %v; want it refused, and nothing written", take)
	}
}

// The clock the notes are kept ahead of is the system's, with one
// difference. Set forward, it is followed only as far as a relay's
// datagram, refused for its note, was signed: until then the notes go on
// at the pace of the process's own clock. A clock that jumps ahead by
// mistake, and is set right again, so leaves no note for a time no relay
// signed at (after a kill, such a note would refuse the relays until the
// clock had passed it). Set back, it is followed at once, and the notes
// stay where they are until it has passed them. And it counts for nothing
// before a relay's datagram was signed by it.
func TestReplayNotes_TheClockTheNotesGoBy(t *testing.T) {
	n, err := openReplayNotes(stStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	k := n.of(proxy.KeyIDOf(sigKeyA))
	step := 0
	noted := func(what string, wall, since int64, want uint64) {
		t.Helper()
		step++
		n.save(stNoteTime(wall, since), false)
		if got := k.Noted.Load(); got != want {
			t.Fatalf("step %d, %s (the system's clock at %d, the process's own at %d): the note is %d, want %d", step, what, wall, since, got, want)
		}
	}
	noted("before a relay's datagram came", 4990, 90, 0)
	noted("ten seconds on, still none", 5000, 100, 0)
	if take := k.Past(5000); take {
		t.Fatal("the first datagram a relay signed, which no note holds: taken")
	}
	noted("once the first datagram came", 5000, 100, 5000+replayNoteAhead)
	noted("three seconds later by both clocks", 5003, 103, 5003+replayNoteAhead)
	noted("the system's clock a day ahead, and no datagram signed by it", 5004+86400, 104, 5004+replayNoteAhead)
	noted("the clock set right again", 5006, 106, 5006+replayNoteAhead)
	noted("the clock set forward for good, before a relay has signed by it", 9000, 107, 5007+replayNoteAhead)
	if take := k.Past(9001); take {
		t.Fatal("a datagram signed by the new time, past the note: taken")
	}
	noted("once a relay's datagram was signed by the new time", 9000, 107, 9001+replayNoteAhead)
	noted("ten seconds later by both clocks", 9010, 117, 9010+replayNoteAhead)
	noted("the clock set back", 8000, 118, 9010+replayNoteAhead)
	noted("a second after the clock has passed the note's own time again", 9011, 1129, 9011+replayNoteAhead)
	// The clock 30 s ahead of the right time, and a relay that runs 6 s
	// ahead of the right time: its datagram is within the 30 s of a
	// signature, and past the note. The notes follow as far as it was
	// signed, a second and replayNoteAhead past it: not to the clock,
	// which would be 35 s past the right time.
	noted("the system's clock 30 s ahead, before a relay signed past the note", 9012+30, 1130, 9012+replayNoteAhead)
	if take := k.Past(9018); take {
		t.Fatal("a datagram signed 6 s ahead of the right time, past the note: taken")
	}
	noted("once a relay's datagram was signed 6 s ahead of the right time", 9012+30, 1130, 9018+1+replayNoteAhead)
	noted("the clock set right again", 9013, 1131, 9018+1+replayNoteAhead)
	go n.run()
	n.close()

	// It is followed as far as the datagram that asks was signed: not as
	// far as the newest time any datagram ever asked for, with any key.
	n, err = openReplayNotes(stStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	first, second := n.of(proxy.KeyIDOf(sigKeyA)), n.of(proxy.KeyIDOf(sigKeyB))
	stFirstDatagram(t, n, first, 5000)
	stFirstDatagram(t, n, second, 5000)
	n.save(stNoteTime(5000, 0), false)
	// With the first key, a relay 30 s ahead once asked for 5030.
	if take := first.Past(5030); take {
		t.Fatal("a datagram signed 30 s ahead, past its note: taken")
	}
	n.save(stNoteTime(5000, 0), false)
	if first.Noted.Load() != 5030+replayNoteAhead || second.Noted.Load() != 5000+replayNoteAhead {
		t.Fatalf("after a datagram of 5030 asked with the first key: the notes are %d and %d", first.Noted.Load(), second.Noted.Load())
	}
	// Ten seconds on the clock reads 35 s ahead of the right time, 5010,
	// and a relay 6 s ahead of the right time signs with the second key.
	n.save(stNoteTime(5010+35, 10), false)
	if second.Noted.Load() != 5010+replayNoteAhead {
		t.Fatalf("the clock 35 s ahead and no datagram signed by it: the second key's note is %d, want %d", second.Noted.Load(), 5010+replayNoteAhead)
	}
	// What a datagram once asked for, it asked for once: the first key's
	// note is where that datagram took it, and the clock ahead adds
	// nothing to it now.
	if first.Noted.Load() != 5030+replayNoteAhead {
		t.Fatalf("the clock 35 s ahead and no datagram signed by it: the first key's note went to %d, want %d still", first.Noted.Load(), 5030+replayNoteAhead)
	}
	if take := second.Past(5016); take {
		t.Fatal("a datagram signed 6 s ahead of the right time, past its note: taken")
	}
	n.save(stNoteTime(5010+35, 10), false)
	if second.Noted.Load() != 5016+1+replayNoteAhead {
		t.Fatalf("a datagram signed at 5016 asked with the second key: its note is %d; want %d, a second and %d past it (5030, which the first key's relay once asked for, is nothing to it)", second.Noted.Load(), 5016+1+replayNoteAhead, replayNoteAhead)
	}
	go n.run()
	n.close()
}

// While the notes cannot be written (a write fails, or does not end),
// nvelox goes on: a datagram signed past its note is taken all the same.
// Every such write is counted, once. When one goes through, the file holds
// what was taken meanwhile, and datagrams wait for their note again.
func TestReplayNotes_WhenTheyCannotBeWritten(t *testing.T) {
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := &stNoteStore{replayNoteStore: n.store}
	n.store = st
	n.stuck = 50 * time.Millisecond
	var failures atomic.Int64
	n.failed = func() { failures.Add(1) }
	a := n.of(proxy.KeyIDOf(sigKeyA))
	stKicked(n)
	stFirstDatagram(t, n, a, 2000)
	at := func(s int64) relayTime { return stNoteTime(s, s-2000) }
	held := func(what string, want uint64, failed int64) {
		t.Helper()
		noted, _ := stNoted(t, dir, sigKeyA)
		if noted != want || a.Noted.Load() != want || failures.Load() != failed {
			t.Fatalf("%s: the file holds %d, datagrams wait for %d, %d writes counted as failed; want %d, %d and %d", what, noted, a.Noted.Load(), failures.Load(), want, want, failed)
		}
	}
	n.save(at(2000), false)
	held("the first notes", 2000+replayNoteAhead, 0)

	// A write that fails.
	st.fail(errors.New("no space left on device"))
	a.Newest.Store(2004)
	n.save(at(2001), false)
	held("after a write that failed", 2000+replayNoteAhead, 1)
	if take := a.Past(2020); !take || stKicked(n) {
		t.Fatalf("while the notes cannot be written, a datagram signed past its note: taken %v; want it taken, and no write asked for (the next turn tries again)", take)
	}
	a.Newest.Store(2020) // as the trust notes what it took
	n.save(at(2002), false)
	held("after a second write that failed", 2000+replayNoteAhead, 2)
	// One that goes through: the file holds what was taken meanwhile, one
	// more write follows at once, and datagrams wait for their note again.
	st.fail(nil)
	n.save(at(2003), false)
	held("after a write that went through", 2020+replayNoteAhead, 2)
	if !stKicked(n) {
		t.Fatal("the first write that went through is not followed by one for what was taken during it")
	}
	if take := a.Past(2040); take || !stKicked(n) {
		t.Fatalf("the notes can be written again, a datagram signed past its note: taken %v; want it refused, and the notes written at once", take)
	}

	// A write that does not end counts as one that failed once it has
	// taken replayNoteStuck (lowered here). When it ends after all, the
	// file holds its notes, and nvelox goes on counting as unable to
	// write: only a write that goes through in time ends that.
	release := st.block()
	done := make(chan struct{})
	go func() { n.save(at(2004), false); close(done) }()
	waitFor(t, "the write that does not end to count as failed", func() bool { return failures.Load() == 3 })
	if take := a.Past(2050); !take {
		t.Fatal("while a write does not end, a datagram signed past its note is refused")
	}
	held("while the write does not end", 2020+replayNoteAhead, 3)
	close(release)
	<-done
	held("once it ended", 2040+replayNoteAhead, 3)
	if take := a.Past(2060); !take || stKicked(n) {
		t.Fatalf("a write that took too long has ended, a datagram signed past its note: taken %v; want it taken still, and no write asked for", take)
	}
	n.save(at(2050), false)
	held("after a write that went through in time", 2050+replayNoteAhead, 3)
	if !stKicked(n) {
		t.Fatal("the first write in time is not followed by one for what was taken during it")
	}
	if take := a.Past(2060); take || !stKicked(n) {
		t.Fatalf("a write went through in time, a datagram signed past its note: taken %v; want it refused, and the notes written at once", take)
	}
	// One that does not end, and then fails, is one write that failed.
	release = st.block()
	st.fail(errors.New("input/output error"))
	done = make(chan struct{})
	go func() { n.save(at(2051), false); close(done) }()
	waitFor(t, "the second write that does not end to count as failed", func() bool { return failures.Load() == 4 })
	close(release)
	<-done
	held("after a write that did not end and then failed", 2050+replayNoteAhead, 4)
	if take := a.Past(2070); !take {
		t.Fatal("after a write that failed, a datagram signed past its note is refused")
	}

	st.fail(nil)
	go n.run()
	n.close()
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 2020 {
		t.Fatalf("after the stop the file holds %d, want 2020, the newest time taken", noted)
	}
}

// A nvelox that starts with its clock ahead. Nothing is noted by that
// clock alone: killed, it leaves no note for a time no relay signed at,
// which would refuse the relays until the clock had passed it. When a
// relay's datagram comes, the notes begin at the time it was signed at,
// not at the clock.
func TestReplayNotes_AClockThatIsAheadAtAStart(t *testing.T) {
	id := proxy.KeyIDOf(sigKeyA)
	// The right time is 7000; the clock reads an hour ahead.
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := n.of(id)
	stKicked(n)
	for s := int64(0); s < 5; s++ {
		n.save(stNoteTime(7000+3600+s, s), false)
	}
	if noted, notes := stNoted(t, dir, sigKeyA); notes != 0 || k.Noted.Load() != 0 {
		t.Fatalf("five seconds after a start with the clock an hour ahead, and no datagram: the file holds %d notes, the key's at %d; want none (killed now, the next nvelox would refuse its relays for an hour)", notes, noted)
	}
	// The clock is set right, and a relay signs by the right time.
	n.save(stNoteTime(7006, 6), false)
	stFirstDatagram(t, n, k, 7006)
	n.save(stNoteTime(7006, 6), false)
	if k.Noted.Load() != 7006+replayNoteAhead {
		t.Fatalf("the clock set right, and a relay's first datagram signed at 7006: the note is %d, want %d", k.Noted.Load(), 7006+replayNoteAhead)
	}
	go n.run()
	n.close()

	// The clock 20 s ahead, which is within what a signature may be off,
	// and a relay that signs by the right time, 8000: the notes begin a
	// second past what the relay signed, not at the clock.
	n, err = openReplayNotes(stStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	k = n.of(id)
	stKicked(n)
	n.save(stNoteTime(8020, 0), false)
	stFirstDatagram(t, n, k, 8000)
	n.save(stNoteTime(8020, 0), false)
	if k.Noted.Load() != 8000+1+replayNoteAhead {
		t.Fatalf("the clock 20 s ahead at the start, a relay's first datagram signed at 8000: the note is %d; want %d, a second and %d past the datagram's time, not %d past the clock", k.Noted.Load(), 8000+1+replayNoteAhead, replayNoteAhead, replayNoteAhead)
	}
	go n.run()
	n.close()

	// The clock an hour ahead, and one datagram signed by it with one
	// key: by whoever holds that key, or by a relay that goes by the same
	// wrong clock. That key's notes begin there. Another key's do not:
	// none of its relays signed by that time, and killed after the clock
	// was set right, nvelox would leave a note that refuses them for an
	// hour.
	dir = stStateDir(t)
	n, err = openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	one, other := n.of(id), n.of(proxy.KeyIDOf(sigKeyB))
	stKicked(n)
	n.save(stNoteTime(9000+3600, 0), false)
	stFirstDatagram(t, n, one, 9000+3600+20)
	for s := int64(0); s < 5; s++ {
		n.save(stNoteTime(9000+3600+s, s), false)
	}
	if one.Noted.Load() != 9000+3600+20+replayNoteAhead {
		t.Fatalf("the clock an hour ahead, a datagram signed 20 s past it with the first key: that key's note is %d, want %d", one.Noted.Load(), 9000+3600+20+replayNoteAhead)
	}
	if noted, notes := stNoted(t, dir, sigKeyB); notes != 1 || noted != 0 || other.Noted.Load() != 0 {
		t.Fatalf("the clock an hour ahead, and a datagram signed by it with the first key alone: the file holds %d notes, the second key's at %d; want the first key's note alone (no relay of the second key signed by that time)", notes, noted)
	}
	go n.run()
	n.close()
}

// At the stop, what nvelox goes by goes down to the newest times taken
// before the file does: a datagram that still came while the last notes
// are being written is taken only where those notes hold it.
func TestReplayNotes_TheLastWrite(t *testing.T) {
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := &stNoteStore{replayNoteStore: n.store}
	n.store = st
	a := n.of(proxy.KeyIDOf(sigKeyA))
	stFirstDatagram(t, n, a, 2000)
	n.save(stNoteTime(2000, 0), false)
	a.Newest.Store(2002)
	if a.Noted.Load() != 2000+replayNoteAhead {
		t.Fatalf("the first notes: datagrams wait for %d, want %d", a.Noted.Load(), 2000+replayNoteAhead)
	}
	st.begun = make(chan struct{}, 16)
	release := st.block()
	closed := make(chan struct{})
	close(n.done) // no writer runs: close waits for none
	go func() { n.close(); close(closed) }()
	<-st.begun
	// The last write is going on: the file still holds 2005.
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 2000+replayNoteAhead {
		t.Fatalf("while the last write is going on the file holds %d, want %d still", noted, 2000+replayNoteAhead)
	}
	if got := a.Noted.Load(); got != 2002 {
		t.Fatalf("while the last write is going on, datagrams wait for %d; want 2002, the newest time taken, which is what that write holds", got)
	}
	if take := a.Past(2003); take {
		t.Fatal("while the last write is going on, a datagram signed past it is taken")
	}
	close(release)
	<-closed
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 2002 {
		t.Fatalf("after the stop the file holds %d, want 2002", noted)
	}
}

// A disk that is slow, and not dead: a write of the notes takes longer
// than replayNoteStuck and goes through. The notes it holds were worked
// out when it began, and by its end the clock is past them. If nvelox
// counted as able to write then, it would refuse every datagram signed by
// the clock until the next write, as slow, was counted out in its turn: a
// fifth to a third of all relayed traffic for as long as the disk is that
// slow. It goes on counting as unable, and takes them.
func TestReplayNotes_AWriteThatTookTooLong(t *testing.T) {
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := &stNoteStore{replayNoteStore: n.store}
	n.store = st
	n.stuck = 50 * time.Millisecond
	var failures atomic.Int64
	n.failed = func() { failures.Add(1) }
	a := n.of(proxy.KeyIDOf(sigKeyA))
	stKicked(n)
	stFirstDatagram(t, n, a, 6999)
	n.save(stNoteTime(6999, 0), false)
	if a.Noted.Load() != 6999+replayNoteAhead {
		t.Fatalf("the first notes: datagrams wait for %d", a.Noted.Load())
	}
	// The write that begins at 7000 takes until the clock reads 7006.
	release := st.block()
	done := make(chan struct{})
	go func() { n.save(stNoteTime(7000, 1), false); close(done) }()
	waitFor(t, "the slow write to count as one that cannot be made", func() bool { return failures.Load() == 1 })
	if take := a.Past(7003 + replayNoteAhead); !take {
		t.Fatal("while the slow write goes on, a datagram signed past its note is refused")
	}
	close(release)
	<-done
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 7000+replayNoteAhead || a.Noted.Load() != 7000+replayNoteAhead {
		t.Fatalf("the slow write went through: the file holds %d and datagrams wait for %d; want %d, the notes as they were when it began", noted, a.Noted.Load(), 7000+replayNoteAhead)
	}
	// The clock reads 7006: a datagram signed by it is past the note.
	if take := a.Past(7006); !take || stKicked(n) {
		t.Fatalf("after a write that took too long, a datagram signed by the clock, which is past the note by now: taken %v; want it taken (nvelox does not count as able to write for such a write), and no write asked for", take)
	}
	if failures.Load() != 1 {
		t.Fatalf("one slow write: %d counted as failed, want 1", failures.Load())
	}
	// A write in time: the notes lead the clock again, and datagrams
	// wait for them.
	n.save(stNoteTime(7006, 7), false)
	if a.Noted.Load() != 7006+replayNoteAhead || failures.Load() != 1 {
		t.Fatalf("after a write in time: datagrams wait for %d, %d writes counted as failed; want %d and 1", a.Noted.Load(), failures.Load(), 7006+replayNoteAhead)
	}
	if take := a.Past(7007 + replayNoteAhead); take {
		t.Fatal("after a write in time, a datagram signed past its note is taken")
	}
	go n.run()
	n.close()
}

// A stop comes before another write: with a write asked for and the stop
// both there, the writer stops.
func TestReplayNotes_AStopComesBeforeAnotherWrite(t *testing.T) {
	n, err := openReplayNotes(stStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	st := &stNoteStore{replayNoteStore: n.store}
	n.store = st
	a := n.of(proxy.KeyIDOf(sigKeyA))
	n.save(relayNow(), false)
	began := st.saves.Load()
	close(n.stop)
	for i := range 200 {
		// Something to write, and a write asked for.
		a.Newest.Store(uint64(time.Now().Unix()) + 100 + uint64(i))
		n.kick()
		n.done = make(chan struct{})
		n.run()
	}
	if got := st.saves.Load() - began; got != 0 {
		t.Fatalf("stopped, with a write asked for, 200 times: the writer began %d writes; want none", got)
	}
	st.Close()
}

// A stop does not wait for a write that does not end: not for the one the
// writer is in, and not for its own last one. The directory is given up
// once that write has ended.
func TestReplayNotes_AStopDoesNotWaitForAWriteThatDoesNotEnd(t *testing.T) {
	for _, during := range []string{"the writer's", "the last"} {
		dir := stStateDir(t)
		n, err := openReplayNotes(dir)
		if err != nil {
			t.Fatal(err)
		}
		st := &stNoteStore{replayNoteStore: n.store, begun: make(chan struct{}, 16)}
		n.store = st
		n.stuck = 100 * time.Millisecond
		a := n.of(proxy.KeyIDOf(sigKeyA))
		stKicked(n)
		stFirstDatagram(t, n, a, 2000)
		n.save(stNoteTime(2000, 0), false)
		<-st.begun
		a.Newest.Store(2003)
		release := st.block()
		go n.run()
		if during == "the writer's" {
			n.kick()
			<-st.begun // the writer is in a write, which does not end
		}
		stopped := make(chan struct{})
		go func() { n.close(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatalf("%s write does not end, and the stop waits for it", during)
		}
		if st.closed.Load() {
			t.Fatalf("%s write has not ended, and the directory was given up under it", during)
		}
		if take := a.Past(1 << 40); take {
			t.Fatalf("stopped while %s write does not end: a datagram signed past its note is taken", during)
		}
		close(release)
		waitFor(t, "the directory to be given up once the write has ended", st.closed.Load)
	}
}

// A key that a reload takes out, at the notes' table: it is led by the
// clock no further and keeps its note; when a reload brings it back it
// comes with the newest time taken with it, up to which its datagrams are
// refused; and a key that was taken for out while a listener has it after
// all is in use again with the first datagram that asks for its note.
func TestReplayNotes_AKeyTakenOut(t *testing.T) {
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	keyC := []byte("signing-key-C-0123456789abcdef0123456789")
	idA, idC := proxy.KeyIDOf(sigKeyA), proxy.KeyIDOf(keyC)
	a, c := n.of(idA), n.of(idC)
	// The keys that came into use, told once.
	if fresh := n.keep(map[proxy.KeyID]bool{idA: true, idC: true}); len(fresh) != 2 || !fresh[idA] || !fresh[idC] {
		t.Fatalf("two keys came into use: keep tells of %d", len(fresh))
	}
	if fresh := n.keep(map[proxy.KeyID]bool{idA: true, idC: true}); len(fresh) != 0 {
		t.Fatalf("asked again, keep tells of %d keys that came into use; want none", len(fresh))
	}
	at := func(s int64) relayTime { return stNoteTime(s, s-2000) }
	stFirstDatagram(t, n, a, 2000)
	stFirstDatagram(t, n, c, 2000)
	n.save(at(2000), false)
	a.Newest.Store(2002)
	// A reload takes the first key out.
	n.keep(map[proxy.KeyID]bool{idC: true})
	n.save(at(2010), false)
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 2000+replayNoteAhead || c.Noted.Load() != 2010+replayNoteAhead {
		t.Fatalf("ten seconds after the first key was taken out, the file holds %d for it and %d for the key in use; want %d still, and %d", noted, c.Noted.Load(), 2000+replayNoteAhead, 2010+replayNoteAhead)
	}
	// It comes back, with the newest time taken with it as the time up
	// to which its datagrams are refused (not with what the file held,
	// which was ahead of anything taken), and is told of as a key that
	// came. What it waits for is what the file holds for it still.
	back := n.of(idA)
	if back.Floor != 2002 || back.Newest != a.Newest || back.Noted.Load() != 2000+replayNoteAhead {
		t.Fatalf("the key came back with the floor %d, and its datagrams wait for %d; want 2002, the newest time taken with it, and %d, what the file holds for it", back.Floor, back.Noted.Load(), 2000+replayNoteAhead)
	}
	if fresh := n.keep(map[proxy.KeyID]bool{idA: true, idC: true}); len(fresh) != 1 || !fresh[idA] {
		t.Fatalf("the key came back: keep tells of %d keys that came into use; want it alone", len(fresh))
	}
	n.save(at(2011), false)
	if a.Noted.Load() != 2011+replayNoteAhead {
		t.Fatalf("back in use, the key's note is %d, want %d, ahead of the clock again", a.Noted.Load(), 2011+replayNoteAhead)
	}
	// Taken for out although a listener has it: a datagram signed with
	// it asks for its note, and the key is in use again.
	n.keep(map[proxy.KeyID]bool{idC: true})
	n.save(at(2020), false)
	if a.Noted.Load() != 2011+replayNoteAhead {
		t.Fatalf("taken for out, the key's note went to %d", a.Noted.Load())
	}
	if take := a.Past(2019); take {
		t.Fatal("a datagram signed past the note of a key that was taken for out: taken")
	}
	n.save(at(2020), false)
	if a.Noted.Load() != 2020+replayNoteAhead {
		t.Fatalf("a datagram asked for the note of a key that was taken for out: the note is %d; want %d, ahead of the clock again", a.Noted.Load(), 2020+replayNoteAhead)
	}
	go n.run()
	n.close()
}

// A key that a reload takes out while a write of the notes is on its way:
// the write lands with a later time for it, and datagrams signed up to
// then are taken by whatever still checks with the key (an HTTP/3 address
// that a reload took away serves its connections for a while). The note
// does not go back to what the file held when the key went.
func TestReplayNotes_AKeyGoesOutDuringAWrite(t *testing.T) {
	dir := stStateDir(t)
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := &stNoteStore{replayNoteStore: n.store, begun: make(chan struct{}, 16)}
	n.store = st
	id := proxy.KeyIDOf(sigKeyA)
	a := n.of(id)
	stFirstDatagram(t, n, a, 5000)
	n.save(stNoteTime(5000, 0), false)
	<-st.begun
	if a.Noted.Load() != 5000+replayNoteAhead {
		t.Fatalf("the first notes: datagrams wait for %d", a.Noted.Load())
	}
	// A write begins, a second on; the reload takes the key out before
	// the write has ended.
	release := st.block()
	done := make(chan struct{})
	go func() { n.save(stNoteTime(5001, 1), false); close(done) }()
	<-st.begun
	n.keep(map[proxy.KeyID]bool{})
	close(release)
	<-done
	if a.Noted.Load() != 5001+replayNoteAhead {
		t.Fatalf("the write that was on its way landed: datagrams wait for %d, want %d", a.Noted.Load(), 5001+replayNoteAhead)
	}
	// The next writes leave the key's note where it is.
	n.save(stNoteTime(5002, 2), false)
	n.save(stNoteTime(5003, 3), false)
	if noted, _ := stNoted(t, dir, sigKeyA); noted != 5001+replayNoteAhead || a.Noted.Load() != 5001+replayNoteAhead {
		t.Fatalf("after the next writes the file holds %d for the key that went out, and its datagrams wait for %d; want %d still: a note does not go back while nvelox runs", noted, a.Noted.Load(), 5001+replayNoteAhead)
	}
	go n.run()
	n.close()
}

// A file that holds two notes for one key (no nvelox writes one): the
// later one counts.
func TestReplayNotes_ANoteWrittenTwice(t *testing.T) {
	for name, times := range map[string][2]uint64{"the earlier first": {1000, 1200}, "the later first": {1200, 1000}} {
		dir := stStateDir(t)
		id := proxy.KeyIDOf(sigKeyA)
		seed, _, err := replaystate.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := seed.Save([]replaystate.Note{{Key: id, Time: times[0]}, {Key: id, Time: times[1]}}); err != nil {
			t.Fatal(err)
		}
		seed.Close()
		n, err := openReplayNotes(dir)
		if err != nil {
			t.Fatal(err)
		}
		if k := n.of(id); k.Floor != 1200 || k.Noted.Load() != 1200 {
			t.Errorf("%s: the key's floor is %d, and its datagrams wait for %d; want the later of the two, 1200", name, k.Floor, k.Noted.Load())
		}
		go n.run()
		n.close()
	}
}

// More notes of keys no listener has than are kept: the oldest go.
func TestReplayNotes_KeysNoListenerHas(t *testing.T) {
	dir := stStateDir(t)
	seed, _, err := replaystate.Open(dir)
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
	n, err := openReplayNotes(dir)
	if err != nil {
		t.Fatal(err)
	}
	idA := proxy.KeyIDOf(sigKeyA)
	n.of(idA).Newest.Store(5000)
	notes, _ := n.notes(stNoteTime(6000, 1), true)
	oldest := uint64(1 << 62)
	for _, note := range notes {
		if note.Key != idA {
			oldest = min(oldest, note.Time)
		}
	}
	if len(notes) != replayNotesUnused+1 || oldest != 2010 {
		t.Fatalf("%d notes kept, the oldest of the keys no listener has at %d; want %d and 2010 (the ten oldest gone)", len(notes), oldest, replayNotesUnused+1)
	}
	// A key that this nvelox had, and that a reload took out, counts by
	// the time of its note like the others: it has no time from a nvelox
	// before, and is not the first to go for that.
	keyC := []byte("signing-key-C-0123456789abcdef0123456789")
	idC := proxy.KeyIDOf(keyC)
	c := n.of(idC)
	stFirstDatagram(t, n, c, 6000)
	n.save(stNoteTime(6000, 1), false)
	n.keep(map[proxy.KeyID]bool{idA: true})
	notes, _ = n.notes(stNoteTime(6001, 2), false)
	kept := false
	for _, note := range notes {
		kept = kept || note.Key == idC && note.Time == 6000+replayNoteAhead
	}
	if !kept || len(notes) != replayNotesUnused+1 {
		t.Fatalf("a key this nvelox had, taken out by a reload, with %d notes of keys no listener has: its note of %d was kept: %v, %d notes in all; want it kept, as its note is far from the oldest of them, and %d notes", replayNotesUnused, 6000+replayNoteAhead, kept, len(notes), replayNotesUnused+1)
	}
	go n.run()
	n.close()
}
