package core

// What a restart does to the replay windows. They are kept in memory: a
// nvelox that starts holds none of the counters the one before it took, and
// a copy of a datagram signed before would pass once, wherever its time
// check lets it. For as long as it runs, nvelox refuses a datagram signed
// with a counter more than accept_proxy_clock_skew before it started.

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"

	"nvelox/config"
	"nvelox/proxy"
)

// signedUDPDatagramV2At is signedUDPDatagramV2 signed at the time at.
func signedUDPDatagramV2At(t *testing.T, key []byte, client, dst string, payload []byte, ends proxy.Ends, counter uint64, at time.Time) []byte {
	t.Helper()
	plain := stUDPDatagramWithProxy(t, client, dst, nil)
	signed, err := proxy.SignedHeaderBytesFrom(plain, key, payload, at, ends, counter)
	if err != nil {
		t.Fatal(err)
	}
	return append(signed, payload...)
}

// stBeganAt makes at the start of the listeners' PROXY trust.
func stBeganAt(listeners []*ListenerConfig, at time.Time) {
	for _, l := range listeners {
		if tr := l.proxyTrust.shared(); tr != nil {
			tr.SetStart(at)
		}
	}
}

// stLongRunning makes the listeners' PROXY trust that of an engine that
// began two minutes ago: what its relays sign now, or signed in the last
// seconds, was signed after its start.
func stLongRunning(listeners []*ListenerConfig) {
	for _, l := range listeners {
		if tr := l.proxyTrust.shared(); tr != nil {
			tr.SetStart(tr.Start().Add(-2 * time.Minute))
		}
	}
}

func TestReplayWindow_AfterRestart(t *testing.T) {
	stUDPEngines(t, udpTestReplayWindow_AfterRestart)
}

func udpTestReplayWindow_AfterRestart(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	cfg := func(skew string) *config.Config {
		return &config.Config{
			Listeners: []config.Listener{{Name: "restart", Bind: addr, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA},
				AcceptProxyReplayWindow: "required", AcceptProxyClockSkew: skew}},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
		}
	}
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	// The listeners were made long before the engine starts: what counts
	// is when it starts.
	madeLongAgo := func(e *Engine) { quick(e); stLongRunning(e.Listeners) }
	forwarded := func(what, payload string) {
		t.Helper()
		if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != payload {
			t.Fatalf("%s: backend got %q (ok=%v), want %q", what, b, ok, payload)
		}
	}
	notForwarded := func(what string) {
		t.Helper()
		if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
			t.Fatalf("%s was forwarded: %q", what, b)
		}
	}
	dropped := func(e *Engine, reason string) func() uint64 {
		c := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": reason})
		return c.Get
	}

	// A nvelox that has run for a while takes a datagram its relay signed
	// five seconds ago, once.
	first, stop := stStartStop(t, cfg(""), quick)
	stLongRunning(first.Listeners)
	relay, ends := stRelaySocket(t, addr)
	old := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.80:4000", addr, []byte("before the restart"), ends, 1000, time.Now().Add(-5*time.Second))
	stSend(t, relay, old)
	forwarded("a datagram signed 5 s ago, to a nvelox that has run for a while", "before the restart")
	replayed := dropped(first, udpDropReplayed)
	n := replayed()
	stSend(t, relay, old)
	notForwarded("a copy, before the restart")
	waitFor(t, "the copy counted as replayed", func() bool { return replayed() == n+1 })
	stop()

	// It starts again, and holds none of the counters: the copy is refused
	// for the time it was signed at.
	second, stop := stStartStop(t, cfg(""), madeLongAgo)
	beforeStart := dropped(second, udpDropBeforeStart)
	n = beforeStart()
	stSend(t, relay, old)
	notForwarded("a copy of a datagram taken before the restart")
	waitFor(t, "the copy counted as signed_before_start", func() bool { return beforeStart() == n+1 })
	// The relay is not shut out: what it signs now passes.
	stSend(t, relay, signedUDPDatagramV2(t, sigKeyA, "198.51.100.80:4000", addr, []byte("after the restart"), ends, 1001))
	forwarded("a datagram signed after the restart", "after the restart")
	if got := beforeStart(); got != n+1 {
		t.Errorf("%d datagrams counted as signed_before_start, want 1", got-n)
	}
	stop()

	// accept_proxy_clock_skew is how far before the start: with ten
	// seconds, a datagram signed five seconds before it is taken.
	third := stStart(t, cfg("10s"), madeLongAgo)
	n = dropped(third, udpDropBeforeStart)()
	stSend(t, relay, old)
	forwarded("with a skew of 10 s, a datagram signed 5 s before the start", "before the restart")
	if got := dropped(third, udpDropBeforeStart)(); got != n {
		t.Errorf("with a skew of 10 s: %d datagrams counted as signed_before_start, want none", got-n)
	}
}

// What still passes once after a restart, as the docs say: a copy whose
// signed time is not before the new start. Here the relay's clock runs
// twenty seconds ahead of nvelox's. (The same holds for what nvelox took
// after the time its own clock showed at the start: when that clock was
// set back before the restart.) The copy is taken once: the new nvelox
// then holds its counter.
func TestReplayWindow_AfterRestartSignedPastTheNewStart(t *testing.T) {
	stUDPEngines(t, udpTestReplayWindow_AfterRestartSignedPastTheNewStart)
}

func udpTestReplayWindow_AfterRestartSignedPastTheNewStart(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	cfg := func() *config.Config {
		return &config.Config{
			Listeners: []config.Listener{{Name: "ahead", Bind: addr, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
		}
	}
	quick := func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond }
	replayed := func(e *Engine) func() uint64 {
		return e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropReplayed}).Get
	}
	first, stop := stStartStop(t, cfg(), quick)
	stLongRunning(first.Listeners)
	relay, ends := stRelaySocket(t, addr)
	ahead := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.83:4000", addr, []byte("taken before the restart"), ends, 2000, time.Now().Add(20*time.Second))
	stSend(t, relay, ahead)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken before the restart" {
		t.Fatalf("a datagram of a relay 20 s ahead: backend got %q (ok=%v)", b, ok)
	}
	n := replayed(first)()
	stSend(t, relay, ahead)
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("a copy, before the restart, was forwarded: %q", b)
	}
	waitFor(t, "the copy counted as replayed", func() bool { return replayed(first)() == n+1 })
	stop()

	second := stStart(t, cfg(), quick)
	beforeStart := second.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	stSend(t, relay, ahead)
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "taken before the restart" {
		t.Fatalf("after the restart, a copy signed past the new start: backend got %q (ok=%v); the docs say it passes once (signed_before_start %d)", b, ok, beforeStart())
	}
	n = replayed(second)()
	stSend(t, relay, ahead)
	if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
		t.Fatalf("the second copy after the restart was forwarded: %q", b)
	}
	waitFor(t, "the second copy counted as replayed", func() bool { return replayed(second)() == n+1 })
}

// A connection has no window to lose: its header is bound to the
// connection it arrives on. One signed before nvelox started is taken.
func TestReplayWindow_AfterRestartTCP(t *testing.T) {
	echo, _ := stTCPEchoBackend(t)
	addr := stFreeTCPAddr(t)
	e := stStart(t, &config.Config{
		Listeners: []config.Listener{{Name: "restart-tcp", Bind: addr, Protocol: "tcp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}, nil)
	began := e.Listeners[0].proxyTrust.shared().Start()
	if ago := time.Since(began); ago < 0 || ago > 20*time.Second {
		t.Fatalf("the engine began %v ago: the test wants a header signed 5 s before that to pass its time check", ago)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	src, err := net.ResolveTCPAddr("tcp", "198.51.100.81:4000")
	if err != nil {
		t.Fatal(err)
	}
	h := proxyproto.HeaderProxyFromAddrs(2, src, c.RemoteAddr())
	if err := proxy.SignHeaderFrom(h, sigKeyA, began.Add(-5*time.Second), proxy.RelayEnds(c.LocalAddr(), c.RemoteAddr())); err != nil {
		t.Fatal(err)
	}
	if _, err := h.WriteTo(c); err != nil {
		t.Fatal(err)
	}
	if err := stEcho(c, "hello"); err != nil {
		t.Fatalf("a connection whose header was signed 5 s before nvelox started: %v", err)
	}
}

// The start stays the oldest time nvelox takes for as long as it runs, not
// for its first minute alone. After that minute a datagram signed before
// the start fails its time check: unless nvelox's clock is set back to
// before its start, where a copy of a datagram the process before took
// passes that check again. Here the clock reads twenty seconds before the
// start (the start is put twenty seconds ahead of it). What a relay signs
// by that clock, or ten seconds ahead of it, was signed before the start
// and is refused; what one signs past the start is taken.
func TestReplayWindow_ClockSetBackToBeforeTheStart(t *testing.T) {
	stUDPEngines(t, udpTestReplayWindow_ClockSetBackToBeforeTheStart)
}

func udpTestReplayWindow_ClockSetBackToBeforeTheStart(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	e := stStart(t, &config.Config{
		Listeners: []config.Listener{{Name: "set-back", Bind: addr, Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}, func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
	beforeStart := e.Metrics.GetCounter("nvelox_udp_dropped_total", map[string]string{"reason": udpDropBeforeStart}).Get
	relay, ends := stRelaySocket(t, addr)
	const client = "198.51.100.82:4000"

	// While the clock runs on from the start, what a relay signs passes.
	stSend(t, relay, signedUDPDatagramV2(t, sigKeyA, client, addr, []byte("the clock runs on"), ends, 1000))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "the clock runs on" {
		t.Fatalf("a datagram signed after the start: backend got %q (ok=%v)", b, ok)
	}

	start := time.Now().Add(20 * time.Second)
	stBeganAt(e.Listeners, start)
	n := beforeStart()
	for i, d := range []struct {
		what string
		at   time.Time
	}{
		{"a datagram signed by a clock that reads 20 s before the start", time.Now()},
		{"a datagram signed 10 s before the start, the clock reading 20 s before it", start.Add(-10 * time.Second)},
	} {
		stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("before the start"), ends, uint64(1001+i), d.at))
		if b, ok := stWaitGot(got, 300*time.Millisecond); ok {
			t.Fatalf("%s was forwarded: %q", d.what, b)
		}
		waitFor(t, d.what+" counted as signed_before_start", func() bool { return beforeStart() == n+uint64(i)+1 })
	}
	stSend(t, relay, signedUDPDatagramV2At(t, sigKeyA, client, addr, []byte("past the start"), ends, 1003, start.Add(2*time.Second)))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "past the start" {
		t.Fatalf("a datagram signed 2 s past the start, the clock reading 20 s before it: backend got %q (ok=%v)", b, ok)
	}
	if got := beforeStart(); got != n+2 {
		t.Errorf("%d datagrams counted as signed_before_start, want 2", got-n)
	}
}

// Every listener's trust begins when the engine starts, not when its
// configuration was read, and a reload leaves that as it is: the listeners
// it brings begin with the engine too, and accept_proxy_clock_skew takes
// the reloaded value on a running udp listener as well. (The skew is for
// datagrams: a tcp or an http listener has none to set.)
func TestProxyTrust_BeginsWithTheEngine(t *testing.T) {
	be, _ := stUDPBackend(t, nil)
	web, _ := stTCPEchoBackend(t)
	udpAddr, tcpAddr, httpAddr := stFreeUDPAddr(t), stFreeTCPAddr(t), stFreeTCPAddr(t)
	mk := func(skew, site string) *config.Config {
		relayed := func(name, bind, protocol, backend string) config.Listener {
			l := config.Listener{Name: name, Bind: bind, Protocol: protocol, Backend: backend,
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}}
			if protocol == "udp" {
				l.AcceptProxyClockSkew = skew
			}
			return l
		}
		return &config.Config{Version: "2",
			Listeners: []config.Listener{
				relayed("relayed-udp", udpAddr, "udp", "be"),
				relayed("relayed-tcp", tcpAddr, "tcp", "web"),
				relayed(site, httpAddr, "http", "web"),
			},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}, {Name: "web", Servers: []string{web}}},
		}
	}
	before := time.Now().Round(0)
	var made []time.Time
	e := stStart(t, mk("", "site"), func(e *Engine) {
		stLongRunning(e.Listeners) // made long before the start
		for _, l := range e.Listeners {
			made = append(made, l.proxyTrust.shared().Start())
		}
	})
	after := time.Now().Round(0)

	began := func() time.Time {
		e.reloadMu.Lock()
		defer e.reloadMu.Unlock()
		return e.started
	}()
	if began.Before(before) || began.After(after) {
		t.Fatalf("the engine began at %v, want between %v and %v", began, before, after)
	}
	check := func(when string, skew time.Duration) {
		t.Helper()
		e.reloadMu.Lock()
		defer e.reloadMu.Unlock()
		trusts := map[string]*proxy.Trust{}
		for _, l := range e.Listeners {
			trusts["listener "+l.Name] = l.proxyTrust.shared()
		}
		for _, l := range e.l4Running {
			trusts["running "+l.Name] = l.proxyTrust.shared()
		}
		for _, s := range e.HTTPServers {
			trusts["site "+s.Listener.Name] = s.Listener.ProxyTrust
		}
		if len(trusts) < 6 {
			t.Fatalf("%s: %d trusts found, want the three listeners, the two running ones and the site", when, len(trusts))
		}
		for name, tr := range trusts {
			if got := tr.Start(); !got.Equal(began) {
				t.Errorf("%s: %s began at %v, want the engine's start %v", when, name, got, began)
			}
			want := config.DefaultAcceptProxyClockSkew
			if strings.HasSuffix(name, "relayed-udp") {
				want = skew
			}
			if got := tr.ClockSkew(); got != want {
				t.Errorf("%s: %s has a clock skew of %v, want %v", when, name, got, want)
			}
		}
	}
	for _, m := range made {
		if !m.Before(began) {
			t.Fatal("the test's listeners were not made before the engine began")
		}
	}
	check("after the start", config.DefaultAcceptProxyClockSkew)

	// A reload that changes the skew and replaces the site.
	if err := e.Reload(mk("7s", "site-2")); err != nil {
		t.Fatal(err)
	}
	check("after a reload", 7*time.Second)
	if err := e.Reload(mk("", "site-2")); err != nil {
		t.Fatal(err)
	}
	check("after a reload back", config.DefaultAcceptProxyClockSkew)
}

// The defaults of accept_proxy_clock_skew are the ones the trust goes by,
// and a listener's trust takes the listener's own: a udp listener's, and
// that of an https listener with http3, whose relays' datagrams it is for.
func TestClockSkewDefaults(t *testing.T) {
	if config.DefaultAcceptProxyClockSkew != proxy.DefaultClockSkew {
		t.Errorf("accept_proxy_clock_skew is %v when not set, the trust's default is %v", config.DefaultAcceptProxyClockSkew, proxy.DefaultClockSkew)
	}
	if config.MaxAcceptProxyClockSkew != proxy.MaxClockSkew {
		t.Errorf("accept_proxy_clock_skew may be %v at most, the trust's largest is %v", config.MaxAcceptProxyClockSkew, proxy.MaxClockSkew)
	}
	exp, err := ExpandListeners([]config.Listener{
		{Name: "relayed-udp", Bind: "127.0.0.1:7200", Protocol: "udp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyClockSkew: "7s"},
		{Name: "relayed-h3", Bind: "127.0.0.1:7201", Protocol: "https", HTTP3: true, Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyClockSkew: "9s"},
		{Name: "relayed-tcp", Bind: "127.0.0.1:7202", Protocol: "tcp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}},
	})
	if err != nil || len(exp) != 3 {
		t.Fatalf("%d listeners, %v", len(exp), err)
	}
	for i, want := range []time.Duration{7 * time.Second, 9 * time.Second, config.DefaultAcceptProxyClockSkew} {
		if got := exp[i].proxyTrust.shared().ClockSkew(); got != want {
			t.Errorf("listener %s: its trust has a clock skew of %v, want %v", exp[i].Name, got, want)
		}
	}
}
