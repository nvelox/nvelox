package core

// What a restart does to the replay windows. They are kept in memory: a
// nvelox that starts holds none of the counters the one before it took, and
// a copy of a datagram signed shortly before would pass once. For its first
// minute it refuses a datagram signed with a counter more than
// accept_proxy_clock_skew before it started.

import (
	"net"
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

// stLongRunning makes the listeners' PROXY trust that of an engine that
// began two minutes ago: its first minute is over.
func stLongRunning(listeners []*ListenerConfig) {
	for _, l := range listeners {
		if tr := l.proxyTrust.shared(); tr != nil {
			s := tr.Start()
			tr.SetStart(proxy.Start{Wall: s.Wall.Add(-2 * time.Minute), Since: s.Since - 2*time.Minute})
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

// A connection has no window to lose: its header is bound to the
// connection it arrives on. One signed before nvelox started is taken, in
// its first minute as later.
func TestReplayWindow_AfterRestartTCP(t *testing.T) {
	echo, _ := stTCPEchoBackend(t)
	addr := stFreeTCPAddr(t)
	e := stStart(t, &config.Config{
		Listeners: []config.Listener{{Name: "restart-tcp", Bind: addr, Protocol: "tcp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}, nil)
	if since := proxy.Elapsed(time.Now()) - e.Listeners[0].proxyTrust.shared().Start().Since; since < 0 || since > proxy.StartGuard/2 {
		t.Fatalf("the engine began %v ago: the test wants it in its first minute", since)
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
	if err := proxy.SignHeaderFrom(h, sigKeyA, time.Now().Add(-5*time.Second), proxy.RelayEnds(c.LocalAddr(), c.RemoteAddr())); err != nil {
		t.Fatal(err)
	}
	if _, err := h.WriteTo(c); err != nil {
		t.Fatal(err)
	}
	if err := stEcho(c, "hello"); err != nil {
		t.Fatalf("a connection whose header was signed 5 s before nvelox started: %v", err)
	}
}

// Every listener's trust begins when the engine starts, not when its
// configuration was read, and a reload leaves that as it is: the listeners
// it brings begin with the engine too, and accept_proxy_clock_skew takes
// the reloaded value, on running tcp and udp listeners as well.
func TestProxyTrust_BeginsWithTheEngine(t *testing.T) {
	be, _ := stUDPBackend(t, nil)
	web, _ := stTCPEchoBackend(t)
	udpAddr, tcpAddr, httpAddr := stFreeUDPAddr(t), stFreeTCPAddr(t), stFreeTCPAddr(t)
	mk := func(skew, site string) *config.Config {
		relayed := func(name, bind, protocol, backend string) config.Listener {
			return config.Listener{Name: name, Bind: bind, Protocol: protocol, Backend: backend,
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyClockSkew: skew}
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
	before := proxy.StartNow()
	var made []proxy.Start
	e := stStart(t, mk("", "site"), func(e *Engine) {
		stLongRunning(e.Listeners) // made long before the start
		for _, l := range e.Listeners {
			made = append(made, l.proxyTrust.shared().Start())
		}
	})
	after := proxy.StartNow()

	began := func() proxy.Start {
		e.reloadMu.Lock()
		defer e.reloadMu.Unlock()
		return e.started
	}()
	if began.Since < before.Since || began.Since > after.Since || began.Wall.Before(before.Wall) || began.Wall.After(after.Wall) {
		t.Fatalf("the engine began at %+v, want between %+v and %+v", began, before, after)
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
			if got := tr.Start(); got != began {
				t.Errorf("%s: %s began at %+v, want the engine's start %+v", when, name, got, began)
			}
			if got := tr.ClockSkew(); got != skew {
				t.Errorf("%s: %s has a clock skew of %v, want %v", when, name, got, skew)
			}
		}
	}
	for _, m := range made {
		if m == began {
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

// The defaults of accept_proxy_clock_skew are the ones the trust goes by.
func TestClockSkewDefaults(t *testing.T) {
	if config.DefaultAcceptProxyClockSkew != proxy.DefaultClockSkew {
		t.Errorf("accept_proxy_clock_skew is %v when not set, the trust's default is %v", config.DefaultAcceptProxyClockSkew, proxy.DefaultClockSkew)
	}
	if config.MaxAcceptProxyClockSkew != proxy.MaxClockSkew {
		t.Errorf("accept_proxy_clock_skew may be %v at most, the trust's largest is %v", config.MaxAcceptProxyClockSkew, proxy.MaxClockSkew)
	}
}
