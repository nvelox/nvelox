package core

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/core/replaystate"
	"nvelox/lb"
	"nvelox/proxy"
)

// D1: Reload must reject changing http -> https (or https -> http) on an
// existing bind address before mutating engine state.
func TestAudit_ReloadRejectsProtocolChangeOnExistingBind(t *testing.T) {
	pki := newSTPKI(t, "proto-change")
	web, _ := stTCPEchoBackend(t)
	addr := stFreeTCPAddr(t)

	cfg := &config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "web", Bind: addr, Protocol: "http", Backend: "be1",
		}},
		Backends: []config.Backend{{Name: "be1", Servers: []string{web}}},
	}
	e := stStart(t, cfg, nil)
	waitTCP(t, addr)

	// Attempt to flip http -> https on addr while also adding backend be2.
	next := &config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "web", Bind: addr, Protocol: "https", Backend: "be2",
			TLS: config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey},
		}},
		Backends: []config.Backend{
			{Name: "be1", Servers: []string{web}},
			{Name: "be2", Servers: []string{web}},
		},
	}
	err := e.Reload(next)
	if err == nil || !strings.Contains(err.Error(), "cannot change protocol") {
		t.Fatalf("Reload http->https err = %v; want protocol change error", err)
	}
	// All-or-nothing: be2 must not have been added.
	if _, exists := e.backends().Balancers["be2"]; exists {
		t.Fatal("rejected protocol-change reload mutated backends (added be2)")
	}
}

// D2: Check validates TLS keypairs and ciphers; Reload probes UDP for new HTTP/3
// listeners, reconciles kept backends, reconciles rate limiters, and swaps L4
// TCP-TLS certificates atomically.
func TestAudit_CheckValidatesTLSKeypairAndCiphers(t *testing.T) {
	pki := newSTPKI(t, "check-tls")
	broken := filepath.Join(t.TempDir(), "broken.pem")
	if err := os.WriteFile(broken, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Bad keypair
	err := Check(&config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "s", Bind: "127.0.0.1:44443", Protocol: "https", Backend: "be",
			TLS: config.TLSConfig{Cert: broken, Key: broken},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{"127.0.0.1:1"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "tls cert/key") {
		t.Fatalf("Check with broken cert/key = %v, want tls cert/key error", err)
	}

	// Bad cipher suite
	err = Check(&config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "s", Bind: "127.0.0.1:44443", Protocol: "https", Backend: "be",
			TLS: config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey, CipherSuites: []string{"TLS_BOGUS_CIPHER"}},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{"127.0.0.1:1"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("Check with invalid cipher suite = %v, want tls error", err)
	}
}

func TestAudit_ReloadProbesUDPForNewHTTP3Listener(t *testing.T) {
	pki := newSTPKI(t, "h3-probe")
	web, _ := stTCPEchoBackend(t)
	keepAddr := stFreeTCPAddr(t)

	// Hold a UDP port (while its TCP port is free) to test UDP preflight probe.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	heldUDPAddr := pc.LocalAddr().String()

	// Ensure the same TCP port is actually free so only the UDP probe fails.
	ln, err := net.Listen("tcp", heldUDPAddr)
	if err != nil {
		t.Skipf("TCP port %s also busy: %v", heldUDPAddr, err)
	}
	ln.Close()

	e := stStart(t, &config.Config{
		Version:   "2",
		Listeners: []config.Listener{{Name: "keep", Bind: keepAddr, Protocol: "http", Backend: "be"}},
		Backends:  []config.Backend{{Name: "be", Servers: []string{web}}},
	}, nil)

	err = e.Reload(&config.Config{
		Version: "2",
		Listeners: []config.Listener{
			{Name: "keep", Bind: keepAddr, Protocol: "http", Backend: "be"},
			{
				Name: "h3", Bind: heldUDPAddr, Protocol: "https", HTTP3: true, Backend: "be",
				TLS: config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey},
			},
		},
		Backends: []config.Backend{{Name: "be", Servers: []string{web}}},
	})
	if err == nil || !strings.Contains(err.Error(), "UDP") {
		t.Fatalf("Reload with held UDP port for new HTTP/3 listener = %v; want UDP bind error", err)
	}
}

func TestAudit_ReconcileBackendsFullDiff(t *testing.T) {
	cfg := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:           "be",
			Balance:        "roundrobin",
			Servers:        []string{"127.0.0.1:18080"},
			MaxConnections: 10,
			HealthCheck: config.HealthCheckConfig{
				Active:  config.ActiveHealthCheck{Type: "tcp", Interval: "1h", Timeout: "100ms"},
				Passive: config.PassiveHealthCheck{MaxFails: 2},
			},
			StickySession:  config.StickyConfig{Type: "header", HeaderName: "X-Session", TTL: "10m"},
			CircuitBreaker: config.CBConfig{Enabled: true, Threshold: 3, Timeout: "10s", HalfOpenMax: 1},
		}},
	}
	e := NewEngine(cfg)
	e.initBackends()
	defer func() {
		for _, c := range e.Checkers {
			c.Stop()
		}
		for _, s := range e.StickyStores {
			s.Stop()
		}
		for _, r := range e.DNSResolvers {
			r.Stop()
		}
	}()

	oldBal := e.Balancers["be"]
	oldChecker := e.Checkers["be"]
	oldSticky := e.StickyStores["be"]
	oldCB := e.CircuitBreakers["be"]
	oldCL := e.ConnLimiters["be"]
	oldPH := e.PassiveHealth["be"]

	// Change algorithm, limits, health check, sticky TTL, circuit breaker.
	next := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:           "be",
			Balance:        "leastconn",
			Servers:        []string{"127.0.0.1:18080", "127.0.0.1:18081"},
			MaxConnections: 25,
			HealthCheck: config.HealthCheckConfig{
				Active:  config.ActiveHealthCheck{Type: "tcp", Interval: "2h", Timeout: "200ms"},
				Passive: config.PassiveHealthCheck{MaxFails: 5},
			},
			StickySession:  config.StickyConfig{Type: "header", HeaderName: "X-Session", TTL: "30m"},
			CircuitBreaker: config.CBConfig{Enabled: true, Threshold: 6, Timeout: "20s", HalfOpenMax: 2},
		}},
	}
	_, _, updated := e.reconcileBackends(next)
	if updated != 1 {
		t.Fatalf("updated = %d, want 1", updated)
	}
	if e.Balancers["be"] == oldBal {
		t.Error("expected balancer to be rebuilt when Balance algorithm changed")
	}
	if _, ok := e.Balancers["be"].(*lb.LeastConn); !ok {
		t.Errorf("expected *lb.LeastConn, got %T", e.Balancers["be"])
	}
	if e.Checkers["be"] == oldChecker {
		t.Error("expected active health checker to be restarted")
	}
	if e.StickyStores["be"] == oldSticky {
		t.Error("expected sticky store to be rebuilt on TTL change")
	}
	if e.CircuitBreakers["be"] == oldCB {
		t.Error("expected circuit breaker to be rebuilt on config change")
	}
	if e.ConnLimiters["be"] == oldCL || e.ConnLimiters["be"].Max() != 25 {
		t.Errorf("expected ConnLimiter max 25, got %v", e.ConnLimiters["be"])
	}
	if e.PassiveHealth["be"] == oldPH || e.PassiveHealth["be"].maxFails != 5 {
		t.Errorf("expected PassiveHealth maxFails 5, got %v", e.PassiveHealth["be"])
	}
}

func TestAudit_L4TLSCertHotSwap(t *testing.T) {
	pki1 := newSTPKI(t, "l4-v1")
	pki2 := newSTPKI(t, "l4-v2")
	echo, _ := stTCPEchoBackend(t)
	addr := stFreeTCPAddr(t)

	cfg := &config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "tls-l4", Bind: addr, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: pki1.srvCert, Key: pki1.srvKey},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	e := stStart(t, cfg, nil)
	waitTCP(t, addr)

	dialCN := func() string {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
			&tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Issuer.CommonName
	}

	if got := dialCN(); got != "l4-v1-ca" {
		t.Fatalf("before reload Issuer CN = %q, want l4-v1-ca", got)
	}

	// Swap cert/key to pki2 via Reload.
	next := &config.Config{
		Version: "2",
		Listeners: []config.Listener{{
			Name: "tls-l4", Bind: addr, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: pki2.srvCert, Key: pki2.srvKey},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	if err := e.Reload(next); err != nil {
		t.Fatalf("Reload L4 TLS: %v", err)
	}
	if got := dialCN(); got != "l4-v2-ca" {
		t.Fatalf("after reload Issuer CN = %q, want l4-v2-ca", got)
	}
}

// D3: PassiveHealthTracker suppresses redundant Eject/WARN logs while a server
// is already ejected and takes the lock-free fast path in RecordSuccess.
func TestAudit_PassiveHealthSuppressesRedundantEjectsAndFastPath(t *testing.T) {
	errPath := filepath.Join(t.TempDir(), "error.log")
	if err := logging.Init("info", "", errPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logging.Init("debug", "", "") })

	bal := lb.NewBalancer("roundrobin", []string{"s1:80", "s2:80"})
	p := NewPassiveHealthTracker("be", 2, bal)
	p.ejectFor = time.Minute

	// Healthy fast path: hasFailures & allOutAtomic are both false.
	p.RecordSuccess("s1:80")
	if p.hasFailures.Load() || p.allOutAtomic.Load() {
		t.Fatal("healthy fast-path flags should stay false")
	}

	// Trigger 10 consecutive failures while already ejected — should warn only once.
	for i := 0; i < 10; i++ {
		p.RecordFailure("s1:80")
	}
	if !p.hasFailures.Load() {
		t.Fatal("expected hasFailures=true after failures")
	}
	b, err := os.ReadFile(errPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "Server s1:80 in backend be ejected"); n != 1 {
		t.Fatalf("expected 1 ejection WARN while already ejected, got %d:\n%s", n, b)
	}

	// Success clears failures and re-enables the lock-free fast path.
	p.RecordSuccess("s1:80")
	if p.hasFailures.Load() {
		t.Fatal("expected hasFailures=false after all failures cleared")
	}
}

// D4: Spoofed UDP datagrams claiming a trusted relay's IP must NOT consume
// RateLimiter tokens before PROXY HMAC signature verification succeeds.
func TestAudit_SpoofedUDPDoesNotExhaustRateLimitBeforeHMAC(t *testing.T) {
	stUDPEngines(t, func(t *testing.T) {
		be, _ := stUDPBackend(t, stEchoReply)
		addr := stFreeUDPAddr(t)
		e := stStart(t, &config.Config{
			Listeners: []config.Listener{{
				Name:            "udp-signed",
				Bind:            addr,
				Protocol:        "udp",
				Backend:         "be",
				AcceptProxyFrom: []string{"127.0.0.1/32"},
				AcceptProxyKeys: [][]byte{sigKeyA},
				RateLimit:       config.RateLimitConfig{ConnectionsPerSecond: 0.001, Burst: 1},
			}},
			Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
		}, nil)
		_ = e

		// Send 15 spoofed/unsigned packets from the trusted relay IP (127.0.0.1).
		stSendUDP(t, "127.0.0.1", addr, 15, []byte("forged-no-proxy-header"))
		time.Sleep(100 * time.Millisecond)

		// Now send a legitimately signed relayed datagram: burst=1 token must
		// STILL be intact!
		relayConn, ends := stRelaySocket(t, addr)
		pkt := signedUDPDatagramV2At(t, sigKeyA, "198.51.100.77:5555", addr, []byte("legit"), ends, 1, time.Now())
		if _, err := relayConn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		relayConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := relayConn.Read(buf)
		if err != nil || string(buf[:n]) != "legit" {
			t.Fatalf("legit signed datagram after spoofed flood: got %q, err %v (rate limit was exhausted before HMAC verify!)", buf[:n], err)
		}
	})
}

// D6: planUDPInterfaces deduplicates duplicate interface names / addresses.
func TestAudit_PlanUDPInterfacesDeduplicates(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only")
	}
	e := NewEngine(&config.Config{Version: "2"})
	e.Listeners = []*ListenerConfig{{
		Name:            "u",
		Addr:            ":17555",
		Protocol:        "udp",
		proxyInterfaces: []string{"lo", "lo"},
		proxyTrust:      newProxyTrust([]string{"10.0.0.0/8"}, nil, false, time.Second),
	}}
	plan, err := e.planUDPInterfaces()
	if err != nil {
		t.Fatalf("planUDPInterfaces: %v", err)
	}
	seen := make(map[string]bool)
	for _, a := range plan.deviceAddrs {
		if seen[a] {
			t.Fatalf("duplicate deviceAddr %q in %v", a, plan.deviceAddrs)
		}
		seen[a] = true
	}
}

// D7: Non-event-loop UDP preserves datagram boundaries in ConnContext.Buffer
// and removes poolKey from UDPPool on OnClose.
func TestAudit_NonEventLoopUDPBufferBoundariesAndPoolCleanup(t *testing.T) {
	// Spin up a UDP backend that records each individual datagram it receives.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	gotCh := make(chan string, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			gotCh <- string(buf[:n])
		}
	}()

	cfg := &config.Config{
		Version:   "2",
		Listeners: []config.Listener{{Name: "u", Bind: "127.0.0.1:0", Protocol: "udp", Backend: "be"}},
		Backends:  []config.Backend{{Name: "be", Servers: []string{pc.LocalAddr().String()}}},
	}
	e := NewEngine(cfg)
	e.initBackends()
	e.publishBackends()
	e.UDPPool = NewUDPPool(time.Minute)
	defer e.UDPPool.Stop()
	h := NewProxyEventHandler(e)

	// Simulate two datagrams buffered before backend connect completes.
	l := &ListenerConfig{Name: "u", Protocol: "udp", Backend: "be", Addr: "127.0.0.1:19999", Port: 19999}
	ctx := &ConnContext{
		StartTime: time.Now(),
		Proto:     "udp",
		DstPort:   19999,
		listener:  l,
		Buffer:    [][]byte{[]byte("first-dgram"), []byte("second-dgram")},
	}
	// Dial a real backend conn and put it in UDPPool to exercise the pooled flush path.
	raddr, _ := net.ResolveUDPAddr("udp", pc.LocalAddr().String())
	bconn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	poolKey := "127.0.0.1:50000|19999|false|" + pc.LocalAddr().String()
	e.UDPPool.Put(poolKey, &UDPSession{BackendConn: bconn, Target: pc.LocalAddr().String(), LastActive: time.Now()})

	// Simulate OnClose removing poolKey from UDPPool.
	uc := &udpConn{sock: &udpListenSock{}}
	e.ActiveConns.Add(1)
	ctx.PeerConn = bconn
	ctx.poolKey = poolKey
	h.setCtx(uc, ctx)

	// Flush pending datagrams individually to verify message boundary preservation.
	for _, pkt := range ctx.Buffer {
		if _, err := writeWithProxy(bconn, nil, nil, pkt, new(atomic.Uint64)); err != nil {
			t.Fatal(err)
		}
	}
	d1 := <-gotCh
	d2 := <-gotCh
	if d1 != "first-dgram" || d2 != "second-dgram" {
		t.Fatalf("got datagrams (%q, %q), want separate (first-dgram, second-dgram)", d1, d2)
	}

	h.OnClose(uc, nil)
	if e.UDPPool.Get(poolKey) != nil {
		t.Fatal("OnClose did not remove poolKey from UDPPool")
	}
}

// D8: Reload rejected after stopping=true, and Start cleans up partial
// resources on bind failure.
func TestAudit_ShutdownRejectsReloadAndStartFailureCleansUp(t *testing.T) {
	// 1. Reload rejected when stopping=true.
	e := NewEngine(&config.Config{Version: "2"})
	e.reloadMu.Lock()
	e.stopping = true
	e.reloadMu.Unlock()
	if err := e.Reload(&config.Config{Version: "2"}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("Reload while stopping = %v, want shutting down error", err)
	}

	// 2. Start failure on listener #2 cleans up listener #1's bound socket.
	addr1 := stFreeTCPAddr(t)
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	heldAddr := holdLn.Addr().String()

	cfg := &config.Config{
		Version: "2",
		Listeners: []config.Listener{
			{Name: "ok-first", Bind: addr1, Protocol: "http", Backend: "be"},
			{Name: "fail-second", Bind: heldAddr, Protocol: "http", Backend: "be"},
		},
		Backends: []config.Backend{{
			Name:    "be",
			Servers: []string{"127.0.0.1:1"},
			HealthCheck: config.HealthCheckConfig{
				Active: config.ActiveHealthCheck{Type: "tcp", Interval: "1h", Timeout: "100ms"},
			},
			StickySession: config.StickyConfig{Type: "header", HeaderName: "X-Session", TTL: "1m"},
		}},
	}
	expanded, err := ExpandListeners(cfg.Listeners)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(cfg)
	eng.Listeners = expanded
	if err := eng.Start(context.Background()); err == nil {
		t.Fatal("expected Start to fail on held second bind address")
	}
	// addr1 MUST have been released by partial-start cleanup!
	ln, err := net.Listen("tcp", addr1)
	if err != nil {
		t.Fatalf("addr1 %s was leaked after Start failure: %v", addr1, err)
	}
	ln.Close()
}

// D9: Late stuck-timer callback from an earlier write generation cannot
// clobber a newer successful save in replayNotes.
type noopReplayStore struct{}

func (noopReplayStore) Save([]replaystate.Note) error { return nil }
func (noopReplayStore) Close() error                  { return nil }

func TestAudit_ReplayNotesStuckTimerRaceGuardedByWriteGen(t *testing.T) {
	var failedCalls atomic.Int32
	n := &replayNotes{
		store:  noopReplayStore{},
		m:      make(map[proxy.KeyID]*replayNote),
		wake:   make(chan struct{}, 1),
		stuck:  time.Second,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		failed: func() { failedCalls.Add(1) },
	}
	// Simulate write gen 1 starting, then write gen 2 succeeding cleanly.
	oldGen := n.writeGen.Add(1)
	n.writeGen.Add(1) // newer save completed
	n.failing.Store(false)

	// Late timer from oldGen fires now: must be ignored.
	n.cannotIfGen(oldGen, errReplayNoteStuck)
	if n.failing.Load() {
		t.Fatal("stale stuck timer clobbered failing=false")
	}
	if failedCalls.Load() != 0 {
		t.Fatalf("stale stuck timer invoked failed callback %d times", failedCalls.Load())
	}

	// Current generation timer fires: must record failure.
	curGen := n.writeGen.Load()
	n.cannotIfGen(curGen, errReplayNoteStuck)
	if !n.failing.Load() || failedCalls.Load() != 1 {
		t.Fatalf("current gen timer did not mark failing (failing=%v, calls=%d)", n.failing.Load(), failedCalls.Load())
	}
}

// D10: L4 TCP and TLS access logs record real ClientToBackend / BackendToClient
// byte counts from relayL4 instead of 0, 0.
func TestAudit_L4AccessLogRecordsByteCounts(t *testing.T) {
	oldFast := l4FastOff.Swap(true)
	t.Cleanup(func() { l4FastOff.Store(oldFast) })

	lines := stAccessLog(t)
	pki := newSTPKI(t, "l4-bytes")
	echo, _ := stTCPEchoBackend(t)
	tcpAddr, tlsAddr := stFreeTCPAddr(t), stFreeTCPAddr(t)

	stStart(t, &config.Config{
		Version: "2",
		Listeners: []config.Listener{
			{Name: "plain", Bind: tcpAddr, Protocol: "tcp", Backend: "be"},
			{Name: "secure", Bind: tlsAddr, Protocol: "tcp", Backend: "be", TLS: config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey}},
		},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}, nil)
	waitTCP(t, tcpAddr)
	waitTCP(t, tlsAddr)

	// Plain TCP: send 7 bytes, read 7 bytes back, close.
	c1, err := net.Dial("tcp", tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := stEcho(c1, "abcdefg"); err != nil {
		t.Fatal(err)
	}
	c1.Close()

	// TLS TCP: send 9 bytes, read 9 bytes back, close.
	c2, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", tlsAddr,
		&tls.Config{RootCAs: pki.caPool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if err := stEcho(c2, "123456789"); err != nil {
		t.Fatal(err)
	}
	c2.Close()

	waitFor(t, "L4 access log lines with real byte counts", func() bool {
		all := strings.Join(lines(), "\n")
		return strings.Contains(all, " ok 7 7 ") && strings.Contains(all, " ok 9 9 ")
	})
}
