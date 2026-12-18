package core

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/lb"
)

// SEC-NV-1: Engine.Reload on an L4 TCP-TLS listener must re-verify active
// mTLS connections and immediately close any connection whose client cert
// no longer verifies against the reloaded CA pool, or that has no client cert
// when client_auth transitions to "require".
func TestSECNV1_L4TLSActiveConnRevokedOnReload(t *testing.T) {
	ca1 := newSTPKI(t, "l4-reload-ca1")
	ca2 := newSTPKI(t, "l4-reload-ca2")
	echo, _ := stTCPEchoBackend(t)
	addr := stFreeTCPAddr(t)

	// Part A: Active connection authenticated with CA1 is closed when Reload switches ClientCA to CA2.
	cfg1 := &config.Config{
		Listeners: []config.Listener{{
			Name: "l4mtls", Bind: addr, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: ca1.srvCert, Key: ca1.srvKey, ClientAuth: "require", ClientCA: ca1.caPath},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	e := stStart(t, cfg1, nil)

	c1, err := stTLSDial(addr, &tls.Config{
		RootCAs:      ca1.caPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{ca1.clientCert(t, "alice")},
	})
	if err != nil {
		t.Fatalf("dial with ca1 cert: %v", err)
	}
	defer c1.Close()
	if err := stEcho(c1, "before-reload"); err != nil {
		t.Fatalf("echo before reload: %v", err)
	}

	// Reload: rotate ClientCA to ca2.
	cfg2 := &config.Config{
		Listeners: []config.Listener{{
			Name: "l4mtls", Bind: addr, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: ca1.srvCert, Key: ca1.srvKey, ClientAuth: "require", ClientCA: ca2.caPath},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	if err := e.Reload(cfg2); err != nil {
		t.Fatalf("Reload to ca2: %v", err)
	}

	// The previously active c1 must be closed by Reload.
	c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("active L4 TLS connection with revoked CA1 cert remained open after Reload")
	}

	// A new connection with ca2 cert succeeds.
	c2, err := stTLSDial(addr, &tls.Config{
		RootCAs:      ca1.caPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{ca2.clientCert(t, "bob")},
	})
	if err != nil {
		t.Fatalf("dial with ca2 cert after reload: %v", err)
	}
	defer c2.Close()
	if err := stEcho(c2, "after-reload"); err != nil {
		t.Fatalf("echo with ca2 cert after reload: %v", err)
	}

	// Reload with the SAME ca2: active c2 must STAY open!
	if err := e.Reload(cfg2); err != nil {
		t.Fatalf("idempotent Reload: %v", err)
	}
	if err := stEcho(c2, "still-open"); err != nil {
		t.Fatalf("valid active connection closed on idempotent Reload: %v", err)
	}

	// Part B: Active connection without client cert when listener transitions
	// from client_auth: "" -> "require" must be closed on Reload.
	addr2 := stFreeTCPAddr(t)
	cfgNone := &config.Config{
		Listeners: []config.Listener{{
			Name: "l4upgrade", Bind: addr2, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: ca1.srvCert, Key: ca1.srvKey},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	e2 := stStart(t, cfgNone, nil)
	cNoCert, err := stTLSDial(addr2, &tls.Config{RootCAs: ca1.caPool, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("dial without cert: %v", err)
	}
	defer cNoCert.Close()
	if err := stEcho(cNoCert, "hello"); err != nil {
		t.Fatalf("echo before mTLS transition: %v", err)
	}

	cfgRequire := &config.Config{
		Listeners: []config.Listener{{
			Name: "l4upgrade", Bind: addr2, Protocol: "tcp", Backend: "be",
			TLS: config.TLSConfig{Cert: ca1.srvCert, Key: ca1.srvKey, ClientAuth: "require", ClientCA: ca1.caPath},
		}},
		Backends: []config.Backend{{Name: "be", Servers: []string{echo}}},
	}
	if err := e2.Reload(cfgRequire); err != nil {
		t.Fatalf("Reload to require: %v", err)
	}
	cNoCert.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cNoCert.Read(buf); err == nil {
		t.Fatal("active unauthenticated L4 TLS connection remained open after transition to client_auth=require")
	}
}

// PERF-NV-3: Sharded udpSessionLimiter enforces global and per-IP caps
// accurately without races under heavy concurrent acquire/release/count load.
func TestPERFNV3_UDPSessionLimiterShardedRace(t *testing.T) {
	const (
		maxTotal = 64
		maxPerIP = 4
		workers  = 16
		iters    = 300
	)
	lim := newUDPSessionLimiter(maxTotal, maxPerIP)

	ips := make([]netip.Addr, 32)
	for i := range ips {
		if i%2 == 0 {
			ips[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		} else {
			ips[i] = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i + 1)})
		}
	}

	var maxSeenTotal atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ip := ips[(id*7+i)%len(ips)]
				if reason := lim.acquire(ip); reason == "" {
					tot, forIP := lim.count(ip)
					for {
						prev := maxSeenTotal.Load()
						if int64(tot) <= prev || maxSeenTotal.CompareAndSwap(prev, int64(tot)) {
							break
						}
					}
					if tot > maxTotal {
						t.Errorf("total exceeded maxTotal: %d > %d", tot, maxTotal)
					}
					if forIP > maxPerIP {
						t.Errorf("perIP(%s) exceeded maxPerIP: %d > %d", ip, forIP, maxPerIP)
					}
					lim.release(ip)
				} else if reason != udpDropSessionLimit && reason != udpDropSourceLimit {
					t.Errorf("unexpected drop reason: %q", reason)
				}
			}
		}(w)
	}
	wg.Wait()

	if tot, _ := lim.count(ips[0]); tot != 0 {
		t.Fatalf("expected 0 total after drain, got %d", tot)
	}
	if n := lim.trackedIPs(); n != 0 {
		t.Fatalf("expected 0 tracked IPs across all shards after drain, got %d", n)
	}
}

// BUG-NV-2: ExpandListeners and joinTargetPort properly bracket IPv6 hosts
// while preserving wildcard ":<port>" and existing host:port targets.
func TestBUGNV2_IPv6PortRangeAndTargetBracketing(t *testing.T) {
	expanded, err := ExpandListeners([]config.Listener{
		{Name: "v6range", Bind: "[::1]:2000-2002", Protocol: "tcp", Backend: "be"},
		{Name: "wildrange", Bind: ":3000-3001", Protocol: "udp", Backend: "be"},
		{Name: "v4range", Bind: "127.0.0.1:4000-4001", Protocol: "tcp", Backend: "be"},
	})
	if err != nil {
		t.Fatalf("ExpandListeners: %v", err)
	}
	wantAddrs := []string{
		"[::1]:2000", "[::1]:2001", "[::1]:2002",
		":3000", ":3001",
		"127.0.0.1:4000", "127.0.0.1:4001",
	}
	if len(expanded) != len(wantAddrs) {
		t.Fatalf("expanded %d listeners, want %d", len(expanded), len(wantAddrs))
	}
	for i, want := range wantAddrs {
		if expanded[i].Addr != want {
			t.Errorf("listener %d (%s): Addr=%q, want %q", i, expanded[i].Name, expanded[i].Addr, want)
		}
		if _, _, err := net.SplitHostPort(expanded[i].Addr); err != nil {
			t.Errorf("listener %d Addr=%q fails SplitHostPort: %v", i, expanded[i].Addr, err)
		}
	}

	targetCases := []struct {
		target string
		port   int
		want   string
	}{
		{"2001:db8::1", 8080, "[2001:db8::1]:8080"},
		{"::1", 443, "[::1]:443"},
		{"[2001:db8::1]", 8080, "[2001:db8::1]:8080"},
		{"[2001:db8::1]:9000", 8080, "[2001:db8::1]:9000"},
		{"10.0.0.1", 80, "10.0.0.1:80"},
		{"10.0.0.1:9000", 80, "10.0.0.1:9000"},
		{"backend.internal", 8443, "backend.internal:8443"},
	}
	for _, tc := range targetCases {
		if got := joinTargetPort(tc.target, tc.port); got != tc.want {
			t.Errorf("joinTargetPort(%q, %d) = %q, want %q", tc.target, tc.port, got, tc.want)
		}
	}
}

// BUG-NV-3 (Engine side): Engine.Reload preserves per-IP rate limiter buckets
// when IPRateLimit config is unchanged and replaces them when config changes.
func TestBUGNV3_EngineReloadPreservesIPRateLimiter(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")
	addr := stFreeTCPAddr(t)

	mkCfg := func(burst int) *config.Config {
		return &config.Config{
			Listeners: []config.Listener{{
				Name: "web", Bind: addr, Protocol: "http", Backend: "be",
				IPRateLimit: config.IPRateLimitConfig{RequestsPerSecond: 0.05, Burst: burst},
			}},
			Backends: []config.Backend{{Name: "be", Servers: []string{target}}},
		}
	}

	e := stStart(t, mkCfg(2), nil)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	getCode := func() int {
		resp, err := client.Get("http://" + addr + "/")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	if c1, c2, c3 := getCode(), getCode(), getCode(); c1 != 200 || c2 != 200 || c3 != 429 {
		t.Fatalf("before reload: got (%d, %d, %d), want (200, 200, 429)", c1, c2, c3)
	}

	// Reload with unchanged IPRateLimit: exhausted bucket must stay exhausted!
	if err := e.Reload(mkCfg(2)); err != nil {
		t.Fatalf("Reload (same IPRateLimit): %v", err)
	}
	if code := getCode(); code != http.StatusTooManyRequests {
		t.Fatalf("after reload with unchanged IPRateLimit: status=%d, want 429", code)
	}

	// Reload with changed IPRateLimit (burst 2 -> 3): fresh limiter allows new burst.
	if err := e.Reload(mkCfg(3)); err != nil {
		t.Fatalf("Reload (changed IPRateLimit): %v", err)
	}
	if code := getCode(); code != http.StatusOK {
		t.Fatalf("after reload with changed IPRateLimit: status=%d, want 200", code)
	}
}

// BUG-NV-4: Slow-path UDPPool updates atomic.Pointer[udpConn] on pool hit so
// backend replies go to the new clientConn (not a stale closed one), late close
// of old clientConn does not tear down the reused backend socket, and double
// (*UDPPool).Stop() does not panic.
func TestBUGNV4_UDPPoolAtomicClientConnAndDoubleStop(t *testing.T) {
	// 1. Concurrent multi-Stop must never panic.
	pool := NewUDPPool(time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pool.Stop()
		}()
	}
	wg.Wait()

	// 2. Slow-path UDPPool reuse updates session.clientConn atomically so
	// replies from backendConn reach clientConn2 after clientConn1 closes.
	bePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bePC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := bePC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = bePC.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()

	// Fake client sockets 1 and 2 on two distinct local listener sockets sharing
	// the same remote address key so UDPPool.Get hits on clientConn2.
	srvPC1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC1.Close()
	clientPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()

	e := NewEngine(&config.Config{})
	e.UDPPool = NewUDPPool(time.Minute)
	defer e.UDPPool.Stop()
	beAddr := bePC.LocalAddr().String()
	e.Balancers["be"] = lb.NewRoundRobin([]string{beAddr})
	e.Backends["be"] = &config.Backend{Name: "be", Servers: []string{beAddr}}
	e.publishBackends()

	srvUDPAddr := srvPC1.LocalAddr().(*net.UDPAddr)
	l := &ListenerConfig{
		Name:     "udp-pool-test",
		Addr:     srvUDPAddr.String(),
		Port:     srvUDPAddr.Port,
		Protocol: "udp",
		Backend:  "be",
	}
	e.Listeners = []*ListenerConfig{l}
	h := NewProxyEventHandler(e)

	sock1 := newUDPListenSock(srvPC1.(*net.UDPConn), h, false, false)
	clientAddr := clientPC.LocalAddr().(*net.UDPAddr)
	remoteAP := clientAddr.AddrPort()

	// First udpConn opens a new pooled session on sock1.
	uc1 := &udpConn{sock: sock1, remote: remoteAP, raddr: clientAddr}
	ctx1 := &ConnContext{
		Proto: "udp", DstPort: srvUDPAddr.Port, RealClientIP: clientAddr.IP.String(),
		listener: l, StartTime: time.Now(),
	}
	h.sessions.Store(uc1, ctx1)
	e.ActiveConns.Add(1)
	h.connectBackendUDP(uc1, ctx1, beAddr, e.Backends["be"], l)

	// Wait until backendConn is placed in UDPPool.
	poolKey := ""
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ctx1.Mu.Lock()
		poolKey = ctx1.poolKey
		ctx1.Mu.Unlock()
		if poolKey != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if poolKey == "" {
		t.Fatal("timed out waiting for initial UDPPool entry")
	}

	// Second udpConn uses a distinct open UDP socket (srvPC2) while sharing the
	// same logical listener port (laddr = srvUDPAddr) so UDPPool.Get hits.
	// Closing srvPC1 proves the backend reader goroutine writes through the
	// atomically updated session.clientConn (uc2) rather than stale uc1!
	srvPC2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC2.Close()
	sock2 := newUDPListenSock(srvPC2.(*net.UDPConn), h, false, false)
	sock2.laddr = srvUDPAddr
	uc2 := &udpConn{sock: sock2, remote: remoteAP, raddr: clientAddr}
	ctx2 := &ConnContext{
		Proto: "udp", DstPort: srvUDPAddr.Port, RealClientIP: clientAddr.IP.String(),
		listener: l, StartTime: time.Now(),
	}
	h.sessions.Store(uc2, ctx2)
	e.ActiveConns.Add(1)
	h.connectBackendUDP(uc2, ctx2, beAddr, e.Backends["be"], l)

	// Verify session.clientConn now points to uc2.
	sess := e.UDPPool.Get(poolKey)
	if sess == nil || sess.clientConn.Load() != uc2 {
		t.Fatalf("UDPPool.Get hit did not update session.clientConn to uc2")
	}

	// Close srvPC1 and tear down uc1 (simulating stale conn teardown); uc2's
	// session must survive and receive backend replies through srvPC2!
	_ = srvPC1.Close()
	h.OnClose(uc1, nil)

	// Send datagram on uc2 and verify echo reply arrives at clientPC!
	h.OnData(uc2, []byte("ping-v2"))
	clientPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	rbuf := make([]byte, 64)
	n, _, err := clientPC.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("backend reply did not reach client after UDPPool reuse: %v", err)
	}
	if got := string(rbuf[:n]); got != "echo:ping-v2" {
		t.Fatalf("got %q, want %q", got, "echo:ping-v2")
	}

	// Clean up uc2.
	h.OnClose(uc2, nil)
}
