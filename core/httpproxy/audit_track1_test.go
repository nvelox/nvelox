package httpproxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/tlsutil"
	"nvelox/lb"
)

// SEC-NV-1: clientAuthOK must fail closed whenever client_auth is configured
// and either the policy failed to load, r.TLS == nil, or !r.TLS.HandshakeComplete.
func TestSECNV1_ClientAuthOKFailClosed(t *testing.T) {
	pki := newCAPKI(t, "sec-nv-1-ca")
	s := mtlsSite(t, pki, "mtls", []string{"a.test"}, true, "require", pki.caPath)
	ca, err := tlsutil.LoadClientAuth(*s.Listener.TLS)
	if err != nil {
		t.Fatal(err)
	}
	s.Listener.ClientAuth = ca

	g := NewBindGroup("127.0.0.1:0", "https")
	g.AddSite(s)
	ss := g.sites.Load()

	// 1. r.TLS == nil must be rejected.
	reqNilTLS := httptest.NewRequest(http.MethodGet, "https://a.test/", nil)
	reqNilTLS.TLS = nil
	if g.clientAuthOK(ss, s, reqNilTLS) {
		t.Fatal("clientAuthOK allowed r.TLS == nil when client_auth is configured")
	}

	// 2. r.TLS.HandshakeComplete == false must be rejected even with certs attached.
	cert := pki.clientCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	reqIncomplete := httptest.NewRequest(http.MethodGet, "https://a.test/", nil)
	reqIncomplete.TLS = &tls.ConnectionState{
		HandshakeComplete: false,
		ServerName:        "a.test",
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	if g.clientAuthOK(ss, s, reqIncomplete) {
		t.Fatal("clientAuthOK allowed !HandshakeComplete when client_auth is configured")
	}

	// 3. Configured client_auth with missing policy (ca == nil) must fail closed even on r.TLS == nil.
	sBroken := mtlsSite(t, pki, "broken", []string{"b.test"}, false, "require", pki.caPath)
	sBroken.Listener.ClientAuth = nil
	if g.clientAuthOK(ss, sBroken, reqNilTLS) {
		t.Fatal("clientAuthOK allowed configured client_auth with nil policy and nil r.TLS")
	}

	// 4. Complete handshake with valid verified cert passes.
	reqValid := httptest.NewRequest(http.MethodGet, "https://a.test/", nil)
	reqValid.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		ServerName:        "a.test",
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	if !g.clientAuthOK(ss, s, reqValid) {
		t.Fatal("clientAuthOK rejected valid completed handshake")
	}
}

// SEC-NV-1: Rotating client_ca or enabling client_auth on ReplaceSites rotates
// TLS session ticket keys so a pre-reload session ticket cannot resume past
// the updated mTLS rules.
func TestSECNV1_SessionTicketRotationOnCAReload(t *testing.T) {
	ca1 := newCAPKI(t, "ticket-ca1")
	ca2 := newCAPKI(t, "ticket-ca2")
	addr := freeAddr(t)

	// Start with client_auth: require using ca1.
	g := startGroup(t, addr, mtlsSite(t, ca1, "a", []string{"a.test"}, true, "require", ca1.caPath))
	cert1 := ca1.clientCert(t)
	cert2 := ca2.clientCert(t)

	cache := tls.NewLRUClientSessionCache(8)
	dialAndGet := func(cert *tls.Certificate, maxVer uint16) (int, bool, error) {
		tcfg := &tls.Config{
			RootCAs:            ca1.pool,
			ServerName:         "a.test",
			ClientSessionCache: cache,
			MaxVersion:         maxVer,
		}
		if cert != nil {
			tcfg.Certificates = []tls.Certificate{*cert}
		}
		tr := &http.Transport{
			TLSClientConfig:   tcfg,
			DisableKeepAlives: true,
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/", nil)
		req.Host = "a.test"
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, false, err
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode, resp.TLS != nil && resp.TLS.DidResume, nil
	}

	// First request obtains a session ticket; second resumes it.
	code, _, err := dialAndGet(&cert1, tls.VersionTLS13)
	if err != nil || code != http.StatusOK {
		t.Fatalf("initial mTLS request: code=%d err=%v", code, err)
	}
	code, resumed, err := dialAndGet(&cert1, tls.VersionTLS13)
	if err != nil || code != http.StatusOK || !resumed {
		t.Fatalf("pre-reload resumption: code=%d resumed=%v err=%v", code, resumed, err)
	}

	epochBefore := g.caEpoch.Load()

	// Rotate client_ca from ca1 -> ca2 (keeping server cert from ca1).
	if err := g.ReplaceSites([]*HTTPServer{mtlsSite(t, ca1, "a", []string{"a.test"}, true, "require", ca2.caPath)}); err != nil {
		t.Fatalf("ReplaceSites: %v", err)
	}
	if g.caEpoch.Load() <= epochBefore {
		t.Fatalf("caEpoch did not advance on CA rotation: before=%d after=%d", epochBefore, g.caEpoch.Load())
	}

	// Pre-reload ticket with cert1 must NOT resume or succeed.
	if code, resumed, err := dialAndGet(&cert1, tls.VersionTLS13); err == nil && code == http.StatusOK {
		t.Fatalf("revoked cert1 succeeded after CA rotation (resumed=%v)", resumed)
	}

	// cert2 must perform a full (non-resumed) handshake and succeed.
	code, resumed, err = dialAndGet(&cert2, tls.VersionTLS13)
	if err != nil || code != http.StatusOK {
		t.Fatalf("cert2 after CA rotation: code=%d err=%v", code, err)
	}
	if resumed {
		t.Fatal("cert2 unexpectedly resumed a pre-reload session ticket")
	}
}

// SEC-NV-3: parseValidHostHeader, siteForHost, stripHostPort, BindGroup.ServeHTTP,
// and HTTPServer.ServeHTTP must reject malformed / bracket-truncated Host headers
// with 400 Bad Request while preserving valid IPv6 and host:port forms.
func TestSECNV3_HostValidationAndBracketTruncation(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"example.com", "example.com"},
		{"example.com:443", "example.com"},
		{"sub.example.com.", "sub.example.com."},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]", "::1"},
		{"[::1]:8443", "::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
	}
	for _, tc := range valid {
		got, ok := parseValidHostHeader(tc.raw)
		if !ok || got != tc.want {
			t.Errorf("parseValidHostHeader(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
		}
	}

	invalid := []string{
		"[admin.internal]",
		"[admin.internal]evil.com",
		"[admin.internal]:80",
		"[::1]evil.com",
		"[::1]:80/evil",
		"[::1]:abc",
		"[::1]:99999",
		"[::1]:",
		"[127.0.0.1]",
		"[fe80::1%eth0]",
		"example.com/path",
		`example.com\path`,
		"example.com?q=1",
		"example.com#frag",
		"user@example.com",
		"example.com bad",
		"example.com\r\n",
		"example.com\x00",
		"example.com\x7f",
		"foo[bar]",
		"foo]bar",
		":8080",
		"example.com:",
		"example.com:65536",
		"::1",
		"2001:db8::1",
	}
	for _, raw := range invalid {
		if got, ok := parseValidHostHeader(raw); ok {
			t.Errorf("parseValidHostHeader(%q) = (%q, true), want invalid", raw, got)
		}
	}

	// Router must not match admin.internal via bracket truncation.
	r := NewRouter([]config.RouteConfig{
		{Match: config.RouteMatch{Host: "admin.internal"}, Backend: "admin"},
		{Match: config.RouteMatch{Host: "[::1]"}, Backend: "v6"},
	}, "default")
	if res := r.MatchFull("[admin.internal]evil.com", "/"); res != nil {
		t.Fatalf("Router matched malformed bracketed host: %+v", res)
	}
	if res := r.MatchFull("[::1]evil.com", "/"); res != nil {
		t.Fatalf("Router matched trailing-garbage IPv6 host: %+v", res)
	}
	if res := r.MatchFull("[::1]:8443", "/"); res == nil || res.Backend != "v6" {
		t.Fatalf("Router failed valid IPv6 host with port: %+v", res)
	}

	// BindGroup.ServeHTTP and HTTPServer.ServeHTTP must return 400 Bad Request.
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")
	backends := map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}}
	balancers := map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})}

	adminSite := NewHTTPServer(&ListenerConfig{
		Name: "admin", Addr: ":0", Protocol: "http", Backend: "be",
		ServerNames: []string{"admin.internal"},
	}, balancers, backends, nil, nil, nil, nil, nil)
	defSite := NewHTTPServer(&ListenerConfig{
		Name: "default", Addr: ":0", Protocol: "http", Backend: "be",
		ServerNames: []string{"public.example"}, DefaultServer: true,
	}, balancers, backends, nil, nil, nil, nil, nil)

	g := NewBindGroup(":0", "http")
	g.AddSite(adminSite)
	g.AddSite(defSite)

	for _, badHost := range []string{
		"[admin.internal]evil.com",
		"[::1]evil.com",
		"public.example/secret",
		"public.example@evil",
		"public.example bad",
		"public.example\x07",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("BindGroup.ServeHTTP(Host=%q): status=%d, want 400", badHost, rec.Code)
		}

		rec2 := httptest.NewRecorder()
		defSite.ServeHTTP(rec2, req)
		if rec2.Code != http.StatusBadRequest {
			t.Errorf("HTTPServer.ServeHTTP(Host=%q): status=%d, want 400", badHost, rec2.Code)
		}
	}
}

// SEC-NV-4: applyForwardedHeaders unconditionally strips X-Original-URL and
// X-Rewrite-URL (even from trusted proxies), and CacheKey/CacheKeyForHTTPRequest
// isolate forwarding headers without breaking encoding suffix or prefix purge.
func TestSECNV4_StripRewriteHeadersAndForwardedCacheKey(t *testing.T) {
	// 1. Trusted proxy must still have X-Original-URL and X-Rewrite-URL stripped.
	s := NewHTTPServer(&ListenerConfig{
		Name:           "trusted-edge",
		Addr:           ":0",
		Protocol:       "http",
		TrustedProxies: []string{"10.0.0.0/8"},
	}, nil, nil, nil, nil, nil, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "http://app.test/public", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	req.Header.Set("X-Original-URL", "/admin/delete")
	req.Header.Set("X-Rewrite-URL", "/admin/delete")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Forwarded-Host", "tenant-a.test")

	dst := req.Header.Clone()
	s.applyForwardedHeaders(dst, req)
	if v := dst.Get("X-Original-URL"); v != "" {
		t.Fatalf("X-Original-URL leaked through trusted proxy: %q", v)
	}
	if v := dst.Get("X-Rewrite-URL"); v != "" {
		t.Fatalf("X-Rewrite-URL leaked through trusted proxy: %q", v)
	}
	if dst.Get("X-Forwarded-Host") != "tenant-a.test" {
		t.Fatalf("X-Forwarded-Host from trusted proxy should remain, got %q", dst.Get("X-Forwarded-Host"))
	}

	// 2. Cache keys must vary by X-Forwarded-Host, X-Forwarded-Proto,
	// X-Forwarded-Prefix, and Forwarded, while keeping |<enc> suffix and
	// /prefix purge compatibility.
	baseReq := httptest.NewRequest(http.MethodGet, "http://app.test/api/items?p=1", nil)
	baseReq.Header.Set("Accept-Encoding", "gzip")
	kBase := CacheKeyForHTTPRequest(baseReq, []string{"gzip"})
	if !strings.HasSuffix(kBase, "|gzip") {
		t.Fatalf("base key missing |gzip suffix: %q", kBase)
	}
	if !keyMatchesPrefix(kBase, "/api/") {
		t.Fatalf("base key failed prefix match: %q", kBase)
	}

	headers := [][2]string{
		{"X-Forwarded-Host", "evil.test"},
		{"X-Forwarded-Proto", "https"},
		{"X-Forwarded-Prefix", "/v2"},
		{"Forwarded", "host=evil.test;proto=https"},
	}
	seen := map[string]string{"base": kBase}
	for _, kv := range headers {
		r := baseReq.Clone(t.Context())
		r.Header.Set(kv[0], kv[1])
		k := CacheKeyForHTTPRequest(r, []string{"gzip"})
		if k == kBase {
			t.Errorf("%s=%s collided with base cache key %q", kv[0], kv[1], kBase)
		}
		if !strings.HasSuffix(k, "|gzip") {
			t.Errorf("%s key lost |gzip suffix: %q", kv[0], k)
		}
		if !keyMatchesPrefix(k, "/api/") {
			t.Errorf("%s key broke /api/ prefix purge match: %q", kv[0], k)
		}
		for prevName, prevKey := range seen {
			if prevKey == k {
				t.Errorf("%s key collided with %s key: %q", kv[0], prevName, k)
			}
		}
		seen[kv[0]] = k
	}

	// Fast-path CacheKeyForRequestValues must match CacheKeyForHTTPRequest identically.
	multiReq := httptest.NewRequest(http.MethodGet, "http://app.test/api/items?p=1", nil)
	multiReq.Header.Add("Accept-Encoding", "identity")
	multiReq.Header.Add("Accept-Encoding", "br")
	multiReq.Header.Set("X-Forwarded-Host", "tenant.test")
	multiReq.Header.Set("X-Forwarded-Proto", "https")
	algs := []string{"br", "gzip"}
	kSlow := CacheKeyForHTTPRequest(multiReq, algs)
	kFast := CacheKeyForRequestValues(
		multiReq.Method, multiReq.Host, multiReq.URL.EscapedPath(), multiReq.URL.RawQuery,
		multiReq.Header.Values("Accept-Encoding"),
		multiReq.Header.Values("X-Forwarded-Host"),
		multiReq.Header.Values("X-Forwarded-Proto"),
		multiReq.Header.Values("X-Forwarded-Prefix"),
		multiReq.Header.Values("Forwarded"),
		algs,
	)
	if kSlow != kFast {
		t.Fatalf("slow/fast cache keys diverged: slow=%q fast=%q", kSlow, kFast)
	}

	// ShouldSkipCache must catch Pragma: no-cache and empty-first Authorization.
	rPragma := httptest.NewRequest(http.MethodGet, "http://app.test/page", nil)
	rPragma.Header.Add("Pragma", "public")
	rPragma.Header.Add("Pragma", "no-cache")
	if !ShouldSkipCache(rPragma) {
		t.Fatal("ShouldSkipCache missed second-line Pragma: no-cache")
	}
	rAuth := httptest.NewRequest(http.MethodGet, "http://app.test/page", nil)
	rAuth.Header.Add("Authorization", "")
	rAuth.Header.Add("Authorization", "Bearer secret")
	if !ShouldSkipCache(rAuth) {
		t.Fatal("ShouldSkipCache missed empty-first multi-line Authorization")
	}
}

// PERF-NV-2: NewHTTPServer builds transports ONLY for backends referenced by
// Listener.Backend and Listener.Routes[*].Backend, and BindGroup caches
// siteClientConfig per (site, caEpoch) across reloads where mTLS did not change.
func TestPERFNV2_ReferencedTransportsAndCachedSiteClientConfig(t *testing.T) {
	backends := map[string]*config.Backend{
		"used-default": {Name: "used-default", Servers: []string{"10.0.0.1:80"}},
		"used-route": {
			Name:       "used-route",
			Servers:    []string{"10.0.0.2:443"},
			BackendTLS: config.BackendTLSConfig{Enabled: true, Insecure: true},
		},
		"unused-plain": {Name: "unused-plain", Servers: []string{"10.0.0.3:80"}},
		"unused-tls": {
			Name:       "unused-tls",
			Servers:    []string{"10.0.0.4:443"},
			BackendTLS: config.BackendTLSConfig{Enabled: true, Insecure: true},
		},
		"unused-h3": {
			Name:       "unused-h3",
			Protocol:   "h3",
			Servers:    []string{"10.0.0.5:443"},
			BackendTLS: config.BackendTLSConfig{Enabled: true, Insecure: true},
		},
	}
	l := &ListenerConfig{
		Name:     "site-a",
		Addr:     ":0",
		Protocol: "http",
		Backend:  "used-default",
		Routes: []config.RouteConfig{
			{Match: config.RouteMatch{PathPrefix: "/tls"}, Backend: "used-route"},
		},
	}
	s := NewHTTPServer(l, nil, backends, nil, nil, nil, nil, nil)
	defer s.Close()

	if _, ok := s.plainTransports["used-default"]; !ok {
		t.Fatal("missing plain transport for referenced default backend")
	}
	if _, ok := s.backendTransports["used-route"]; !ok {
		t.Fatal("missing TLS transport for referenced route backend")
	}
	if _, ok := s.plainTransports["unused-plain"]; ok {
		t.Fatal("built plain transport for unreferenced backend")
	}
	if _, ok := s.backendTransports["unused-tls"]; ok {
		t.Fatal("built TLS transport for unreferenced backend")
	}
	if _, ok := s.h3Transports["unused-h3"]; ok {
		t.Fatal("built H3 transport for unreferenced backend")
	}

	// Verify BindGroup caches siteClientConfig per (site, caEpoch).
	ca1 := newCAPKI(t, "cache-cfg-ca1")
	ca2 := newCAPKI(t, "cache-cfg-ca2")
	g := NewBindGroup(":0", "https")
	g.AddSite(mtlsSite(t, ca1, "mtls-a", []string{"a.test"}, true, "require", ca1.caPath))
	if _, err := g.buildTLSConfig(); err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	cfg1 := g.pickSiteCert("a.test").clientCfg
	epoch1 := g.caEpoch.Load()
	if cfg1 == nil {
		t.Fatal("expected non-nil clientCfg for mTLS site")
	}

	// Reload with identical client_auth & client_ca: caEpoch stays constant and
	// cached clientCfg pointer is reused without re-cloning tlsBase.
	if err := g.ReplaceSites([]*HTTPServer{mtlsSite(t, ca1, "mtls-a", []string{"a.test"}, true, "require", ca1.caPath)}); err != nil {
		t.Fatalf("ReplaceSites (same CA): %v", err)
	}
	cfg2 := g.pickSiteCert("a.test").clientCfg
	if g.caEpoch.Load() != epoch1 {
		t.Fatalf("caEpoch changed on unchanged mTLS reload: %d -> %d", epoch1, g.caEpoch.Load())
	}
	if cfg2 != cfg1 {
		t.Fatal("expected cached clientCfg pointer reuse when mTLS config did not change")
	}

	// Reload with different CA: caEpoch advances and fresh clientCfg is built.
	if err := g.ReplaceSites([]*HTTPServer{mtlsSite(t, ca1, "mtls-a", []string{"a.test"}, true, "require", ca2.caPath)}); err != nil {
		t.Fatalf("ReplaceSites (new CA): %v", err)
	}
	cfg3 := g.pickSiteCert("a.test").clientCfg
	if g.caEpoch.Load() <= epoch1 {
		t.Fatalf("caEpoch did not advance on CA change: %d", g.caEpoch.Load())
	}
	if cfg3 == cfg1 || cfg3 == nil {
		t.Fatal("expected fresh clientCfg after CA change")
	}
}

type mockConnLimiter struct {
	limit    int64
	inUse    atomic.Int64
	acquired atomic.Int64
	rejected atomic.Int64
}

func (m *mockConnLimiter) Acquire() bool {
	for {
		cur := m.inUse.Load()
		if cur >= m.limit {
			m.rejected.Add(1)
			return false
		}
		if m.inUse.CompareAndSwap(cur, cur+1) {
			m.acquired.Add(1)
			return true
		}
	}
}

func (m *mockConnLimiter) Release() {
	m.inUse.Add(-1)
}

type mockCircuitBreaker struct {
	allow    atomic.Bool
	allows   atomic.Int64
	success  atomic.Int64
	failures atomic.Int64
	releases atomic.Int64
}

func (m *mockCircuitBreaker) Allow() bool {
	m.allows.Add(1)
	return m.allow.Load()
}
func (m *mockCircuitBreaker) RecordSuccess() { m.success.Add(1) }
func (m *mockCircuitBreaker) RecordFailure() { m.failures.Add(1) }
func (m *mockCircuitBreaker) Release()       { m.releases.Add(1) }

// BUG-NV-3: SWR background refreshes must enforce ConnLimiters and CircuitBreakers,
// and HTTPServer.Close() must drain in-flight requests + SWR refreshes before
// closing h3Transports, while DetachIPRateLimiter/AdoptIPRateLimiter preserve state.
func TestBUGNV3_SWRControlsH3DrainAndIPRateLimiterTransfer(t *testing.T) {
	// 1. SWR enforces CircuitBreaker and ConnLimiter.
	var hits atomic.Int64
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=1, stale-while-revalidate=60")
		fmt.Fprintf(w, "v%d", n)
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	cl := &mockConnLimiter{limit: 1}
	cb := &mockCircuitBreaker{}
	cb.allow.Store(false) // open circuit breaker

	respectOrigin := true
	s := NewHTTPServer(
		&ListenerConfig{
			Name:     "swr-site",
			Addr:     ":0",
			Protocol: "http",
			Backend:  "be",
			Cache:    config.CacheConfig{Enabled: true, RespectOriginHeaders: &respectOrigin, StatusHeader: true},
		},
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
		map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
		nil,
		map[string]ConnLimiterI{"be": cl},
		nil, nil,
		map[string]CircuitBreakerI{"be": cb},
	)
	defer s.Close()

	// Seed a stale-while-revalidate entry directly.
	now := time.Now()
	key := CacheKeyWithEncoding(http.MethodGet, "swr.test", "/item", "", "identity")
	s.ResponseCache.Put(key, &CacheEntry{
		StatusCode: http.StatusOK,
		Headers:    http.Header{"Content-Type": {"text/plain"}},
		Body:       []byte("stale"),
		CreatedAt:  now.Add(-5 * time.Second),
		FreshUntil: now.Add(-2 * time.Second),
		ExpiresAt:  now.Add(-2 * time.Second),
		StaleUntil: now.Add(60 * time.Second),
	})

	// Request triggers SWR refresh while circuit breaker is open -> blocked!
	req := httptest.NewRequest(http.MethodGet, "http://swr.test/item", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Body.String() != "stale" {
		t.Fatalf("expected stale body, got %q", rec.Body.String())
	}

	// Wait for background refresh goroutine to finish.
	deadline := time.Now().Add(2 * time.Second)
	for cb.allows.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cb.allows.Load() == 0 {
		t.Fatal("SWR background refresh did not consult CircuitBreaker.Allow()")
	}
	if hits.Load() != 0 {
		t.Fatalf("SWR hit backend %d times despite open circuit breaker", hits.Load())
	}
	// Ensure ConnLimiter slot was released after CB rejection.
	deadline = time.Now().Add(2 * time.Second)
	for cl.inUse.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cl.inUse.Load() != 0 {
		t.Fatalf("ConnLimiter leaked slot after CB rejection: inUse=%d", cl.inUse.Load())
	}

	// Now close circuit breaker, saturate ConnLimiter -> SWR must not hit backend.
	cb.allow.Store(true)
	if !cl.Acquire() {
		t.Fatal("failed to hold sole ConnLimiter slot")
	}
	rec2 := httptest.NewRecorder()
	s.ServeHTTP(rec2, req)
	deadline = time.Now().Add(2 * time.Second)
	for cl.rejected.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cl.Release()
	if cl.rejected.Load() == 0 {
		t.Fatal("SWR did not enforce ConnLimiter")
	}
	if hits.Load() != 0 {
		t.Fatalf("SWR hit backend %d times despite ConnLimiter saturation", hits.Load())
	}

	// With both ConnLimiter and CircuitBreaker allowing, SWR succeeds and records success.
	rec3 := httptest.NewRecorder()
	s.ServeHTTP(rec3, req)
	deadline = time.Now().Add(2 * time.Second)
	for cb.success.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cb.success.Load() != 1 || hits.Load() != 1 {
		t.Fatalf("expected 1 SWR refresh success (cb.success=%d hits=%d)", cb.success.Load(), hits.Load())
	}

	// 2. Verify Close() waits for inflight requests before marking h3Closed.
	sDrain := NewHTTPServer(&ListenerConfig{
		Name: "drain-site", Addr: ":0", Protocol: "http",
		IPRateLimit: config.IPRateLimitConfig{RequestsPerSecond: 1, Burst: 2},
	}, nil, nil, nil, nil, nil, nil, nil)

	sDrain.beginInflight()
	sDrain.Close() // must not block, must defer h3Closed while inflight > 0
	sDrain.inflightMu.Lock()
	closedWhileInflight := sDrain.h3Closed
	sDrain.inflightMu.Unlock()
	if closedWhileInflight {
		t.Fatal("Close() closed h3Transports while an inflight request was still active")
	}
	sDrain.endInflight()
	sDrain.inflightMu.Lock()
	closedAfterDrain := sDrain.h3Closed
	sDrain.inflightMu.Unlock()
	if !closedAfterDrain {
		t.Fatal("h3Transports not closed after last inflight request drained")
	}

	// 3. Verify DetachIPRateLimiter / AdoptIPRateLimiter preserves token buckets across reload.
	oldSite := NewHTTPServer(&ListenerConfig{
		Name: "rl-site", Addr: ":0", Protocol: "http",
		IPRateLimit: config.IPRateLimitConfig{RequestsPerSecond: 0.1, Burst: 2},
	}, nil, nil, nil, nil, nil, nil, nil)
	if !oldSite.IPRateLimiter.Allow("198.51.100.7") || !oldSite.IPRateLimiter.Allow("198.51.100.7") {
		t.Fatal("expected initial burst of 2 to pass")
	}
	if oldSite.IPRateLimiter.Allow("198.51.100.7") {
		t.Fatal("expected 3rd request to be rate-limited before reload")
	}

	detached := oldSite.DetachIPRateLimiter()
	newSite := NewHTTPServer(&ListenerConfig{
		Name: "rl-site", Addr: ":0", Protocol: "http",
		IPRateLimit: config.IPRateLimitConfig{RequestsPerSecond: 0.1, Burst: 2},
	}, nil, nil, nil, nil, nil, nil, nil)
	newSite.AdoptIPRateLimiter(detached)
	oldSite.Close() // must NOT stop transferred IPRateLimiter
	defer newSite.Close()

	// Concurrent reads on both oldSite (in-flight) and newSite must be race-free
	// and preserve the exhausted bucket for 198.51.100.7.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if newSite.IPRateLimiter.Allow("198.51.100.7") {
				t.Errorf("rate-limited IP unexpectedly passed after IPRateLimiter adoption")
			}
			_ = oldSite.IPRateLimiter.Allow("198.51.100.8")
		}()
	}
	wg.Wait()
}
