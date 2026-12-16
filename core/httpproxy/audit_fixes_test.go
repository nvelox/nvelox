package httpproxy

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yookoala/gofast"

	"nvelox/config"
	"nvelox/core/acl"
	"nvelox/core/denylist"
	"nvelox/core/logging"
	"nvelox/core/sticky"
	"nvelox/lb"
)

// ============================================================================
// Section A: Cache fixes (TOCTOU, curSize accounting, poisoning, O(1) LRU)
// ============================================================================

func TestAudit_Cache_ReplaceNoDoubleDecrementAndExactSize(t *testing.T) {
	c := NewCache(100, time.Minute, nil)
	defer c.Stop()

	// Fill to 100 bytes: k1 (60B total) + k2 (40B total).
	c.Put("k1", &CacheEntry{StatusCode: 200, Body: make([]byte, 58), CreatedAt: time.Now()}) // 2+58=60
	c.Put("k2", &CacheEntry{StatusCode: 200, Body: make([]byte, 38), CreatedAt: time.Now()}) // 2+38=40

	// Replacing k1 with a 70B entry must remove old k1 BEFORE the eviction loop
	// (so old k1 cannot be evicted again and double-decremented), then evict k2.
	c.Put("k1", &CacheEntry{StatusCode: 200, Body: make([]byte, 68), CreatedAt: time.Now()}) // 2+68=70

	c.mu.Lock()
	curSize := c.curSize
	c.mu.Unlock()
	if curSize != 70 {
		t.Fatalf("curSize = %d, want 70 (double-decrement bug if < 70)", curSize)
	}
	if c.Len() != 1 || c.Get("k1") == nil || c.Get("k2") != nil {
		t.Fatalf("unexpected cache state after replace: len=%d k1=%v k2=%v", c.Len(), c.Get("k1") != nil, c.Get("k2") != nil)
	}
}

func TestAudit_Cache_ConcurrentExpiryGetPutNoDrift(t *testing.T) {
	c := NewCache(4096, 15*time.Millisecond, nil)
	defer c.Stop()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				key := fmt.Sprintf("k-%d", i%5)
				if i%3 == 0 {
					c.Put(key, &CacheEntry{StatusCode: 200, Body: []byte("payload-data"), CreatedAt: time.Now()})
				} else {
					_ = c.Get(key)
				}
				if i%40 == 0 {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}(g)
	}
	wg.Wait()

	c.mu.Lock()
	defer c.mu.Unlock()
	var sum int64
	for _, n := range c.entries {
		sum += n.size
	}
	if c.curSize != sum || c.curSize < 0 {
		t.Fatalf("curSize drifted: curSize=%d actualSum=%d entries=%d", c.curSize, sum, len(c.entries))
	}
}

func TestAudit_Cache_O1LRUEvictionOrder(t *testing.T) {
	// Capacity fits two 50-byte entries (key 2B + body 48B = 50B).
	c := NewCache(100, time.Minute, nil)
	defer c.Stop()

	c.Put("k1", &CacheEntry{StatusCode: 200, Body: make([]byte, 48), CreatedAt: time.Now()})
	c.Put("k2", &CacheEntry{StatusCode: 200, Body: make([]byte, 48), CreatedAt: time.Now()})

	// Touch k1 so k2 becomes the least-recently-used entry.
	if c.Get("k1") == nil {
		t.Fatal("expected k1 hit")
	}

	// Inserting k3 must evict LRU (k2) and retain MRU (k1).
	c.Put("k3", &CacheEntry{StatusCode: 200, Body: make([]byte, 48), CreatedAt: time.Now()})
	if c.Get("k2") != nil {
		t.Fatal("k2 (LRU) should have been evicted")
	}
	if c.Get("k1") == nil || c.Get("k3") == nil {
		t.Fatalf("k1 and k3 should remain: k1=%v k3=%v", c.Get("k1") != nil, c.Get("k3") != nil)
	}
}

func TestAudit_Cache_CaseInsensitiveMultiHeaderAndEncodingPoisoning(t *testing.T) {
	// Multi-header & mixed-case Cache-Control on request.
	req := httptest.NewRequest("GET", "http://example.test/x", nil)
	req.Header.Add("Cache-Control", "max-age=60")
	req.Header.Add("Cache-Control", "No-Cache")
	if !ShouldSkipCache(req) {
		t.Error("ShouldSkipCache missed mixed-case No-Cache in second header")
	}

	req2 := httptest.NewRequest("GET", "http://example.test/x", nil)
	req2.Header.Add("Cache-Control", "NO-STORE")
	if !ShouldSkipCache(req2) {
		t.Error("ShouldSkipCache missed uppercase NO-STORE")
	}

	// Multi-header & mixed-case Cache-Control and Vary on response.
	for _, tc := range []struct {
		name string
		hdr  http.Header
		skip bool
	}{
		{"second Cache-Control private", http.Header{"Cache-Control": {"public", "Private"}}, true},
		{"mixed-case No-Store", http.Header{"Cache-Control": {"max-age=60, No-Store"}}, true},
		{"second Vary Cookie", http.Header{"Vary": {"Accept-Encoding", "Cookie"}}, true},
		{"Vary Accept-Encoding only", http.Header{"Vary": {"Accept-Encoding", "accept-encoding"}}, false},
		{"Content-Encoding br", http.Header{"Content-Encoding": {"br"}}, true},
		{"Content-Encoding zstd", http.Header{"Content-Encoding": {"zstd"}}, true},
		{"Content-Encoding deflate", http.Header{"Content-Encoding": {"deflate"}}, true},
		{"Content-Encoding stacked gzip,br", http.Header{"Content-Encoding": {"gzip, br"}}, true},
		{"Content-Encoding gzip", http.Header{"Content-Encoding": {"gzip"}}, false},
		{"Content-Encoding identity", http.Header{"Content-Encoding": {"identity"}}, false},
		{"Content-Encoding absent", http.Header{}, false},
	} {
		if got := ShouldSkipCacheResponse(tc.hdr); got != tc.skip {
			t.Errorf("%s: ShouldSkipCacheResponse = %v, want %v", tc.name, got, tc.skip)
		}
	}

	// End-to-end: br response must not poison cache for gzip-only clients,
	// and a gzip response to an identity request must not poison the identity key.
	var mode atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("BROTLI-BYTES"))
		case 1:
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("UNEXPECTED-GZIP"))
		default:
			_, _ = w.Write([]byte("PLAIN-OK"))
		}
	}))
	defer backend.Close()

	s, addr := secCacheSite(t, &ListenerConfig{}, backend)
	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()

	// Mode 0: backend sends br -> must NOT be cached.
	mode.Store(0)
	secFetch(t, tr, "http://"+addr+"/doc", "gzip, br")
	if s.ResponseCache.Len() != 0 {
		t.Fatalf("br-encoded response was cached (%d entries)", s.ResponseCache.Len())
	}

	// Mode 1: client asks for identity (no gzip), misbehaving backend sends gzip -> must NOT be cached.
	mode.Store(1)
	secFetch(t, tr, "http://"+addr+"/doc", "")
	if s.ResponseCache.Len() != 0 {
		t.Fatalf("gzip response to identity client was cached (%d entries)", s.ResponseCache.Len())
	}

	// Mode 2: plain response IS cached cleanly.
	mode.Store(2)
	_, body := secFetch(t, tr, "http://"+addr+"/doc", "")
	if string(body) != "PLAIN-OK" || s.ResponseCache.Len() != 1 {
		t.Fatalf("plain response: body=%q entries=%d", body, s.ResponseCache.Len())
	}
}

// ============================================================================
// Section B: Fast-path parity (clientStatusIP(nil) fail-closed, RawPath clear)
// ============================================================================

func TestAudit_ClientStatusIP_NilFailsClosedOnAllowlist(t *testing.T) {
	s := &HTTPServer{
		IPAllowlist: acl.ParseIPMatchList([]string{"10.0.0.0/8"}),
	}
	if st := s.clientStatusIP(nil); st != http.StatusForbidden {
		t.Fatalf("clientStatusIP(nil) with allowlist = %d, want 403", st)
	}
	sNoAllow := &HTTPServer{
		IPDenylist: acl.ParseIPMatchList([]string{"10.0.0.0/8"}),
	}
	if st := sNoAllow.clientStatusIP(nil); st != 0 {
		t.Fatalf("clientStatusIP(nil) without allowlist = %d, want 0", st)
	}
}

func TestAudit_RewriteClearsRawPath(t *testing.T) {
	var gotURI string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.RequestURI
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	target := strings.TrimPrefix(backend.URL, "http://")
	l := &ListenerConfig{
		Name: "rw", Addr: ":0", Protocol: "http",
		Routes: []config.RouteConfig{{
			Match:   config.RouteMatch{PathPrefix: "/old/"},
			Backend: "be",
			Rewrite: config.RewriteConfig{Path: "/new/target"},
		}},
	}
	s := NewHTTPServer(l,
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
		map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
		nil, nil, nil, nil, nil)
	defer s.Close()

	// Send request with encoded slash in RawPath so RawPath != "".
	req := httptest.NewRequest("GET", "http://example.test/old/a%2Fb", nil)
	req.URL.RawPath = "/old/a%2Fb"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotURI != "/new/target" {
		t.Fatalf("rewrite with RawPath: code=%d upstream RequestURI=%q, want 200 /new/target", rec.Code, gotURI)
	}
}

// ============================================================================
// Section C: BindGroup (live mTLS revocation, Alt-Svc reload, wildcard+exact, trailing dot)
// ============================================================================

func (p *caPKI) issueWithExpiry(t *testing.T, usage x509.ExtKeyUsage, notAfter time.Time) tls.Certificate {
	t.Helper()
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: "short-lived"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestAudit_BindGroup_LiveMTLSRevokedOnCARotationAndExpiry(t *testing.T) {
	srv := newCAPKI(t, "srv-ca")
	caA := newCAPKI(t, "ca-a")
	caB := newCAPKI(t, "ca-b")

	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("ca_rotation/h2=%v", h2), func(t *testing.T) {
			addr := freeAddr(t)
			g := startGroup(t, addr, mtlsSite(t, srv, "a", []string{"a.test"}, true, "require", caA.caPath))

			certA := caA.clientCert(t)
			tr := &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: srv.pool, ServerName: "a.test", Certificates: []tls.Certificate{certA}},
				ForceAttemptHTTP2: h2,
			}
			if !h2 {
				tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

			// First two requests on persistent keep-alive / H2 connection succeed (second hits mTLS cache).
			for i := 0; i < 2; i++ {
				req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
				req.Host = "a.test"
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("req %d before rotation: %v", i, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("req %d before rotation: status %d, want 200", i, resp.StatusCode)
				}
			}

			// Rotate client_ca from caA to caB via ReplaceSites.
			if err := g.ReplaceSites([]*HTTPServer{mtlsSite(t, srv, "a", []string{"a.test"}, true, "require", caB.caPath)}); err != nil {
				t.Fatal(err)
			}

			// Next request on the SAME live persistent connection must be immediately rejected (421).
			req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
			req.Host = "a.test"
			resp, err := client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusMisdirectedRequest {
					t.Fatalf("live conn after CA rotation: status %d, want 421", resp.StatusCode)
				}
			}
		})
	}

	t.Run("cert_expiry_live_conn", func(t *testing.T) {
		addr := freeAddr(t)
		startGroup(t, addr, mtlsSite(t, srv, "a", []string{"a.test"}, true, "require", caA.caPath))

		// Issue a client cert that expires in 1.2 seconds (enough to complete handshake + 1st request).
		shortCert := caA.issueWithExpiry(t, x509.ExtKeyUsageClientAuth, time.Now().Add(1200*time.Millisecond))
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: srv.pool, ServerName: "a.test", Certificates: []tls.Certificate{shortCert}},
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = "a.test"
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("before expiry: resp=%v err=%v", resp, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		// Wait until after the certificate's NotAfter.
		time.Sleep(1500 * time.Millisecond)

		req2, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req2.Host = "a.test"
		resp2, err := client.Do(req2)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("live conn after cert expiry: status %d, want 421", resp2.StatusCode)
			}
		}
	})
}

func TestAudit_BindGroup_ReplaceSitesPreservesAltSvc(t *testing.T) {
	pki := newCAPKI(t, "altsvc-ca")
	addr := freeAddr(t)

	makeH3Site := func(port int, h3 bool) *HTTPServer {
		s := mtlsSite(t, pki, "h3site", []string{"a.test"}, true, "", "")
		s.Listener.HTTP3 = h3
		s.Listener.Port = port
		return s
	}

	g := startGroup(t, addr, makeH3Site(8443, true))

	// Replace with a brand-new site instance (as Engine.Reload does on SIGHUP).
	reloaded := makeH3Site(8443, true)
	if err := g.ReplaceSites([]*HTTPServer{reloaded}); err != nil {
		t.Fatal(err)
	}

	const wantAltSvc = `h3=":8443"; ma=86400`
	if reloaded.altSvcHeader != wantAltSvc {
		t.Fatalf("reloaded altSvcHeader = %q, want %q", reloaded.altSvcHeader, wantAltSvc)
	}
	if fs := reloaded.fastSite(); fs.AltSvc != wantAltSvc {
		t.Fatalf("reloaded fastSite.AltSvc = %q, want %q", fs.AltSvc, wantAltSvc)
	}

	// Verify actual HTTP response carries Alt-Svc after reload.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.pool, ServerName: "a.test"}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
	req.Host = "a.test"
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := resp.Header.Get("Alt-Svc"); got != wantAltSvc {
		t.Fatalf("post-reload Alt-Svc = %q, want %q", got, wantAltSvc)
	}
}

func TestAudit_BindGroup_WildcardThenExactAndTrailingDot(t *testing.T) {
	s1 := &HTTPServer{Listener: &ListenerConfig{
		Name:        "s1",
		ServerNames: []string{"*.example.com", "exact-after-wild.example.com", "apex.example.com"},
	}}
	s2 := &HTTPServer{Listener: &ListenerConfig{
		Name:          "s2",
		ServerNames:   []string{"other.example.com"},
		DefaultServer: true,
	}}
	g := NewBindGroup(":80", "http")
	g.AddSite(s1)
	g.AddSite(s2)

	ss := g.sites.Load()
	if ss.exact["exact-after-wild.example.com"] != s1 {
		t.Fatal("exact server_name listed after wildcard was not indexed in ss.exact")
	}
	if ss.exact["apex.example.com"] != s1 {
		t.Fatal("second exact server_name after wildcard was not indexed in ss.exact")
	}
	if len(ss.wildcardEntries) != 1 {
		t.Fatalf("wildcardEntries len = %d, want 1", len(ss.wildcardEntries))
	}

	// Trailing dot lookup must match ss.exact (matching tlsutil.MatchSite).
	if got := g.pickSite(ss, "exact-after-wild.example.com."); got != s1 {
		t.Fatalf("pickSite with trailing dot = %v, want s1", got)
	}
	if got := g.pickSite(ss, "sub.example.com."); got != s1 {
		t.Fatalf("pickSite wildcard with trailing dot = %v, want s1", got)
	}
	if got := g.pickSite(ss, "other.example.com."); got != s2 {
		t.Fatalf("pickSite other with trailing dot = %v, want s2", got)
	}
}

// ============================================================================
// Section D: Static, Autoindex, Compression, Response Headers, Redirect, Router, Silence, Tunnel, RequestID
// ============================================================================

func TestAudit_Static_IndexHTMLNo301AndSymlinkToDotfileBlocked(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>SPA</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.php"), []byte("<?php echo 1;"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "secret.php"), filepath.Join(root, "php-link.txt")); err != nil {
		t.Fatal(err)
	}

	// SPA try_files fallback to /index.html must return 200 OK (never 301 ./).
	site := phpSite([]config.RouteConfig{{
		Match:    config.RouteMatch{PathPrefix: "/"},
		Static:   config.StaticConfig{Root: root, Autoindex: true},
		TryFiles: config.TryFilesConfig{Files: []string{"$uri", "$uri/"}, Fallback: "/index.html"},
	}}, nil, config.HeadersConfig{})

	for _, p := range []string{"/index.html", "/dashboard/settings"} {
		rec := serveRaw(site, p)
		if rec.Code != http.StatusOK || rec.Body.String() != "<h1>SPA</h1>" {
			t.Errorf("GET %s: HTTP %d Location=%q body=%q, want 200 <h1>SPA</h1>", p, rec.Code, rec.Header().Get("Location"), rec.Body.String())
		}
	}

	// Symlink to dotfile must NOT be served directly or listed in autoindex.
	h := NewStaticHandler(config.StaticConfig{Root: root, Autoindex: true})
	if _, ok := h.Resolve("/leak.txt", false); ok {
		t.Error("symlink to .env resolved in StaticHandler.Resolve")
	}

	// Autoindex in a subdir without index.html must hide symlinks to dotfiles and scripts.
	sub := filepath.Join(root, "list")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(sub, "env-link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "secret.php"), filepath.Join(sub, "script-link.txt")); err != nil {
		t.Fatal(err)
	}
	rec := serveRaw(phpSite([]config.RouteConfig{{
		Match:  config.RouteMatch{PathPrefix: "/"},
		Static: config.StaticConfig{Root: root, Autoindex: true},
	}}, nil, config.HeadersConfig{}), "/list/")
	body := rec.Body.String()
	if !strings.Contains(body, "ok.txt") {
		t.Errorf("autoindex missing ok.txt: %s", body)
	}
	for _, hidden := range []string{"env-link.txt", "script-link.txt"} {
		if strings.Contains(body, hidden) {
			t.Errorf("autoindex leaked %s: %s", hidden, body)
		}
	}
}

func TestAudit_ParseExpiresDuration_UnitsNotTruncatedAt100(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"365d", 365 * 24 * time.Hour},
		{"3600s", 3600 * time.Second},
		{"1440m", 1440 * time.Minute},
		{"8760h", 8760 * time.Hour},
		{"100y", 100 * 365 * 24 * time.Hour},
		{"500y", 100 * 365 * 24 * time.Hour},
		{"9999999999999999999999y", 100 * 365 * 24 * time.Hour},
	}
	for _, tc := range cases {
		if got := parseExpiresDuration(tc.in); got != tc.want {
			t.Errorf("parseExpiresDuration(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestAudit_ExpandTryFileVars_SinglePassAndCustomIndex(t *testing.T) {
	// Literal "$args" in URI must NOT be expanded by a second pass.
	got := expandTryFileVars("$uri$is_args$args", "/foo$args", "?", "secret=1")
	want := "/foo$args?secret=1"
	if got != want {
		t.Fatalf("expandTryFileVars = %q, want %q", got, want)
	}

	// Custom Static.Index (e.g. home.html) must be honored by tryFilesWithIndex.
	root := t.TempDir()
	sub := filepath.Join(root, "app")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "home.html"), []byte("HOME"), 0o644); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/app", nil)
	target, isFB := tryFilesWithIndex(root, []string{"home.html"}, false, req, []string{"$uri", "$uri/"}, "=404")
	if isFB || target != "/app" {
		t.Fatalf("tryFilesWithIndex custom index: target=%q isFB=%v, want /app false", target, isFB)
	}
	target2, isFB2 := tryFilesWithIndex(root, nil, false, req, []string{"$uri", "$uri/"}, "=404")
	if !isFB2 || target2 != "=404" {
		t.Fatalf("tryFilesWithIndex default index without index.html: target=%q isFB=%v, want =404 true", target2, isFB2)
	}
}

func TestAudit_ResponseHeadersAndCompressionOnStaticFastCGIRedirectError(t *testing.T) {
	root := t.TempDir()
	bigHTML := strings.Repeat("<p>hello static world</p>", 100)
	if err := os.WriteFile(filepath.Join(root, "page.html"), []byte(bigHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, current := fakeFCGIUpstream(t)
	cfg.DocumentRoot = root
	current.Store(&fcgiReply{out: []byte("Content-Type: text/html\r\nX-Powered-By: PHP\r\n\r\n" + bigHTML)})

	l := &ListenerConfig{
		Name:        "edge",
		Addr:        ":0",
		Protocol:    "http",
		Compression: config.CompressionConfig{Enabled: true},
		Headers: config.HeadersConfig{
			ResponseSet:    map[string]string{"X-Listener": "on", "Strict-Transport-Security": "max-age=31536000"},
			ResponseRemove: []string{"X-Powered-By"},
		},
		Routes: []config.RouteConfig{
			{
				Match:    config.RouteMatch{PathPrefix: "/redir"},
				Redirect: config.RedirectConfig{URL: "/target", Code: 301},
				Headers:  config.HeadersConfig{ResponseAdd: map[string]string{"X-Route": "redir"}},
			},
			{
				Match:   config.RouteMatch{PathRegex: `\.php$`},
				FastCGI: cfg,
				Headers: config.HeadersConfig{ResponseAdd: map[string]string{"X-Route": "fcgi"}},
			},
			{
				Match:   config.RouteMatch{PathPrefix: "/"},
				Static:  config.StaticConfig{Root: root},
				Headers: config.HeadersConfig{ResponseAdd: map[string]string{"X-Route": "static"}},
			},
		},
	}
	s := NewHTTPServer(l, nil, map[string]*config.Backend{}, nil, nil, nil, nil, nil)
	defer s.Close()

	// 1. Static GET with Accept-Encoding: gzip -> compressed + listener & route headers.
	req := httptest.NewRequest("GET", "/page.html", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("X-Listener") != "on" || rec.Header().Get("X-Route") != "static" {
		t.Fatalf("static headers: code=%d X-Listener=%q X-Route=%q", rec.Code, rec.Header().Get("X-Listener"), rec.Header().Get("X-Route"))
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("static not compressed: Content-Encoding=%q", rec.Header().Get("Content-Encoding"))
	}
	if rec.Header().Get("Accept-Ranges") != "" {
		t.Errorf("compressed static kept Accept-Ranges=%q", rec.Header().Get("Accept-Ranges"))
	}
	if got := secGunzip(t, rec.Body.Bytes()); got != bigHTML {
		t.Fatalf("static gunzip mismatch (%d bytes)", len(got))
	}

	// 2. Static HEAD with Accept-Encoding: gzip -> NOT compressed (no stray gzip trailer).
	headReq := httptest.NewRequest("HEAD", "/page.html", nil)
	headReq.Header.Set("Accept-Encoding", "gzip")
	headRec := httptest.NewRecorder()
	s.ServeHTTP(headRec, headReq)
	if headRec.Code != 200 || headRec.Header().Get("Content-Encoding") != "" || headRec.Body.Len() != 0 {
		t.Fatalf("static HEAD: code=%d ce=%q bodyLen=%d", headRec.Code, headRec.Header().Get("Content-Encoding"), headRec.Body.Len())
	}

	// 3. FastCGI GET with Accept-Encoding: gzip -> compressed + headers added/removed.
	fcgiReq := httptest.NewRequest("GET", "/index.php", nil)
	fcgiReq.Header.Set("Accept-Encoding", "GZIP")
	fcgiRec := httptest.NewRecorder()
	s.ServeHTTP(fcgiRec, fcgiReq)
	if fcgiRec.Code != 200 || fcgiRec.Header().Get("X-Listener") != "on" || fcgiRec.Header().Get("X-Route") != "fcgi" {
		t.Fatalf("fastcgi headers: code=%d X-Listener=%q X-Route=%q", fcgiRec.Code, fcgiRec.Header().Get("X-Listener"), fcgiRec.Header().Get("X-Route"))
	}
	if fcgiRec.Header().Get("X-Powered-By") != "" {
		t.Errorf("fastcgi did not remove X-Powered-By: %q", fcgiRec.Header().Get("X-Powered-By"))
	}
	if fcgiRec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("fastcgi not compressed: ce=%q", fcgiRec.Header().Get("Content-Encoding"))
	}
	if got := secGunzip(t, fcgiRec.Body.Bytes()); got != bigHTML {
		t.Fatalf("fastcgi gunzip mismatch")
	}

	// 4. Redirect gets listener + route response headers.
	redirRec := serveRaw(s, "/redir")
	if redirRec.Code != 301 || redirRec.Header().Get("X-Listener") != "on" || redirRec.Header().Get("X-Route") != "redir" {
		t.Fatalf("redirect headers: code=%d X-Listener=%q X-Route=%q", redirRec.Code, redirRec.Header().Get("X-Listener"), redirRec.Header().Get("X-Route"))
	}

	// 5. Error response (404) gets listener + route response headers.
	errRec := serveRaw(s, "/does-not-exist")
	if errRec.Code != 404 || errRec.Header().Get("X-Listener") != "on" || errRec.Header().Get("X-Route") != "static" || errRec.Header().Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Fatalf("error headers: code=%d hdr=%v", errRec.Code, errRec.Header())
	}
}

func TestAudit_Compress_QZeroETagEmptyContentTypeAndLevels(t *testing.T) {
	cfg := config.CompressionConfig{Enabled: true}

	// Accept-Encoding parsing: case-insensitive & respects q=0.
	for _, tc := range []struct {
		ae   string
		want bool
	}{
		{"gzip", true},
		{"GZIP", true},
		{"deflate, GzIp;q=0.5", true},
		{"gzip;q=0", false},
		{"gzip; q=0.000", false},
		{"gzip;q=0, br", false},
		{"notgzip", false},
		{"br, zstd", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", tc.ae)
		if got := shouldCompress(r, cfg); got != tc.want {
			t.Errorf("shouldCompress(%q) = %v, want %v", tc.ae, got, tc.want)
		}
	}

	// Empty Content-Type must NOT default to text/html and must NOT be compressed.
	rec := httptest.NewRecorder()
	cw := newCompressWriter(rec, cfg)
	cw.WriteHeader(http.StatusOK)
	_, _ = cw.Write([]byte("raw binary"))
	cw.Close()
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("empty Content-Type was compressed: ce=%q", rec.Header().Get("Content-Encoding"))
	}

	// Strong ETag weakened to W/"..." and Accept-Ranges removed when compressing.
	rec2 := httptest.NewRecorder()
	rec2.Header().Set("Content-Type", "text/plain")
	rec2.Header().Set("ETag", `"abc123"`)
	rec2.Header().Set("Accept-Ranges", "bytes")
	cw2 := newCompressWriter(rec2, cfg)
	_, _ = cw2.Write([]byte(strings.Repeat("hello ", 50)))
	cw2.Close()
	if rec2.Header().Get("ETag") != `W/"abc123"` {
		t.Errorf("ETag = %q, want W/\"abc123\"", rec2.Header().Get("ETag"))
	}
	if rec2.Header().Get("Accept-Ranges") != "" {
		t.Errorf("Accept-Ranges not deleted: %q", rec2.Header().Get("Accept-Ranges"))
	}

	// Already weak ETag stays weak (not W/W/...).
	rec3 := httptest.NewRecorder()
	rec3.Header().Set("Content-Type", "text/plain")
	rec3.Header().Set("ETag", `W/"weak"`)
	cw3 := newCompressWriter(rec3, cfg)
	_, _ = cw3.Write([]byte("hello"))
	cw3.Close()
	if rec3.Header().Get("ETag") != `W/"weak"` {
		t.Errorf("weak ETag mangled: %q", rec3.Header().Get("ETag"))
	}

	// Per-level pools 1..9 + default all produce valid gzip output.
	for _, lvl := range []int{gzip.DefaultCompression, gzip.BestSpeed, 5, gzip.BestCompression} {
		recL := httptest.NewRecorder()
		recL.Header().Set("Content-Type", "text/plain")
		cwL := newCompressWriterWithTypes(recL, cfg, defaultCompressTypes, lvl)
		_, _ = cwL.Write([]byte("level-test-payload"))
		cwL.Close()
		if got := secGunzip(t, recL.Body.Bytes()); got != "level-test-payload" {
			t.Errorf("level %d gunzip = %q", lvl, got)
		}
	}
}

func TestAudit_Redirect_SinglePassIPv6AndOpenRedirectGuard(t *testing.T) {
	// 1. Single-pass: attacker "$1" in host/path must not be expanded by regex capture.
	r := httptest.NewRequest("GET", "http://example.com/old/$1", nil)
	r.Host = "$1.evil.test"
	got := expandRedirectTarget("https://${host}/new/$1", r, []string{"/old/$1", "captured"})
	if got != "https://$1.evil.test/new/captured" {
		t.Fatalf("two-pass redirect expansion bug: got %q", got)
	}

	// 2. IPv6 host re-bracketing (with and without port).
	r6 := httptest.NewRequest("GET", "http://[::1]:8080/page", nil)
	r6.Host = "[::1]:8080"
	if got := expandRedirectTarget("https://${host}${path}", r6, nil); got != "https://[::1]/page" {
		t.Fatalf("IPv6 with port: got %q, want https://[::1]/page", got)
	}
	if got := expandRedirectTarget("https://${host}:${port}${path}", r6, nil); got != "https://[::1]:8080/page" {
		t.Fatalf("IPv6 with port var: got %q, want https://[::1]:8080/page", got)
	}

	// 3. Relative redirect template must not turn into protocol-relative "//evil.com".
	rOpen := httptest.NewRequest("GET", "http://example.com/go/evil.com", nil)
	if got := expandRedirectTarget("/$1", rOpen, []string{"/go/evil.com", "/evil.com"}); got != "/evil.com" {
		t.Fatalf("open redirect guard failed: got %q, want /evil.com", got)
	}
	if got := expandRedirectTarget("/$1", rOpen, []string{"/go/\\evil.com", "\\evil.com"}); got != "/evil.com" {
		t.Fatalf("backslash open redirect guard failed: got %q, want /evil.com", got)
	}
}

func TestAudit_Router_PortlessIPv6Host(t *testing.T) {
	r := NewRouter([]config.RouteConfig{
		{Match: config.RouteMatch{Host: "[::1]"}, Backend: "v6-bracketed"},
		{Match: config.RouteMatch{Host: "2001:db8::1"}, Backend: "v6-bare"},
	}, "default")

	if res := r.MatchFull("[::1]", "/"); res == nil || res.Backend != "v6-bracketed" {
		t.Fatalf("portless [::1]: got %v, want v6-bracketed", res)
	}
	if res := r.MatchFull("[::1]:8443", "/"); res == nil || res.Backend != "v6-bracketed" {
		t.Fatalf("[::1]:8443: got %v, want v6-bracketed", res)
	}
	if res := r.MatchFull("[2001:db8::1]", "/"); res == nil || res.Backend != "v6-bare" {
		t.Fatalf("portless [2001:db8::1]: got %v, want v6-bare", res)
	}
}

type raceMockBody struct {
	mu      sync.Mutex
	closed  int
	delay   time.Duration
	reads   int
	maxRead int
}

func (m *raceMockBody) Read(p []byte) (int, error) {
	m.mu.Lock()
	m.reads++
	n := m.reads
	closed := m.closed > 0
	delay := m.delay
	maxR := m.maxRead
	m.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if n > maxR {
		return 0, io.EOF
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	p[0] = 'x'
	return 1, nil
}

func (m *raceMockBody) Close() error {
	m.mu.Lock()
	m.closed++
	m.mu.Unlock()
	return nil
}

func TestAudit_SilenceBody_GenerationGuardAndNoEagerTimer(t *testing.T) {
	// Closing without reading must never fire expire on a tiny limit.
	mock := &raceMockBody{maxRead: 1}
	sb := newSilenceBody(mock, 5*time.Millisecond, "be:80")
	time.Sleep(25 * time.Millisecond)
	mock.mu.Lock()
	closedBeforeRead := mock.closed
	mock.mu.Unlock()
	if closedBeforeRead != 0 {
		t.Fatalf("silenceBody closed body before any Read was issued")
	}
	_ = sb.Close()

	// Stale expire(oldGen) called during a later read must NOT close the body.
	mock2 := &raceMockBody{maxRead: 5}
	sb2 := newSilenceBody(mock2, time.Second, "be:80")
	defer sb2.Close()
	buf := make([]byte, 8)
	if n, err := sb2.Read(buf); n != 1 || err != nil {
		t.Fatalf("first read: %d, %v", n, err)
	}
	sb2.mu.Lock()
	sb2.gen++
	staleGen := sb2.gen - 1
	sb2.active = true
	sb2.mu.Unlock()
	sb2.expire(staleGen) // stale timer callback from previous read
	sb2.mu.Lock()
	sb2.active = false
	sb2.mu.Unlock()
	mock2.mu.Lock()
	closedAfterStale := mock2.closed
	mock2.mu.Unlock()
	if closedAfterStale != 0 {
		t.Fatalf("stale expire closed body (%d times)", closedAfterStale)
	}
}

func TestAudit_WebSocketMultiConnectionHeaderAndRequestIDBarePeer(t *testing.T) {
	r := httptest.NewRequest("GET", "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Add("Connection", "keep-alive")
	r.Header.Add("Connection", "Upgrade")
	if !isWebSocketUpgrade(r) {
		t.Fatal("isWebSocketUpgrade missed Upgrade in second Connection header")
	}

	// RequestID with bare IP RemoteAddr (no port) from trusted proxy.
	_, trustedNet, _ := net.ParseCIDR("10.9.0.0/16")
	s := &HTTPServer{
		Listener:       &ListenerConfig{RequestID: config.RequestIDConfig{Enabled: true}},
		TrustedProxies: []*net.IPNet{trustedNet},
	}
	valid := "0123456789abcdef0123456789abcdef"
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.RemoteAddr = "10.9.1.5" // bare IP without port
	req.Header.Set(requestIDHeader, valid)
	id, on := s.resolveRequestID(req)
	if !on || id != valid {
		t.Fatalf("resolveRequestID bare trusted peer: got (%q, %v), want (%q, true)", id, on, valid)
	}

	// clientStatus with empty DynDenylist.
	s2 := &HTTPServer{Listener: &ListenerConfig{}, DynDenylist: denylist.New()}
	if st := s2.clientStatus("203.0.113.1"); st != 0 {
		t.Fatalf("empty DynDenylist returned %d", st)
	}
}

func TestAudit_Sticky_IPHashUsesRealClientAndCookieSecureTrustsXFP(t *testing.T) {
	a, b := secNamedBackend(t, "A"), secNamedBackend(t, "B")

	// 1. ip_hash behind trusted proxy must hash real client IP (from XFF), not proxy IP.
	store := sticky.NewStore(time.Hour)
	defer store.Stop()
	s := secNewSite(t, &ListenerConfig{TrustedProxies: []string{"10.0.0.0/8"}},
		[]string{secHost(a), secHost(b)},
		secOpts{backend: &config.Backend{StickySession: config.StickyConfig{Type: "ip_hash"}}, store: store})

	sendIP := func(xff string) string {
		req := httptest.NewRequest("GET", "http://edge.test/", nil)
		req.RemoteAddr = "10.0.0.2:1234"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	firstA := sendIP("198.51.100.1")
	firstB := sendIP("198.51.100.2")
	if firstA == firstB {
		t.Fatalf("two distinct XFF clients behind trusted proxy both landed on %q (likely hashed proxy IP)", firstA)
	}
	if got := sendIP("198.51.100.1"); got != firstA {
		t.Fatalf("client 1 not sticky: got %q, want %q", got, firstA)
	}
	if store.Get(sticky.KeyFromIP("198.51.100.1")) == "" || store.Get(sticky.KeyFromIP("10.0.0.2")) != "" {
		t.Fatalf("sticky store did not key by resolved client IP")
	}

	// 2. cookie Secure flag trusts X-Forwarded-Proto: https ONLY from trusted proxy.
	cookieStore := sticky.NewStore(time.Hour)
	defer cookieStore.Stop()
	sc := secNewSite(t, &ListenerConfig{TrustedProxies: []string{"10.0.0.0/8"}},
		[]string{secHost(a)},
		secOpts{backend: &config.Backend{StickySession: config.StickyConfig{Type: "cookie"}}, store: cookieStore})

	// Trusted proxy with X-Forwarded-Proto: https -> Secure=true.
	reqTrusted := httptest.NewRequest("GET", "http://edge.test/", nil)
	reqTrusted.RemoteAddr = "10.0.0.2:1234"
	reqTrusted.Header.Set("X-Forwarded-Proto", "https")
	recTrusted := httptest.NewRecorder()
	sc.ServeHTTP(recTrusted, reqTrusted)
	if cookies := recTrusted.Result().Cookies(); len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("trusted X-Forwarded-Proto: https cookie = %v, want Secure=true", cookies)
	}

	// Untrusted peer forging X-Forwarded-Proto: https -> Secure=false.
	reqUntrusted := httptest.NewRequest("GET", "http://edge.test/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.5:1234"
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	recUntrusted := httptest.NewRecorder()
	sc.ServeHTTP(recUntrusted, reqUntrusted)
	if cookies := recUntrusted.Result().Cookies(); len(cookies) != 1 || cookies[0].Secure {
		t.Fatalf("untrusted forged X-Forwarded-Proto: https cookie = %v, want Secure=false", cookies)
	}
}

// ============================================================================
// Section E: FastCGI & third_party/gofast fixes
// ============================================================================

type zeroReadThenData struct {
	chunks [][]byte
	idx    int
}

func (z *zeroReadThenData) Read(p []byte) (int, error) {
	if z.idx >= len(z.chunks) {
		return 0, io.EOF
	}
	c := z.chunks[z.idx]
	z.idx++
	if len(c) == 0 {
		return 0, nil // legal io.Reader (0, nil) return!
	}
	return copy(p, c), nil
}

func (z *zeroReadThenData) Close() error { return nil }

func TestAudit_FastCGI_Fixes(t *testing.T) {
	if err := logging.Init("error", "", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logging.Init("info", "", "") })

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "UPPER.PHP"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".secret", "hidden.php"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".secret", "hidden.php"), filepath.Join(root, "link-dot.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "img.jpg"), []byte("JPEG"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "img.jpg"), filepath.Join(root, "link-jpg.php")); err != nil {
		t.Fatal(err)
	}

	// 1. fastCGIScript blocks dotfiles, symlink-to-dotfile, symlink-to-non-php, allows case-insensitive .PHP.
	if fastCGIScript(root, filepath.Join(root, ".secret", "hidden.php")) {
		t.Error("fastCGIScript allowed dotfile script")
	}
	if fastCGIScript(root, filepath.Join(root, "link-dot.php")) {
		t.Error("fastCGIScript allowed symlink to dotfile script")
	}
	if fastCGIScript(root, filepath.Join(root, "link-jpg.php")) {
		t.Error("fastCGIScript allowed .php symlink pointing to .jpg")
	}
	if !fastCGIScript(root, filepath.Join(root, "UPPER.PHP")) {
		t.Error("fastCGIScript rejected UPPER.PHP")
	}

	// 2. Lowercase "status:" header and hop-by-hop response headers stripped in gofast.
	cfg, current := fakeFCGIUpstream(t)
	cfg.DocumentRoot = root
	current.Store(&fcgiReply{out: []byte(
		"status: 201 Created\r\n" +
			"Content-Type: text/plain\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"Connection: keep-alive, X-Custom-Hop\r\n" +
			"X-Custom-Hop: drop-me\r\n" +
			"Keep-Alive: timeout=5\r\n" +
			"X-Safe: kept\r\n\r\ncreated-ok",
	)})
	rec := serveFCGI(t, cfg, httptest.NewRequest("GET", "/index.php", nil))
	if rec.Code != http.StatusCreated || rec.Body.String() != "created-ok" {
		t.Fatalf("lowercase status: code=%d body=%q, want 201 created-ok", rec.Code, rec.Body.String())
	}
	for _, hop := range []string{"Transfer-Encoding", "Connection", "Keep-Alive", "X-Custom-Hop"} {
		if v := rec.Header().Get(hop); v != "" {
			t.Errorf("hop-by-hop header %s leaked: %q", hop, v)
		}
	}
	if rec.Header().Get("X-Safe") != "kept" {
		t.Errorf("X-Safe = %q, want kept", rec.Header().Get("X-Safe"))
	}

	// 3. (0, nil) read from request body must NOT truncate stdin in gofast.
	var receivedBody atomic.Value
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var id uint16
				var stdinBuf bytes.Buffer
				for {
					var h [8]byte
					if _, err := io.ReadFull(c, h[:]); err != nil {
						return
					}
					typ, n, pad := h[1], int(binary.BigEndian.Uint16(h[4:6])), int(h[6])
					id = binary.BigEndian.Uint16(h[2:4])
					payload := make([]byte, n+pad)
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
					if typ == 5 {
						if n == 0 {
							break
						}
						stdinBuf.Write(payload[:n])
					}
				}
				receivedBody.Store(stdinBuf.String())
				_ = writeFCGIRecord(c, 6, id, []byte("Content-Type: text/plain\r\n\r\n"+stdinBuf.String()))
				_ = writeFCGIRecord(c, 6, id, nil)
				_ = writeFCGIRecord(c, 3, id, make([]byte, 8))
			}(c)
		}
	}()
	bodyCfg := config.FastCGIConfig{Pass: ln.Addr().String(), DocumentRoot: root}
	zeroReq := httptest.NewRequest("POST", "/index.php", &zeroReadThenData{
		chunks: [][]byte{nil, []byte("hello-"), nil, []byte("world")},
	})
	zeroRec := serveFCGI(t, bodyCfg, zeroReq)
	if zeroRec.Code != http.StatusOK || zeroRec.Body.String() != "hello-world" {
		t.Fatalf("(0, nil) stdin body truncated: code=%d body=%q", zeroRec.Code, zeroRec.Body.String())
	}

	// 4. MaxBodySize on FastCGI route answers 413 Request Entity Too Large (not 500/stderr).
	site413 := NewHTTPServer(&ListenerConfig{
		Name:        "fcgi-413",
		Addr:        ":0",
		Protocol:    "http",
		MaxBodySize: "10B",
		Routes: []config.RouteConfig{{
			Match:   config.RouteMatch{PathRegex: `\.php$`},
			FastCGI: bodyCfg,
		}},
	}, nil, map[string]*config.Backend{}, nil, nil, nil, nil, nil)
	defer site413.Close()
	bigReq := httptest.NewRequest("POST", "/index.php", strings.NewReader(strings.Repeat("A", 1024)))
	rec413 := httptest.NewRecorder()
	site413.ServeHTTP(rec413, bigReq)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized FastCGI body: code=%d, want 413", rec413.Code)
	}

	// 5. expandFCGIVar ($document_root, $remote_addr), REMOTE_ADDR from trusted proxy, and REQUEST_SCHEME.
	// Use a dedicated fcgi.Serve listener so we can inspect BOTH fcgi.ProcessEnv(r)
	// AND r.RemoteAddr (net/http/fcgi consumes REMOTE_ADDR into r.RemoteAddr).
	var mu sync.Mutex
	var lastEnv map[string]string
	var lastRemote string
	fpmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fpmLn.Close()
	go fcgi.Serve(fpmLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastEnv = fcgi.ProcessEnv(r)
		lastRemote = r.RemoteAddr
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))

	siteParams := NewHTTPServer(&ListenerConfig{
		Name:           "fcgi-params",
		Addr:           ":0",
		Protocol:       "http",
		TrustedProxies: []string{"10.0.0.0/8"},
		Routes: []config.RouteConfig{{
			Match: config.RouteMatch{PathRegex: `\.php$`},
			FastCGI: config.FastCGIConfig{
				Pass:         fpmLn.Addr().String(),
				DocumentRoot: root,
				Params: map[string]string{
					"X_DOC_ROOT": "$document_root",
					"X_CLIENT":   "$remote_addr",
				},
			},
		}},
	}, nil, map[string]*config.Backend{}, nil, nil, nil, nil, nil)
	defer siteParams.Close()
	paramReq := httptest.NewRequest("GET", "/index.php", nil)
	paramReq.RemoteAddr = "10.0.0.5:1234"
	paramReq.Header.Set("X-Forwarded-For", "198.51.100.42")
	paramRec := httptest.NewRecorder()
	siteParams.ServeHTTP(paramRec, paramReq)
	mu.Lock()
	env, remote := lastEnv, lastRemote
	mu.Unlock()
	if paramRec.Code != 200 || env["X_DOC_ROOT"] != root || env["X_CLIENT"] != "198.51.100.42" || !strings.HasPrefix(remote, "198.51.100.42") || env["REQUEST_SCHEME"] != "http" {
		t.Fatalf("FastCGI params mismatch: code=%d remote=%q env=%v", paramRec.Code, remote, env)
	}

	// HTTPS REQUEST_SCHEME and bare RemoteAddr without port.
	tlsReq := httptest.NewRequest("GET", "/index.php", nil)
	tlsReq.RemoteAddr = "203.0.113.9" // no port
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	siteParams.ServeHTTP(tlsRec, tlsReq)
	mu.Lock()
	env2, remote2 := lastEnv, lastRemote
	mu.Unlock()
	if env2["REQUEST_SCHEME"] != "https" || !strings.HasPrefix(remote2, "203.0.113.9") {
		t.Fatalf("HTTPS / bare RemoteAddr FastCGI params: scheme=%q remote=%q", env2["REQUEST_SCHEME"], remote2)
	}
}

func TestAudit_GoFast_ConcurrentDoCloseAndWritePairsError(t *testing.T) {
	// Verify concurrent Do() + Close() does not race or panic.
	for i := 0; i < 20; i++ {
		c1, c2 := net.Pipe()
		client, err := gofast.SimpleClientFactory(func() (net.Conn, error) { return c1, nil })()
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _ = io.Copy(io.Discard, c2)
			c2.Close()
		}()
		req := gofast.NewRequest(httptest.NewRequest("GET", "/", nil))
		resp, err := client.Do(req)
		go client.Close()
		if err == nil && resp != nil {
			_ = resp.WriteTo(httptest.NewRecorder(), io.Discard)
		}
		_ = client.Close()
	}

	// Verify writePairs failure on a failing underlying writer is propagated via stderr/abort (not silently swallowed).
	failConn := &failingWriteConn{}
	client, err := gofast.SimpleClientFactory(func() (net.Conn, error) { return failConn, nil })()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req := gofast.NewRequest(httptest.NewRequest("GET", "/", nil))
	req.Params["KEY"] = "VALUE"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	_ = resp.WriteTo(httptest.NewRecorder(), &errOut)
	if !strings.Contains(errOut.String(), "injected write failure") {
		t.Fatalf("writePairs flush error was swallowed: stderr=%q", errOut.String())
	}
}

type failingWriteConn struct {
	net.Conn
	writes int
}

func (f *failingWriteConn) Read([]byte) (int, error) { return 0, io.EOF }
func (f *failingWriteConn) Write(p []byte) (int, error) {
	f.writes++
	// Let BeginRequest (write #1) succeed, fail writePairs flush (write #2).
	if f.writes >= 2 {
		return 0, errors.New("injected write failure")
	}
	return len(p), nil
}
func (f *failingWriteConn) Close() error { return nil }
