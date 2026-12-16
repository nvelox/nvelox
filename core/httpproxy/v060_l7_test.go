package httpproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/nvelox/ngx/web"
	"github.com/quic-go/quic-go/http3"

	"nvelox/config"
	"nvelox/lb"
)

// v060StartGroup starts a BindGroup for sites in either fast (ngx event loops,
// when supported) or slow (net/http) mode and stops it on cleanup.
func v060StartGroup(t *testing.T, addr, proto string, fast bool, sites ...*HTTPServer) (*BindGroup, string) {
	t.Helper()
	prev := fastPathOff.Swap(!fast)
	t.Cleanup(func() { fastPathOff.Store(prev) })

	g := NewBindGroup(addr, proto)
	for _, s := range sites {
		g.AddSite(s)
	}
	if err := g.Start(); err != nil {
		fastPathOff.Store(prev)
		t.Fatalf("BindGroup.Start(%s, fast=%v): %v", addr, fast, err)
	}
	fastPathOff.Store(prev)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = g.Stop(ctx)
	})
	return g, g.BoundAddr().String()
}

func v060RunFastAndSlow(t *testing.T, fn func(t *testing.T, fast bool)) {
	t.Helper()
	t.Run("slow", func(t *testing.T) { fn(t, false) })
	if web.Supported() {
		t.Run("fast", func(t *testing.T) { fn(t, true) })
	}
}

func v060Decompress(t *testing.T, encoding string, data []byte) []byte {
	t.Helper()
	switch encoding {
	case "", "identity":
		return data
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("gzip read: %v", err)
		}
		return out
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(data)))
		if err != nil {
			t.Fatalf("brotli read: %v", err)
		}
		return out
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("zstd read: %v", err)
		}
		return out
	default:
		t.Fatalf("unexpected encoding %q", encoding)
		return nil
	}
}

func v060H2CClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Protocols:          p,
			DisableCompression: true,
		},
	}
}

func v060Specs(addrs []string) []lb.ServerSpec {
	out := make([]lb.ServerSpec, len(addrs))
	for i, a := range addrs {
		out[i] = lb.ServerSpec{Address: a, Weight: 1}
	}
	return out
}

func v060H2TLSClient(pki *caPKI) *http.Client {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Protocols: p,
			TLSClientConfig: &tls.Config{
				RootCAs:    pki.pool,
				ServerName: "a.test",
				NextProtos: []string{"h2"},
			},
			DisableCompression: true,
		},
	}
}

// ============================================================================
// Cross-Package Contract Tests (DetachCache, CacheConfig, Sites, PurgeCache)
// ============================================================================

func TestV060_Contract_DetachCache_Sites_PurgeCache(t *testing.T) {
	var hits atomic.Int32
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		fmt.Fprintf(w, "path=%s#%d", r.URL.Path, n)
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	cacheCfg := config.CacheConfig{
		Enabled:      true,
		MaxSize:      "4MB",
		DefaultTTL:   "60s",
		StatusHeader: true,
	}
	makeSite := func(name string, existing *Cache) *HTTPServer {
		return NewHTTPServer(
			&ListenerConfig{
				Name:          name,
				Addr:          "127.0.0.1:0",
				Protocol:      "http",
				Backend:       "be",
				Cache:         cacheCfg,
				ExistingCache: existing,
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
	}

	s1 := makeSite("web-a", nil)
	if got := s1.CacheConfig(); !got.Enabled || got.MaxSize != "4MB" || !got.StatusHeader {
		t.Fatalf("CacheConfig = %+v", got)
	}
	if zero := (&HTTPServer{}).CacheConfig(); zero.Enabled {
		t.Fatalf("nil-listener CacheConfig should be zero, got %+v", zero)
	}

	g, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s1)
	if sites := g.Sites(); len(sites) != 1 || sites[0] != s1 {
		t.Fatalf("BindGroup.Sites() = %v, want [s1]", sites)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	fetch := func(path string) (string, string) {
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header.Get("X-Cache-Status")
	}

	// Populate two prefixes.
	b1, st1 := fetch("/api/users")
	if st1 != "MISS" || b1 != "path=/api/users#1" {
		t.Fatalf("first /api/users: %q %q", st1, b1)
	}
	b2, st2 := fetch("/static/app.js")
	if st2 != "MISS" || b2 != "path=/static/app.js#2" {
		t.Fatalf("first /static/app.js: %q %q", st2, b2)
	}

	// Detach cache from s1, transfer to s2 via ExistingCache, replace sites (which calls s1.Close()).
	transferred := s1.DetachCache()
	if transferred == nil {
		t.Fatal("DetachCache returned nil")
	}
	if s1.ResponseCache != nil {
		t.Fatal("DetachCache did not clear s1.ResponseCache")
	}
	s2 := makeSite("web-a", transferred)
	if err := g.ReplaceSites([]*HTTPServer{s2}); err != nil {
		t.Fatalf("ReplaceSites: %v", err)
	}
	// s1.Close() was called by ReplaceSites; transferred cache must STILL be alive and serving HITs!
	if b, st := fetch("/api/users"); st != "HIT" || b != b1 {
		t.Fatalf("after reload transfer: /api/users = %q %q, want HIT %q", st, b, b1)
	}
	if b, st := fetch("/static/app.js"); st != "HIT" || b != b2 {
		t.Fatalf("after reload transfer: /static/app.js = %q %q, want HIT %q", st, b, b2)
	}

	// PurgeCache for unknown listener returns found=false, purged=0.
	if n, found := g.PurgeCache("does-not-exist", "", true); found || n != 0 {
		t.Fatalf("PurgeCache unknown = (%d, %v), want (0, false)", n, found)
	}

	// Prefix purge only removes /api/ while preserving /static/.
	if n, found := g.PurgeCache("web-a", "/api/", false); !found || n != 1 {
		t.Fatalf("PurgeCache prefix /api/ = (%d, %v), want (1, true)", n, found)
	}
	if b, st := fetch("/static/app.js"); st != "HIT" || b != b2 {
		t.Fatalf("/static/app.js after /api/ purge: %q %q, want HIT %q", st, b, b2)
	}
	if _, st := fetch("/api/users"); st != "MISS" {
		t.Fatalf("/api/users after /api/ purge: %q, want MISS", st)
	}

	// Full purge across all sites clears remaining entries.
	if n, found := g.PurgeCache("", "", true); !found || n != 2 {
		t.Fatalf("PurgeCache all = (%d, %v), want (2, true)", n, found)
	}
	if transferred.Len() != 0 {
		t.Fatalf("cache len after PurgeAll = %d, want 0", transferred.Len())
	}
}

// ============================================================================
// M1 — Consistent-Hash KeyedBalancer & hash_key (Fast & Slow + Retry Exclusion)
// ============================================================================

func TestV060_M1_ConsistentHash_AllKeys_FastAndSlow(t *testing.T) {
	// Spin up 5 distinct backends so different keys spread across multiple backends.
	const numBackends = 5
	servers := make([]string, numBackends)
	for i := 0; i < numBackends; i++ {
		id := fmt.Sprintf("be-%d", i)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, id)
		}))
		t.Cleanup(ts.Close)
		servers[i] = strings.TrimPrefix(ts.URL, "http://")
	}

	v060RunFastAndSlow(t, func(t *testing.T, fast bool) {
		type hashCase struct {
			name    string
			hashKey string
			req1    func(addr string) *http.Request
			req2    func(addr string) *http.Request // same hash key -> MUST hit same backend
			diff    func(addr string, i int) *http.Request
		}
		cases := []hashCase{
			{
				name:    "client_ip",
				hashKey: "client_ip",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/a", nil)
					req.Header.Set("X-Forwarded-For", "198.51.100.42")
					return req
				},
				req2: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/different-path", nil)
					req.Header.Set("X-Forwarded-For", "198.51.100.42")
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/a", nil)
					req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
					return req
				},
			},
			{
				name:    "uri",
				hashKey: "uri",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/items?k=1", nil)
					return req
				},
				req2: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/items?k=1", nil)
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/items?k=%d", addr, i), nil)
					return req
				},
			},
			{
				name:    "path",
				hashKey: "path",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/profile/alice?v=1", nil)
					return req
				},
				req2: func(addr string) *http.Request {
					// Different query string, SAME path -> MUST hit exact same backend!
					req, _ := http.NewRequest("GET", "http://"+addr+"/profile/alice?v=999&extra=true", nil)
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/profile/user-%d", addr, i), nil)
					return req
				},
			},
			{
				name:    "header",
				hashKey: "header:X-Tenant",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/one", nil)
					req.Header.Set("X-Tenant", "acme-corp")
					return req
				},
				req2: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/two", nil)
					req.Header.Set("X-Tenant", "acme-corp")
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/one", nil)
					req.Header.Set("X-Tenant", fmt.Sprintf("tenant-%d", i))
					return req
				},
			},
			{
				name:    "cookie",
				hashKey: "cookie:sid",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/one", nil)
					req.Header.Set("Cookie", "theme=dark; sid=session-xyz; lang=en")
					return req
				},
				req2: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/two", nil)
					req.Header.Set("Cookie", "sid=session-xyz")
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/one", nil)
					req.Header.Set("Cookie", fmt.Sprintf("sid=sess-%d", i))
					return req
				},
			},
			{
				name:    "query",
				hashKey: "query:shard",
				req1: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/data?a=1&shard=eu-west&b=2", nil)
					return req
				},
				req2: func(addr string) *http.Request {
					req, _ := http.NewRequest("GET", "http://"+addr+"/other?shard=eu-west&c=3", nil)
					return req
				},
				diff: func(addr string, i int) *http.Request {
					req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/data?shard=s-%d", addr, i), nil)
					return req
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ch := lb.NewConsistentHash(v060Specs(servers))
				s := NewHTTPServer(
					&ListenerConfig{
						Name:           "ch-" + tc.name,
						Addr:           "127.0.0.1:0",
						Protocol:       "http",
						Backend:        "be",
						TrustedProxies: []string{"127.0.0.1/32"},
					},
					map[string]lb.Balancer{"be": ch},
					map[string]*config.Backend{"be": {
						Name:    "be",
						Balance: "consistent_hash",
						HashKey: tc.hashKey,
						Servers: servers,
					}},
					nil, nil, nil, nil, nil,
				)
				_, addr := v060StartGroup(t, "127.0.0.1:0", "http", fast, s)

				client := &http.Client{Timeout: 5 * time.Second}
				do := func(req *http.Request) string {
					resp, err := client.Do(req)
					if err != nil {
						t.Fatalf("Do: %v", err)
					}
					defer resp.Body.Close()
					b, _ := io.ReadAll(resp.Body)
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("status=%d body=%q", resp.StatusCode, b)
					}
					return string(b)
				}

				// Same hash key must consistently hit the exact same backend across 10 calls.
				first := do(tc.req1(addr))
				for i := 0; i < 10; i++ {
					got := do(tc.req2(addr))
					if got != first {
						t.Fatalf("key=%s call %d routed to %q, want consistent %q", tc.hashKey, i, got, first)
					}
				}

				// Distinct hash keys must distribute across >1 distinct backend.
				seen := map[string]bool{}
				for i := 0; i < 30; i++ {
					seen[do(tc.diff(addr, i))] = true
				}
				if len(seen) < 2 {
					t.Fatalf("key=%s did not distribute across backends (saw only %v)", tc.hashKey, seen)
				}
			})
		}
	})
}

func TestV060_M1_ConsistentHash_RetryExclusion_FastAndSlow(t *testing.T) {
	v060RunFastAndSlow(t, func(t *testing.T, fast bool) {
		const numBackends = 3
		servers := make([]string, numBackends)
		var hits [numBackends]atomic.Int32
		var failIdx atomic.Int32
		failIdx.Store(-1)

		for i := 0; i < numBackends; i++ {
			idx := i
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits[idx].Add(1)
				if int(failIdx.Load()) == idx {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				fmt.Fprintf(w, "srv-%d", idx)
			}))
			t.Cleanup(ts.Close)
			servers[idx] = strings.TrimPrefix(ts.URL, "http://")
		}

		ch := lb.NewConsistentHash(v060Specs(servers))
		// Determine primary and expected fallback for key "tenant-retry".
		primaryAddr, err := ch.NextForKey("tenant-retry")
		if err != nil {
			t.Fatal(err)
		}
		fallbackAddr, err := ch.NextForKeyExcluding("tenant-retry", []string{primaryAddr})
		if err != nil {
			t.Fatal(err)
		}
		var primaryIdx, fallbackIdx int
		for i, a := range servers {
			if a == primaryAddr {
				primaryIdx = i
			}
			if a == fallbackAddr {
				fallbackIdx = i
			}
		}
		failIdx.Store(int32(primaryIdx))

		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "ch-retry",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
			},
			map[string]lb.Balancer{"be": ch},
			map[string]*config.Backend{"be": {
				Name:    "be",
				Balance: "consistent_hash",
				HashKey: "header:X-Tenant",
				Servers: servers,
				Retry:   config.RetryConfig{Attempts: 3, On: "502"},
			}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", fast, s)

		client := &http.Client{Timeout: 5 * time.Second}
		for i := 0; i < 5; i++ {
			req, _ := http.NewRequest("GET", "http://"+addr+"/work", nil)
			req.Header.Set("X-Tenant", "tenant-retry")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("req %d: %v", i, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			want := fmt.Sprintf("srv-%d", fallbackIdx)
			if resp.StatusCode != http.StatusOK || string(b) != want {
				t.Fatalf("req %d: status=%d body=%q, want 200 %q", i, resp.StatusCode, b, want)
			}
		}
		if hits[primaryIdx].Load() != 5 {
			t.Fatalf("primary hits=%d, want 5 (1 failed attempt per request, excluded on retry)", hits[primaryIdx].Load())
		}
		if hits[fallbackIdx].Load() != 5 {
			t.Fatalf("fallback hits=%d, want 5", hits[fallbackIdx].Load())
		}
	})
}

// ============================================================================
// M3 — Dynamic Compression (zstd/br/gzip), Pre-compressed Static, RFC 9111 Cache
// ============================================================================

func TestV060_M3_Compression_BrotliZstdGzip_ProxyStaticCache(t *testing.T) {
	payload := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 80)
	var upstreamHits atomic.Int32
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = io.WriteString(w, payload)
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	staticDir := t.TempDir()
	staticPayload := strings.Repeat("body { color: #111; background: #fff; }\n", 60)
	if err := os.MkdirAll(filepath.Join(staticDir, "static"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticDir, "static", "style.css"), []byte(staticPayload), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewHTTPServer(
		&ListenerConfig{
			Name:     "comp",
			Addr:     "127.0.0.1:0",
			Protocol: "http",
			Backend:  "be",
			Compression: config.CompressionConfig{
				Enabled:    true,
				Algorithms: []string{"zstd", "br", "gzip"},
				Level:      2,
			},
			Cache: config.CacheConfig{
				Enabled:      true,
				MaxSize:      "4MB",
				DefaultTTL:   "60s",
				StatusHeader: true,
			},
			Routes: []config.RouteConfig{
				{
					Match:  config.RouteMatch{PathPrefix: "/static/"},
					Static: config.StaticConfig{Root: staticDir},
				},
				{
					Match:    config.RouteMatch{PathPrefix: "/redir"},
					Redirect: config.RedirectConfig{URL: "/target", Code: 302},
				},
			},
		},
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
		map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
		nil, nil, nil, nil, nil,
	)
	_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Proxied responses + cache hits across all encodings & q-values.
	cases := []struct {
		ae      string
		wantEnc string
	}{
		{"zstd, br, gzip", "zstd"},
		{"br, gzip", "br"},
		{"gzip", "gzip"},
		{"zstd;q=0.5, br;q=0.9, gzip;q=0.8", "br"},
		{"zstd;q=0, br;q=0, gzip", "gzip"},
		{"", ""},
	}
	for _, tc := range cases {
		for round := 0; round < 2; round++ {
			req, _ := http.NewRequest("GET", "http://"+addr+"/doc", nil)
			if tc.ae != "" {
				req.Header.Set("Accept-Encoding", tc.ae)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("ae=%q round=%d: %v", tc.ae, round, err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("ae=%q round=%d: status=%d", tc.ae, round, resp.StatusCode)
			}
			gotEnc := resp.Header.Get("Content-Encoding")
			if gotEnc != tc.wantEnc {
				t.Fatalf("ae=%q round=%d: Content-Encoding=%q, want %q", tc.ae, round, gotEnc, tc.wantEnc)
			}
			decoded := string(v060Decompress(t, gotEnc, raw))
			if decoded != payload {
				t.Fatalf("ae=%q round=%d: decompressed mismatch (got %d bytes, want %d)", tc.ae, round, len(decoded), len(payload))
			}
			if round == 1 && resp.Header.Get("X-Cache-Status") != "HIT" {
				t.Fatalf("ae=%q round=1: X-Cache-Status=%q, want HIT", tc.ae, resp.Header.Get("X-Cache-Status"))
			}
		}
	}
	// 4 distinct canonical encodings (zstd, br, gzip, identity) -> exactly 4 upstream misses!
	if got := upstreamHits.Load(); got != 4 {
		t.Fatalf("upstreamHits=%d, want 4 (one per negotiated encoding variant)", got)
	}

	// 2. Dynamic static file compression (zstd, br, gzip).
	for _, tc := range []struct {
		ae   string
		want string
	}{
		{"zstd, br", "zstd"},
		{"br, gzip", "br"},
		{"gzip", "gzip"},
	} {
		req, _ := http.NewRequest("GET", "http://"+addr+"/static/style.css", nil)
		req.Header.Set("Accept-Encoding", tc.ae)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("static ae=%q: %v", tc.ae, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != tc.want {
			t.Fatalf("static ae=%q: status=%d ce=%q, want 200 %q", tc.ae, resp.StatusCode, resp.Header.Get("Content-Encoding"), tc.want)
		}
		if got := string(v060Decompress(t, tc.want, raw)); got != staticPayload {
			t.Fatalf("static ae=%q: decompressed body mismatch", tc.ae)
		}
	}

	// 3. Redirect with dynamic compression.
	req, _ := http.NewRequest("GET", "http://"+addr+"/redir", nil)
	req.Header.Set("Accept-Encoding", "br")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("redir: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/target" {
		t.Fatalf("redir: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.Header.Get("Content-Encoding") != "br" {
		t.Fatalf("redir Content-Encoding=%q, want br", resp.Header.Get("Content-Encoding"))
	}
	if dec := string(v060Decompress(t, "br", raw)); !strings.Contains(dec, "/target") {
		t.Fatalf("redir decompressed body=%q, want link to /target", dec)
	}
}

func TestV060_M3_StaticPrecompressed_Sidecars(t *testing.T) {
	root := t.TempDir()
	rawContent := []byte("plain-original-app-js-content")
	zstMarker := []byte("precompressed-zstd-sidecar-payload")
	brMarker := []byte("precompressed-brotli-sidecar-payload")
	gzMarker := []byte("precompressed-gzip-sidecar-payload")

	zstBytes, err := compressBytes("zstd", 1, zstMarker)
	if err != nil {
		t.Fatal(err)
	}
	brBytes, err := compressBytes("br", 4, brMarker)
	if err != nil {
		t.Fatal(err)
	}
	gzBytes, err := compressBytes("gzip", 6, gzMarker)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "app.js"), rawContent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.js.zst"), zstBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.js.br"), brBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.js.gz"), gzBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Second file has ONLY .gz sidecar (no .zst or .br) to test fallback without double compression.
	if err := os.WriteFile(filepath.Join(root, "onlygz.txt"), rawContent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "onlygz.txt.gz"), gzBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewHTTPServer(
		&ListenerConfig{
			Name:     "precomp",
			Addr:     "127.0.0.1:0",
			Protocol: "http",
			Compression: config.CompressionConfig{
				Enabled:             true,
				Algorithms:          []string{"zstd", "br", "gzip"},
				StaticPrecompressed: true,
			},
			Routes: []config.RouteConfig{{
				Match:  config.RouteMatch{PathPrefix: "/"},
				Static: config.StaticConfig{Root: root},
			}},
		},
		nil, nil, nil, nil, nil, nil, nil,
	)
	_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	for _, tc := range []struct {
		path    string
		ae      string
		wantEnc string
		wantDec []byte
	}{
		{"/app.js", "zstd, br, gzip", "zstd", zstMarker},
		{"/app.js", "br, gzip", "br", brMarker},
		{"/app.js", "gzip", "gzip", gzMarker},
		{"/app.js", "", "", rawContent},
		{"/onlygz.txt", "br, gzip", "gzip", gzMarker},
	} {
		req, _ := http.NewRequest("GET", "http://"+addr+tc.path, nil)
		if tc.ae != "" {
			req.Header.Set("Accept-Encoding", tc.ae)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s ae=%q: %v", tc.path, tc.ae, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != tc.wantEnc {
			t.Fatalf("%s ae=%q: status=%d ce=%q, want 200 %q", tc.path, tc.ae, resp.StatusCode, resp.Header.Get("Content-Encoding"), tc.wantEnc)
		}
		got := v060Decompress(t, tc.wantEnc, raw)
		if !bytes.Equal(got, tc.wantDec) {
			t.Fatalf("%s ae=%q: decoded=%q, want %q", tc.path, tc.ae, got, tc.wantDec)
		}
	}
}

func TestV060_M3_Cache_RFC9111_FullLifecycle(t *testing.T) {
	t.Run("s-maxage_max-age_and_stampede_lock", func(t *testing.T) {
		var slowHits atomic.Int32
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := slowHits.Add(1)
			time.Sleep(120 * time.Millisecond)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "public, max-age=1, s-maxage=60")
			fmt.Fprintf(w, "coalesced-%d", n)
		}))
		defer be.Close()
		target := strings.TrimPrefix(be.URL, "http://")

		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "stampede",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
				Cache: config.CacheConfig{
					Enabled:      true,
					Lock:         true,
					LockTimeout:  "5s",
					StatusHeader: true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

		const N = 20
		var wg sync.WaitGroup
		var misses, hitsCount atomic.Int32
		errs := make(chan error, N)
		client := &http.Client{Timeout: 5 * time.Second}
		for i := 0; i < N; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := client.Get("http://" + addr + "/hot")
				if err != nil {
					errs <- err
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK || string(b) != "coalesced-1" {
					errs <- fmt.Errorf("got status=%d body=%q, want 200 coalesced-1", resp.StatusCode, b)
					return
				}
				switch resp.Header.Get("X-Cache-Status") {
				case "MISS":
					misses.Add(1)
				case "HIT":
					hitsCount.Add(1)
				default:
					errs <- fmt.Errorf("unexpected X-Cache-Status=%q", resp.Header.Get("X-Cache-Status"))
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if slowHits.Load() != 1 {
			t.Fatalf("upstream hits=%d, want 1 (stampede lock failed)", slowHits.Load())
		}
		if misses.Load() != 1 || hitsCount.Load() != N-1 {
			t.Fatalf("misses=%d hits=%d, want 1 and %d", misses.Load(), hitsCount.Load(), N-1)
		}
	})

	t.Run("304_revalidation", func(t *testing.T) {
		var reqCount atomic.Int32
		var sawINM atomic.Bool
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			if r.Header.Get("If-None-Match") == `"v1"` {
				sawINM.Store(true)
				w.Header().Set("ETag", `"v1"`)
				w.Header().Set("Cache-Control", "public, max-age=60")
				w.Header().Set("X-Refreshed", "yes")
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "public, max-age=1")
			_, _ = io.WriteString(w, "revalidated-body")
		}))
		defer be.Close()
		target := strings.TrimPrefix(be.URL, "http://")

		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "reval",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
				Cache: config.CacheConfig{
					Enabled:      true,
					StatusHeader: true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		// 1. Initial MISS populates cache with max-age=1, ETag="v1".
		resp, err := client.Get("http://" + addr + "/etag")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("X-Cache-Status") != "MISS" || string(b) != "revalidated-body" {
			t.Fatalf("first: status=%q body=%q", resp.Header.Get("X-Cache-Status"), b)
		}

		// Force entry expiration immediately by backdating FreshUntil so test runs fast.
		key := CacheKeyWithEncoding("GET", addr, "/etag", "", "identity")
		e, _ := s.ResponseCache.Lookup(key)
		if e == nil {
			t.Fatalf("expected cached entry for key %q", key)
		}
		expired := *e
		expired.FreshUntil = time.Now().Add(-time.Second)
		expired.ExpiresAt = expired.FreshUntil
		s.ResponseCache.Put(key, &expired)

		// 2. Next request triggers conditional 304 revalidation -> 200 OK with cached body + REVALIDATED!
		resp, err = client.Get("http://" + addr + "/etag")
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "revalidated-body" {
			t.Fatalf("reval: code=%d body=%q", resp.StatusCode, b)
		}
		if resp.Header.Get("X-Cache-Status") != "REVALIDATED" {
			t.Fatalf("reval: X-Cache-Status=%q, want REVALIDATED", resp.Header.Get("X-Cache-Status"))
		}
		if resp.Header.Get("X-Refreshed") != "yes" {
			t.Fatalf("reval: merged header X-Refreshed=%q, want yes", resp.Header.Get("X-Refreshed"))
		}
		if !sawINM.Load() {
			t.Fatal("upstream never received If-None-Match")
		}

		// 3. Subsequent request is a fresh HIT without touching upstream!
		before := reqCount.Load()
		resp, err = client.Get("http://" + addr + "/etag")
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("X-Cache-Status") != "HIT" || string(b) != "revalidated-body" || reqCount.Load() != before {
			t.Fatalf("post-reval: status=%q body=%q reqs=%d (before %d)", resp.Header.Get("X-Cache-Status"), b, reqCount.Load(), before)
		}
	})

	t.Run("stale_while_revalidate_async_refresh", func(t *testing.T) {
		var version atomic.Int32
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := version.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "public, max-age=60")
			fmt.Fprintf(w, "v%d", v)
		}))
		defer be.Close()
		target := strings.TrimPrefix(be.URL, "http://")

		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "swr",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
				Cache: config.CacheConfig{
					Enabled:              true,
					StaleWhileRevalidate: "30s",
					StatusHeader:         true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + addr + "/feed")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "v1" || resp.Header.Get("X-Cache-Status") != "MISS" {
			t.Fatalf("cold: body=%q status=%q", b, resp.Header.Get("X-Cache-Status"))
		}

		// Expire fresh window while keeping StaleUntil in the future.
		key := CacheKeyWithEncoding("GET", addr, "/feed", "", "identity")
		e, _ := s.ResponseCache.Lookup(key)
		if e == nil {
			t.Fatalf("expected cached entry for key %q", key)
		}
		stale := *e
		stale.FreshUntil = time.Now().Add(-time.Second)
		stale.ExpiresAt = stale.FreshUntil
		stale.StaleUntil = time.Now().Add(30 * time.Second)
		s.ResponseCache.Put(key, &stale)

		// Request receives stale v1 IMMEDIATELY with X-Cache-Status: STALE, triggering async refresh to v2.
		resp, err = client.Get("http://" + addr + "/feed")
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "v1" || resp.Header.Get("X-Cache-Status") != "STALE" {
			t.Fatalf("swr: body=%q status=%q, want v1 STALE", b, resp.Header.Get("X-Cache-Status"))
		}

		// Wait for background refresh to complete and populate v2 as a fresh HIT.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			resp, err = client.Get("http://" + addr + "/feed")
			if err != nil {
				t.Fatal(err)
			}
			b, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) == "v2" && resp.Header.Get("X-Cache-Status") == "HIT" {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("background SWR refresh did not update cache to v2 (last body=%q status=%q)", b, resp.Header.Get("X-Cache-Status"))
	})

	t.Run("stale_if_error_502_and_connect_fail", func(t *testing.T) {
		var failMode atomic.Bool
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if failMode.Load() {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, "upstream broken")
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = io.WriteString(w, "good-cached-copy")
		}))
		defer be.Close()
		target := strings.TrimPrefix(be.URL, "http://")

		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "sie",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
				Cache: config.CacheConfig{
					Enabled:      true,
					StaleIfError: "5m",
					StatusHeader: true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", false, s)

		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + addr + "/resilient")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "good-cached-copy" {
			t.Fatalf("cold body=%q", b)
		}

		// Expire FreshUntil while ErrorStaleUntil remains active.
		key := CacheKeyWithEncoding("GET", addr, "/resilient", "", "identity")
		e, _ := s.ResponseCache.Lookup(key)
		if e == nil {
			t.Fatalf("expected cached entry for key %q", key)
		}
		stale := *e
		stale.FreshUntil = time.Now().Add(-time.Second)
		stale.ExpiresAt = stale.FreshUntil
		stale.ErrorStaleUntil = time.Now().Add(5 * time.Minute)
		s.ResponseCache.Put(key, &stale)

		// 1. Upstream returns 502 -> client gets 200 good-cached-copy + STALE!
		failMode.Store(true)
		resp, err = client.Get("http://" + addr + "/resilient")
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "good-cached-copy" || resp.Header.Get("X-Cache-Status") != "STALE" {
			t.Fatalf("sie on 502: code=%d body=%q status=%q", resp.StatusCode, b, resp.Header.Get("X-Cache-Status"))
		}

		// 2. Upstream completely down (connect failure) -> still serves 200 good-cached-copy + STALE!
		be.Close()
		resp, err = client.Get("http://" + addr + "/resilient")
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "good-cached-copy" || resp.Header.Get("X-Cache-Status") != "STALE" {
			t.Fatalf("sie on connect fail: code=%d body=%q status=%q", resp.StatusCode, b, resp.Header.Get("X-Cache-Status"))
		}
	})

	t.Run("disk_tier_persistence", func(t *testing.T) {
		diskDir := t.TempDir()
		var hits atomic.Int32
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "public, max-age=120")
			fmt.Fprintf(w, "disk-body-%d", n)
		}))
		defer be.Close()
		target := strings.TrimPrefix(be.URL, "http://")

		makeSrv := func() *HTTPServer {
			return NewHTTPServer(
				&ListenerConfig{
					Name:     "disk-site",
					Addr:     "127.0.0.1:0",
					Protocol: "http",
					Backend:  "be",
					Cache: config.CacheConfig{
						Enabled:      true,
						MaxSize:      "1MB",
						Dir:          diskDir,
						MaxDiskSize:  "10MB",
						StatusHeader: true,
					},
				},
				map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
				map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
				nil, nil, nil, nil, nil,
			)
		}

		// Server 1 populates memory + disk tier.
		s1 := makeSrv()
		ts1 := httptest.NewServer(s1)
		req, _ := http.NewRequest("GET", ts1.URL+"/persisted", nil)
		req.Host = "cache.example.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "disk-body-1" || resp.Header.Get("X-Cache-Status") != "MISS" {
			t.Fatalf("s1: body=%q status=%q", b, resp.Header.Get("X-Cache-Status"))
		}
		if s1.ResponseCache.DiskLen() != 1 {
			t.Fatalf("s1 DiskLen=%d, want 1", s1.ResponseCache.DiskLen())
		}
		ts1.Close()
		s1.Close()

		// Brand-new Server 2 opens the same diskDir -> serves warm HIT without hitting upstream!
		s2 := makeSrv()
		defer s2.Close()
		ts2 := httptest.NewServer(s2)
		defer ts2.Close()

		req2, _ := http.NewRequest("GET", ts2.URL+"/persisted", nil)
		req2.Host = "cache.example.test"
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		b2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if string(b2) != "disk-body-1" || resp2.Header.Get("X-Cache-Status") != "HIT" {
			t.Fatalf("s2 disk hit: body=%q status=%q, want disk-body-1 HIT", b2, resp2.Header.Get("X-Cache-Status"))
		}
		if hits.Load() != 1 {
			t.Fatalf("upstream hits=%d, want 1 (should have been served from disk tier)", hits.Load())
		}
	})
}

func TestV060_M3_Cache_FastPath_H1_H2_H3(t *testing.T) {
	if !web.Supported() {
		t.Skip("ngx event loops not supported on this platform")
	}

	var getHits, postHits atomic.Int32
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.Method == http.MethodPost {
			n := postHits.Add(1)
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "post:%s:%d", body, n)
			return
		}
		n := getHits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		fmt.Fprintf(w, "cached-val-%d", n)
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	// 1. Plaintext HTTP/1.1 fast-path cache HITs + POST CachePass.
	t.Run("H1", func(t *testing.T) {
		getHits.Store(0)
		postHits.Store(0)
		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "fast-cache-h1",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				Backend:  "be",
				Cache: config.CacheConfig{
					Enabled:      true,
					StatusHeader: true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		if s.fastIneligible() {
			t.Fatal("cached site without dynamic compression must be fast-path eligible")
		}
		if s.fastSite().CacheLookup == nil {
			t.Fatal("fastSite().CacheLookup must be wired when ResponseCache is enabled")
		}
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", true, s)

		// First request on fresh connection misses (handed off to net/http to populate cache).
		tr1 := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
		c1 := &http.Client{Transport: tr1, Timeout: 5 * time.Second}
		resp, err := c1.Get("http://" + addr + "/fast-item")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "cached-val-1" || resp.Header.Get("X-Cache-Status") != "MISS" {
			t.Fatalf("H1 miss: body=%q status=%q", b, resp.Header.Get("X-Cache-Status"))
		}

		// Subsequent requests on new keep-alive TCP connection are served directly by ngx epoll fast path!
		c2 := &http.Client{Transport: &http.Transport{DisableCompression: true}, Timeout: 5 * time.Second}
		defer c2.CloseIdleConnections()
		for i := 0; i < 5; i++ {
			resp, err := c2.Get("http://" + addr + "/fast-item")
			if err != nil {
				t.Fatalf("H1 hit %d: %v", i, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(b) != "cached-val-1" || resp.Header.Get("X-Cache-Status") != "HIT" {
				t.Fatalf("H1 hit %d: code=%d body=%q status=%q", i, resp.StatusCode, b, resp.Header.Get("X-Cache-Status"))
			}
		}
		if getHits.Load() != 1 {
			t.Fatalf("H1 getHits=%d, want 1", getHits.Load())
		}
		// POST stays on fast path (CachePass) and reaches backend every time.
		for i := 1; i <= 2; i++ {
			resp, err := c2.Post("http://"+addr+"/fast-item", "text/plain", strings.NewReader("hi"))
			if err != nil {
				t.Fatalf("H1 POST %d: %v", i, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			want := fmt.Sprintf("post:hi:%d", i)
			if string(b) != want {
				t.Fatalf("H1 POST %d: body=%q, want %q", i, b, want)
			}
		}
	})

	// 2. HTTPS HTTP/2 and HTTP/3 fast-path cache HITs on the same BindGroup.
	t.Run("H2_and_H3", func(t *testing.T) {
		getHits.Store(0)
		pki := newCAPKI(t, "fast-cache-h2h3")
		addr := freeAddr(t)
		_, portStr, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(portStr)

		s := NewHTTPServer(
			&ListenerConfig{
				Name:        "fast-cache-tls",
				Addr:        addr,
				Protocol:    "https",
				Port:        port,
				HTTP3:       true,
				Backend:     "be",
				ServerNames: []string{"a.test"},
				TLS:         &config.TLSConfig{Cert: pki.srvCert, Key: pki.srvKey},
				Cache: config.CacheConfig{
					Enabled:      true,
					StatusHeader: true,
				},
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		g, bound := v060StartGroup(t, addr, "https", true, s)
		if g.fast == nil || g.h3loops == nil {
			t.Fatal("expected ngx fast TCP and HTTP/3 event loops to be active")
		}

		// H2: stream 1 populates cache, streams 2..6 hit on the SAME H2 connection!
		h2c := v060H2TLSClient(pki)
		defer h2c.CloseIdleConnections()
		for i := 0; i < 6; i++ {
			req, _ := http.NewRequest("GET", "https://"+bound+"/h2-cached", nil)
			req.Host = "a.test"
			resp, err := h2c.Do(req)
			if err != nil {
				t.Fatalf("H2 req %d: %v", i, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			wantStatus := "HIT"
			if i == 0 {
				wantStatus = "MISS"
			}
			if resp.ProtoMajor != 2 || string(b) != "cached-val-1" || resp.Header.Get("X-Cache-Status") != wantStatus {
				t.Fatalf("H2 req %d: proto=%s body=%q status=%q, want H2 cached-val-1 %s",
					i, resp.Proto, b, resp.Header.Get("X-Cache-Status"), wantStatus)
			}
		}
		if getHits.Load() != 1 {
			t.Fatalf("H2 getHits=%d, want 1", getHits.Load())
		}

		// H3: stream 1 populates a new key, streams 2..6 serve directly from ngx QUIC loop cache HIT!
		h3tr := &http3.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pki.pool,
				ServerName: "a.test",
				NextProtos: []string{http3.NextProtoH3},
			},
			DisableCompression: true,
		}
		defer h3tr.Close()
		h3c := &http.Client{Transport: h3tr, Timeout: 5 * time.Second}
		for i := 0; i < 6; i++ {
			req, _ := http.NewRequest("GET", "https://"+bound+"/h3-cached", nil)
			req.Host = "a.test"
			resp, err := h3c.Do(req)
			if err != nil {
				t.Fatalf("H3 req %d: %v", i, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			wantStatus := "HIT"
			if i == 0 {
				wantStatus = "MISS"
			}
			if resp.ProtoMajor != 3 || string(b) != "cached-val-2" || resp.Header.Get("X-Cache-Status") != wantStatus {
				t.Fatalf("H3 req %d: proto=%s body=%q status=%q, want H3 cached-val-2 %s",
					i, resp.Proto, b, resp.Header.Get("X-Cache-Status"), wantStatus)
			}
		}
		if getHits.Load() != 2 {
			t.Fatalf("H3 getHits=%d, want 2", getHits.Load())
		}
	})
}

// ============================================================================
// M4 — Client H2C, Upstream H2C/H2/gRPC/H3, and HTTP/3 ECN/QPACK/0-RTT
// ============================================================================

func TestV060_M4_ClientH2C_FastAndSlow(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "ok:%s:%s:%s", r.Method, r.URL.Path, body)
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	v060RunFastAndSlow(t, func(t *testing.T, fast bool) {
		s := NewHTTPServer(
			&ListenerConfig{
				Name:     "h2c-listener",
				Addr:     "127.0.0.1:0",
				Protocol: "http",
				H2C:      true,
				Backend:  "be",
			},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
			map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", fast, s)

		// 1. Multiplexed H2C streams (12 concurrent GET + POST).
		h2cClient := v060H2CClient()
		defer h2cClient.CloseIdleConnections()
		const n = 12
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				var req *http.Request
				var want string
				if i%2 == 0 {
					req, _ = http.NewRequest("GET", fmt.Sprintf("http://%s/g/%d", addr, i), nil)
					want = fmt.Sprintf("ok:GET:/g/%d:", i)
				} else {
					payload := fmt.Sprintf("msg-%d", i)
					req, _ = http.NewRequest("POST", fmt.Sprintf("http://%s/p/%d", addr, i), strings.NewReader(payload))
					want = fmt.Sprintf("ok:POST:/p/%d:%s", i, payload)
				}
				resp, err := h2cClient.Do(req)
				if err != nil {
					errs <- err
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.Proto != "HTTP/2.0" || resp.StatusCode != http.StatusOK || string(b) != want {
					errs <- fmt.Errorf("stream %d: proto=%q status=%d body=%q, want HTTP/2.0 200 %q",
						i, resp.Proto, resp.StatusCode, b, want)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		// 2. HTTP/1.1 coexistence on the exact same H2C-enabled listener.
		h1Client := &http.Client{Timeout: 5 * time.Second}
		defer h1Client.CloseIdleConnections()
		resp, err := h1Client.Get("http://" + addr + "/h1-ok")
		if err != nil {
			t.Fatalf("H1 GET: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Proto != "HTTP/1.1" || string(b) != "ok:GET:/h1-ok:" {
			t.Fatalf("H1 coexist: proto=%q body=%q", resp.Proto, b)
		}
	})
}

func startH2COnlyBackend(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: p}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func startH2TLSOnlyBackend(t *testing.T, pki *caPKI, h http.Handler) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(pki.srvCert, pki.srvKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	p := new(http.Protocols)
	p.SetHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: p}
	go srv.Serve(tlsLn)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func TestV060_M4_UpstreamH2C_And_H2(t *testing.T) {
	// 1. Upstream protocol: h2c (cleartext HTTP/2 backend).
	t.Run("upstream_h2c", func(t *testing.T) {
		upAddr := startH2COnlyBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "proto=%d tls=%v path=%s", r.ProtoMajor, r.TLS != nil, r.URL.Path)
		}))
		s := NewHTTPServer(
			&ListenerConfig{Name: "up-h2c", Addr: "127.0.0.1:0", Protocol: "http", Backend: "be"},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{upAddr})},
			map[string]*config.Backend{"be": {Name: "be", Protocol: "h2c", Servers: []string{upAddr}}},
			nil, nil, nil, nil, nil,
		)
		if !s.fastSite().Backends["be"].Slow {
			t.Fatal("h2c backend must be marked Slow on ngx fast site")
		}
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", true, s)

		resp, err := http.Get("http://" + addr + "/hello-h2c")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "proto=2 tls=false path=/hello-h2c" {
			t.Fatalf("upstream h2c: status=%d body=%q", resp.StatusCode, b)
		}
	})

	// 2. Upstream protocol: h2 (TLS HTTP/2 backend + fail-closed when TLS missing/invalid).
	t.Run("upstream_h2_and_fail_closed", func(t *testing.T) {
		pki := newCAPKI(t, "up-h2")
		upAddr := startH2TLSOnlyBackend(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "proto=%d tls=%v sni=%s", r.ProtoMajor, r.TLS != nil, r.TLS.ServerName)
		}))

		s := NewHTTPServer(
			&ListenerConfig{Name: "up-h2", Addr: "127.0.0.1:0", Protocol: "http", Backend: "be"},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{upAddr})},
			map[string]*config.Backend{"be": {
				Name:     "be",
				Protocol: "h2",
				Servers:  []string{upAddr},
				BackendTLS: config.BackendTLSConfig{
					Enabled:    true,
					CACert:     pki.caPath,
					ServerName: "a.test",
				},
			}},
			nil, nil, nil, nil, nil,
		)
		_, addr := v060StartGroup(t, "127.0.0.1:0", "http", true, s)

		resp, err := http.Get("http://" + addr + "/hello-h2")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "proto=2 tls=true sni=a.test" {
			t.Fatalf("upstream h2: status=%d body=%q", resp.StatusCode, b)
		}

		// Fail-closed: protocol h2 with missing backend_tls.enabled must return 502 (never plaintext!).
		sBad := NewHTTPServer(
			&ListenerConfig{Name: "up-h2-bad", Addr: "127.0.0.1:0", Protocol: "http", Backend: "be"},
			map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{upAddr})},
			map[string]*config.Backend{"be": {Name: "be", Protocol: "h2", Servers: []string{upAddr}}},
			nil, nil, nil, nil, nil,
		)
		_, badAddr := v060StartGroup(t, "127.0.0.1:0", "http", false, sBad)
		respBad, err := http.Get("http://" + badAddr + "/should-fail")
		if err != nil {
			t.Fatal(err)
		}
		respBad.Body.Close()
		if respBad.StatusCode != http.StatusBadGateway {
			t.Fatalf("h2 without backend_tls: status=%d, want 502", respBad.StatusCode)
		}
	})
}

func TestV060_M4_UpstreamGRPC_CleartextAndTLS(t *testing.T) {
	pki := newCAPKI(t, "up-grpc")

	makeGRPCHandler := func(chunk1Read chan struct{}) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/svc.Slow/Timeout" {
				time.Sleep(400 * time.Millisecond)
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.ProtoMajor != 2 {
				http.Error(w, "need h2", http.StatusHTTPVersionNotSupported)
				return
			}
			if !strings.EqualFold(r.Header.Get("TE"), "trailers") {
				http.Error(w, "missing TE: trailers", http.StatusBadRequest)
				return
			}
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Add("Trailer", "Grpc-Status")
			w.Header().Add("Trailer", "Grpc-Message")
			w.Header().Add("Trailer", "X-Custom-Trailer")
			w.WriteHeader(http.StatusOK)

			_, _ = w.Write([]byte("chunk1\n"))
			flusher.Flush()
			// Wait until client actually observed chunk1 before writing chunk2 (proves FlushInterval = -1!).
			select {
			case <-chunk1Read:
			case <-time.After(3 * time.Second):
			}
			_, _ = w.Write([]byte("chunk2\n"))
			flusher.Flush()

			w.Header().Set("Grpc-Status", "0")
			w.Header().Set("Grpc-Message", "all-good")
			w.Header().Set("X-Custom-Trailer", "verified")
		})
	}

	for _, useTLS := range []bool{false, true} {
		name := "cleartext"
		if useTLS {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			v060RunFastAndSlow(t, func(t *testing.T, fast bool) {
				chunk1Read := make(chan struct{})
				var upAddr string
				if useTLS {
					upAddr = startH2TLSOnlyBackend(t, pki, makeGRPCHandler(chunk1Read))
				} else {
					upAddr = startH2COnlyBackend(t, makeGRPCHandler(chunk1Read))
				}

				beCfg := &config.Backend{
					Name:     "grpc-be",
					Protocol: "grpc",
					Servers:  []string{upAddr},
					Timeouts: config.TimeoutConfig{ResponseHeader: "150ms"},
				}
				if useTLS {
					beCfg.BackendTLS = config.BackendTLSConfig{
						Enabled:    true,
						CACert:     pki.caPath,
						ServerName: "a.test",
					}
				}

				// Dead port for upstream-down gRPC error test.
				deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
				deadAddr := deadLn.Addr().String()
				deadLn.Close()
				downCfg := &config.Backend{
					Name:     "grpc-down",
					Protocol: "grpc",
					Servers:  []string{deadAddr},
				}

				s := NewHTTPServer(
					&ListenerConfig{
						Name:     "grpc-edge",
						Addr:     "127.0.0.1:0",
						Protocol: "http",
						H2C:      true,
						Backend:  "grpc-be",
						Routes: []config.RouteConfig{{
							Match:   config.RouteMatch{PathPrefix: "/down/"},
							Backend: "grpc-down",
						}},
					},
					map[string]lb.Balancer{
						"grpc-be":   lb.NewRoundRobin([]string{upAddr}),
						"grpc-down": lb.NewRoundRobin([]string{deadAddr}),
					},
					map[string]*config.Backend{
						"grpc-be":   beCfg,
						"grpc-down": downCfg,
					},
					nil, nil, nil, nil, nil,
				)
				_, addr := v060StartGroup(t, "127.0.0.1:0", "http", fast, s)

				client := v060H2CClient()
				defer client.CloseIdleConnections()

				// 1. Streaming gRPC call: chunk1 arrives immediately before chunk2 is sent, trailers preserved!
				req, _ := http.NewRequest("POST", "http://"+addr+"/svc.Stream/Call", strings.NewReader("req-frame"))
				req.Header.Set("Content-Type", "application/grpc")
				req.Header.Set("TE", "trailers")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("gRPC call: %v", err)
				}
				buf := make([]byte, len("chunk1\n"))
				if _, err := io.ReadFull(resp.Body, buf); err != nil {
					resp.Body.Close()
					t.Fatalf("read chunk1: %v", err)
				}
				if string(buf) != "chunk1\n" {
					resp.Body.Close()
					t.Fatalf("chunk1=%q", buf)
				}
				// Unblock upstream to send chunk2 + trailers.
				close(chunk1Read)
				rest, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("read chunk2: %v", err)
				}
				if string(rest) != "chunk2\n" {
					t.Fatalf("chunk2=%q, want chunk2\\n", rest)
				}
				if resp.Trailer.Get("Grpc-Status") != "0" ||
					resp.Trailer.Get("Grpc-Message") != "all-good" ||
					resp.Trailer.Get("X-Custom-Trailer") != "verified" {
					t.Fatalf("gRPC trailers=%v", resp.Trailer)
				}

				// 2. Upstream down with application/grpc -> HTTP 200 + Grpc-Status: 14 (UNAVAILABLE).
				downReq, _ := http.NewRequest("POST", "http://"+addr+"/down/svc.Echo/Call", nil)
				downReq.Header.Set("Content-Type", "application/grpc")
				downResp, err := client.Do(downReq)
				if err != nil {
					t.Fatalf("gRPC down: %v", err)
				}
				downResp.Body.Close()
				if downResp.StatusCode != http.StatusOK ||
					downResp.Header.Get("Content-Type") != "application/grpc" ||
					downResp.Header.Get("Grpc-Status") != "14" ||
					downResp.Header.Get("Grpc-Message") == "" {
					t.Fatalf("gRPC down: code=%d ct=%q grpc-status=%q grpc-msg=%q",
						downResp.StatusCode, downResp.Header.Get("Content-Type"),
						downResp.Header.Get("Grpc-Status"), downResp.Header.Get("Grpc-Message"))
				}

				// 3. Non-gRPC request to down grpc backend -> standard HTTP 502!
				plainDownReq, _ := http.NewRequest("GET", "http://"+addr+"/down/health", nil)
				plainDownResp, err := client.Do(plainDownReq)
				if err != nil {
					t.Fatalf("plain down: %v", err)
				}
				plainDownResp.Body.Close()
				if plainDownResp.StatusCode != http.StatusBadGateway {
					t.Fatalf("non-gRPC down: status=%d, want 502", plainDownResp.StatusCode)
				}

				// 4. Upstream response_header timeout -> HTTP 200 + Grpc-Status: 4 (DEADLINE_EXCEEDED).
				toReq, _ := http.NewRequest("POST", "http://"+addr+"/svc.Slow/Timeout", nil)
				toReq.Header.Set("Content-Type", "application/grpc")
				toResp, err := client.Do(toReq)
				if err != nil {
					t.Fatalf("gRPC timeout: %v", err)
				}
				toResp.Body.Close()
				if toResp.StatusCode != http.StatusOK || toResp.Header.Get("Grpc-Status") != "4" {
					t.Fatalf("gRPC timeout: code=%d grpc-status=%q grpc-msg=%q, want 200 Grpc-Status=4",
						toResp.StatusCode, toResp.Header.Get("Grpc-Status"), toResp.Header.Get("Grpc-Message"))
				}
			})
		})
	}
}

func TestV060_M4_UpstreamH3(t *testing.T) {
	pki := newCAPKI(t, "up-h3")
	cert, err := tls.LoadX509KeyPair(pki.srvCert, pki.srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upAddr := pc.LocalAddr().String()

	h3Srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
		}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Upstream-Proto", r.Proto)
			fmt.Fprintf(w, "h3-ok:proto=%d:path=%s", r.ProtoMajor, r.URL.Path)
		}),
	}
	go h3Srv.Serve(pc)
	t.Cleanup(func() {
		_ = h3Srv.Close()
		_ = pc.Close()
	})

	s := NewHTTPServer(
		&ListenerConfig{Name: "up-h3", Addr: "127.0.0.1:0", Protocol: "http", Backend: "be"},
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{upAddr})},
		map[string]*config.Backend{"be": {
			Name:     "be",
			Protocol: "h3",
			Servers:  []string{upAddr},
			BackendTLS: config.BackendTLSConfig{
				Enabled:    true,
				CACert:     pki.caPath,
				ServerName: "a.test",
			},
			Timeouts: config.TimeoutConfig{Connect: "3s"},
		}},
		nil, nil, nil, nil, nil,
	)
	if !s.fastSite().Backends["be"].Slow {
		t.Fatal("h3 backend must be marked Slow on ngx fast site")
	}
	_, addr := v060StartGroup(t, "127.0.0.1:0", "http", true, s)

	client := &http.Client{Timeout: 5 * time.Second}
	for i := 0; i < 3; i++ {
		resp, err := client.Get(fmt.Sprintf("http://%s/quic/%d", addr, i))
		if err != nil {
			t.Fatalf("H3 upstream req %d: %v", i, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := fmt.Sprintf("h3-ok:proto=3:path=/quic/%d", i)
		if resp.StatusCode != http.StatusOK || string(b) != want {
			t.Fatalf("H3 upstream req %d: status=%d body=%q, want 200 %q", i, resp.StatusCode, b, want)
		}
	}

	// Fail-closed: h3 backend with unreadable CA returns 502 (never plaintext).
	sBad := NewHTTPServer(
		&ListenerConfig{Name: "up-h3-bad", Addr: "127.0.0.1:0", Protocol: "http", Backend: "be"},
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{upAddr})},
		map[string]*config.Backend{"be": {
			Name:     "be",
			Protocol: "h3",
			Servers:  []string{upAddr},
			BackendTLS: config.BackendTLSConfig{
				Enabled: true,
				CACert:  filepath.Join(t.TempDir(), "missing.pem"),
			},
		}},
		nil, nil, nil, nil, nil,
	)
	_, badAddr := v060StartGroup(t, "127.0.0.1:0", "http", false, sBad)
	respBad, err := client.Get("http://" + badAddr + "/fail")
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadGateway {
		t.Fatalf("h3 bad CA: status=%d, want 502", respBad.StatusCode)
	}
}

func TestV060_M4_HTTP3Limits_ECN_QPACK_ZeroRTT(t *testing.T) {
	t.Cleanup(func() {
		SetHTTP3Limits(h3DefaultLimits.cfg)
		h3Limits.Store(nil)
	})

	cfg := config.HTTP3Config{
		ECN:                    true,
		QPACKMaxTableCapacity:  "16KB",
		QPACKMaxBlockedStreams: 12,
		ZeroRTT:                true,
	}
	SetHTTP3Limits(cfg.Resolve())

	got := fastH3Limits()
	if !got.ECN {
		t.Error("fastH3Limits().ECN = false, want true")
	}
	if got.QPACKMaxTableCapacity != 16<<10 {
		t.Errorf("fastH3Limits().QPACKMaxTableCapacity = %d, want %d", got.QPACKMaxTableCapacity, 16<<10)
	}
	if got.QPACKMaxBlockedStreams != 12 {
		t.Errorf("fastH3Limits().QPACKMaxBlockedStreams = %d, want 12", got.QPACKMaxBlockedStreams)
	}
	if !got.ZeroRTT {
		t.Error("fastH3Limits().ZeroRTT = false, want true")
	}
}
