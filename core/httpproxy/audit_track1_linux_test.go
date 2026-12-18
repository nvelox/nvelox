//go:build linux

package httpproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/lb"
)

// SEC-NV-2 & SEC-NV-4 (Linux ngx/web fast path): multi-line Cache-Control,
// Pragma, Authorization, Accept-Encoding, and forwarding headers must behave
// identically on the Linux epoll fast path and the net/http slow path.
func TestSECNV2_FastPathMultiHeaderCacheParity(t *testing.T) {
	if !fastPathEnabled() {
		t.Skip("event loops unavailable")
	}

	var hits atomic.Int64
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		if strings.Contains(strings.Join(r.Header.Values("Accept-Encoding"), ","), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "text/plain")
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = fmt.Fprintf(gw, "gz-hit-%d-xfh=%s", n, r.Header.Get("X-Forwarded-Host"))
			_ = gw.Close()
			_, _ = w.Write(buf.Bytes())
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "id-hit-%d-xfh=%s", n, r.Header.Get("X-Forwarded-Host"))
	}))
	defer be.Close()
	target := strings.TrimPrefix(be.URL, "http://")

	s := NewHTTPServer(
		&ListenerConfig{
			Name:           "sec-nv-2-fast",
			Addr:           "127.0.0.1:0",
			Protocol:       "http",
			Backend:        "be",
			TrustedProxies: []string{"127.0.0.0/8"},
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
		t.Fatal("expected site to be fast-path eligible")
	}

	g, addr := v060StartGroup(t, "127.0.0.1:0", "http", true, s)

	sendRaw := func(rawReq string) (int, http.Header, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, rawReq); err != nil {
			t.Fatalf("write raw request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		rawBody, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		body := string(rawBody)
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			gr, err := gzip.NewReader(bytes.NewReader(rawBody))
			if err != nil {
				t.Fatalf("gunzip: %v", err)
			}
			plain, err := io.ReadAll(gr)
			_ = gr.Close()
			if err != nil {
				t.Fatalf("gunzip read: %v", err)
			}
			body = string(plain)
		}
		return resp.StatusCode, resp.Header, body
	}

	// 1. Seed identity cache entry (MISS -> HIT on fast path).
	code, hdr, body := sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "MISS" || body != "id-hit-1-xfh=" {
		t.Fatalf("seed identity: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "HIT" || body != "id-hit-1-xfh=" {
		t.Fatalf("fast-path HIT: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 2. Multi-line Cache-Control where second line carries no-store MUST bypass cache!
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nCache-Control: max-age=60\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "BYPASS" || body != "id-hit-2-xfh=" {
		t.Fatalf("multi-line Cache-Control no-store bypassed fast-path check: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 3. Multi-line Pragma where second line carries no-cache MUST bypass cache!
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nPragma: public\r\nPragma: no-cache\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "BYPASS" || body != "id-hit-3-xfh=" {
		t.Fatalf("multi-line Pragma no-cache bypassed fast-path check: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 4. Empty first Authorization header + second Authorization header MUST bypass cache!
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nAuthorization:\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "BYPASS" || body != "id-hit-4-xfh=" {
		t.Fatalf("multi-line Authorization bypassed fast-path check: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 5. Multi-line Accept-Encoding (identity on line 1, gzip on line 2) MUST NOT
	// receive the cached identity entry; it must miss, populate gzip variant, then HIT gzip.
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: identity\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "MISS" || !strings.HasPrefix(body, "gz-hit-5") {
		t.Fatalf("multi-line Accept-Encoding served wrong variant: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: identity\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "HIT" || !strings.HasPrefix(body, "gz-hit-5") {
		t.Fatalf("multi-line Accept-Encoding fast-path HIT failed: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 6. SEC-NV-4 fast-path: X-Forwarded-Host isolates cache entries from base request.
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-Host: tenant-b.test\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "MISS" || body != "id-hit-6-xfh=tenant-b.test" {
		t.Fatalf("forwarded-host request served poisoned base cache: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-Host: tenant-b.test\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "HIT" || body != "id-hit-6-xfh=tenant-b.test" {
		t.Fatalf("forwarded-host fast-path HIT failed: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}
	// Base entry remains unpoisoned!
	code, hdr, body = sendRaw("GET /doc HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
	if code != 200 || hdr.Get("X-Cache-Status") != "HIT" || body != "id-hit-1-xfh=" {
		t.Fatalf("base entry poisoned after forwarded-host request: code=%d status=%q body=%q", code, hdr.Get("X-Cache-Status"), body)
	}

	// 7. PERF-NV-1: ReplaceSites on a fast-path BindGroup invokes EvictSites
	// cleanly and serves traffic on the replacement site.
	s2 := NewHTTPServer(
		&ListenerConfig{
			Name:     "sec-nv-2-fast",
			Addr:     "127.0.0.1:0",
			Protocol: "http",
			Backend:  "be",
		},
		map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{target})},
		map[string]*config.Backend{"be": {Name: "be", Servers: []string{target}}},
		nil, nil, nil, nil, nil,
	)
	if err := g.ReplaceSites([]*HTTPServer{s2}); err != nil {
		t.Fatalf("ReplaceSites with fast-path EvictSites: %v", err)
	}
	code, _, body = sendRaw("GET /after-evict HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
	if code != 200 || !strings.HasPrefix(body, "id-hit-") {
		t.Fatalf("after ReplaceSites EvictSites: code=%d body=%q", code, body)
	}
}
