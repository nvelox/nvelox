package httpproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"nvelox/config"
)

// X-Content-Type-Options goes out once. nvelox sets its own on every
// response, and the backend's header fields are added to it: a backend that
// sends one too (another nvelox in front of it, an app that sends its own)
// used to make it two, one more for each nvelox in the chain.

// nosniffBackend answers "ok", with its own X-Content-Type-Options when own.
func nosniffBackend(t *testing.T, own bool) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if own {
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		w.Header().Set("Cache-Control", "public, max-age=60")
		io.WriteString(w, "ok")
	}))
	t.Cleanup(ts.Close)
	return ts
}

// getNosniff does a GET through h and returns the response's status, body and
// X-Content-Type-Options values.
func getNosniff(h http.Handler, path string) (int, string, []string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec.Code, rec.Body.String(), rec.Header().Values("X-Content-Type-Options")
}

func wantOneNosniff(t *testing.T, what string, code int, body string, got []string) {
	t.Helper()
	if code != http.StatusOK || body != "ok" {
		t.Fatalf("%s: HTTP %d %q, want 200 ok", what, code, body)
	}
	if len(got) != 1 || got[0] != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options = %q, want exactly one nosniff", what, got)
	}
}

func TestProxy_NosniffOnce(t *testing.T) {
	for _, own := range []bool{true, false} {
		backend := nosniffBackend(t, own)
		site := secNewSite(t, &ListenerConfig{}, []string{secHost(backend)}, secOpts{})
		code, body, got := getNosniff(site, "/")
		wantOneNosniff(t, map[bool]string{true: "backend with its own", false: "backend without one"}[own], code, body, got)
	}
}

// Three nvelox in a row: still one.
func TestProxy_NosniffOnceThroughAChain(t *testing.T) {
	next := secHost(nosniffBackend(t, false))
	var front *HTTPServer
	for i := 0; i < 3; i++ {
		front = secNewSite(t, &ListenerConfig{}, []string{next}, secOpts{})
		ts := httptest.NewServer(front)
		t.Cleanup(ts.Close)
		next = secHost(ts)
	}
	code, body, got := getNosniff(front, "/")
	wantOneNosniff(t, "three nvelox in a row", code, body, got)
}

// A listener header rule that sets it does not make it two either.
func TestProxy_NosniffOnceWithAHeaderRule(t *testing.T) {
	backend := nosniffBackend(t, true)
	l := &ListenerConfig{Headers: config.HeadersConfig{ResponseAdd: map[string]string{"X-Content-Type-Options": "nosniff"}}}
	site := secNewSite(t, l, []string{secHost(backend)}, secOpts{})
	code, body, got := getNosniff(site, "/")
	wantOneNosniff(t, "response_add rule", code, body, got)
}

// The cached copy of the response keeps none of its own: a hit has one too.
func TestProxy_NosniffOnceFromTheCache(t *testing.T) {
	backend := nosniffBackend(t, true)
	l := &ListenerConfig{Cache: config.CacheConfig{Enabled: true, MaxSize: "1MB"}}
	site := secNewSite(t, l, []string{secHost(backend)}, secOpts{})
	code, body, got := getNosniff(site, "/page")
	wantOneNosniff(t, "cache miss", code, body, got)
	if n := site.ResponseCache.Len(); n != 1 {
		t.Fatalf("%d cache entries after the miss, want 1", n)
	}
	backend.Close() // a second answer can only come from the cache
	code, body, got = getNosniff(site, "/page")
	wantOneNosniff(t, "cache hit", code, body, got)
}

// A FastCGI script that sends its own: one.
func TestFastCGI_NosniffOnce(t *testing.T) {
	cfg, current := fakeFCGIUpstream(t)
	site := phpSite([]config.RouteConfig{{Match: config.RouteMatch{PathRegex: `\.php$`}, FastCGI: cfg}}, nil, config.HeadersConfig{})
	for _, tc := range []struct{ name, head string }{
		{"FastCGI script with its own", "Content-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\n\r\n"},
		{"FastCGI script without one", "Content-Type: text/plain\r\n\r\n"},
	} {
		current.Store(&fcgiReply{out: []byte(tc.head + "ok")})
		code, body, got := getNosniff(site, "/index.php")
		wantOneNosniff(t, tc.name, code, body, got)
	}
}
