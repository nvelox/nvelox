package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/core/denylist"
	"nvelox/core/logging"
	"nvelox/lb"
)

func init() {
	logging.Init("debug", "", "")
}

const testAPIKey = "test-secret-key-12345"

func newTestServer(balancers map[string]lb.Balancer) *Server {
	return NewServer("127.0.0.1:0", testAPIKey, balancers, denylist.New())
}

func authedRequest(method, url string) *http.Request {
	req := httptest.NewRequest(method, url, nil)
	req.Header.Set("X-API-Key", testAPIKey)
	req.RemoteAddr = "127.0.0.1:12345"
	return req
}

func localRequest(method, url string) *http.Request {
	req := httptest.NewRequest(method, url, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	return req
}

// serve runs req through the server's full handler chain (peer and Host
// checks, cross-origin protection, routing, auth, Content-Type check).
func serve(s *Server, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.httpServer.Handler.ServeHTTP(w, req)
	return w
}

func TestAdminAPI_Unauthorized(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"be": lb.NewRoundRobin([]string{"s1:80"}),
	})

	// No API key (from localhost)
	req := localRequest("GET", "/api/v1/stats")
	w := httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without API key, got %d", w.Code)
	}
}

func TestAdminAPI_WrongKey(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"be": lb.NewRoundRobin([]string{"s1:80"}),
	})

	for _, key := range []string{"wrong-key", testAPIKey + "x", testAPIKey[:5]} {
		req := localRequest("GET", "/api/v1/stats")
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleStats)(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("key %q: expected 401, got %d", key, w.Code)
		}
	}
}

func TestAdminAPI_Authorized(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"be1": lb.NewRoundRobin([]string{"s1:80"}),
		"be2": lb.NewRoundRobin([]string{"s2:80"}),
	})

	w := httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, authedRequest("GET", "/api/v1/stats"))

	if w.Code != 200 {
		t.Errorf("expected 200 with valid key, got %d", w.Code)
	}

	var resp StatsResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Backends != 2 {
		t.Errorf("expected 2 backends, got %d", resp.Backends)
	}
}

// TestAdminAPI_NoKeyConfiguredRefuses: without an API key the server refuses
// to start, and its handlers authorize nothing — not even a request that
// also sends an empty key. (It used to serve everyone with a warning.)
func TestAdminAPI_NoKeyConfiguredRefuses(t *testing.T) {
	srv := NewServer("127.0.0.1:0", "", map[string]lb.Balancer{
		"be": lb.NewRoundRobin([]string{"s1:80"}),
	}, denylist.New())

	if err := srv.Start(); err == nil || !strings.Contains(err.Error(), "api_key is required") {
		t.Fatalf("Start without a key: err = %v, want an api_key error", err)
	}

	for _, set := range []bool{false, true} {
		req := localRequest("GET", "/api/v1/stats")
		if set {
			req.Header.Set("X-API-Key", "")
		}
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleStats)(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("no key configured (header set=%v): expected 401, got %d", set, w.Code)
		}
	}
}

// TestAdminAPI_StartRejectsBadBind: an unparsable bind is a Start error, not
// a silent fall-through to some other address.
func TestAdminAPI_StartRejectsBadBind(t *testing.T) {
	for _, bind := range []string{"9091", "127.0.0.1", "127.0.0.1:x"} {
		if err := NewServer(bind, testAPIKey, nil, nil).Start(); err == nil {
			t.Errorf("Start with bind %q: want an error", bind)
		}
	}
}

// TestAdminAPI_EmptyBindDefaultsToLoopback: an empty bind listens on
// 127.0.0.1:9091 (not net/http's ":http" = every interface, port 80) and is
// treated as a loopback bind, so a non-loopback peer is refused.
func TestAdminAPI_EmptyBindDefaultsToLoopback(t *testing.T) {
	srv := NewServer("", testAPIKey, map[string]lb.Balancer{}, denylist.New())
	if srv.httpServer.Addr != DefaultBind || DefaultBind != "127.0.0.1:9091" {
		t.Fatalf("empty bind: Addr = %q, want 127.0.0.1:9091", srv.httpServer.Addr)
	}

	req := authedRequest("GET", "http://127.0.0.1:9091/api/v1/stats")
	if w := serve(srv, req); w.Code != http.StatusOK {
		t.Fatalf("loopback peer: expected 200, got %d", w.Code)
	}
	for _, peer := range []string{"10.1.2.3:5555", "not-an-address"} {
		req = authedRequest("GET", "http://127.0.0.1:9091/api/v1/stats")
		req.RemoteAddr = peer
		if w := serve(srv, req); w.Code != http.StatusForbidden {
			t.Errorf("peer %q on a loopback bind: expected 403, got %d", peer, w.Code)
		}
	}
}

// TestAdminAPI_HostHeaderMustNameBind (DNS rebinding): a request whose Host
// is not the bind address is refused even with a valid key.
func TestAdminAPI_HostHeaderMustNameBind(t *testing.T) {
	cases := []struct {
		bind  string
		ok    []string
		notOK []string
	}{
		{"10.20.0.10:9091",
			[]string{"10.20.0.10:9091", "10.20.0.10", "[::ffff:10.20.0.10]:9091"},
			[]string{"attacker.example:9091", "attacker.example", "localhost:9091", "127.0.0.1:9091", "10.20.0.11:9091", ""}},
		{"127.0.0.1:9091",
			[]string{"127.0.0.1:9091", "localhost:9091", "LOCALHOST", "[::1]:9091"},
			[]string{"attacker.example:9091", "10.20.0.10:9091", "localhost.attacker.example:9091"}},
		{"[::1]:9091",
			[]string{"[::1]:9091", "localhost:9091", "[::1]"},
			[]string{"attacker.example:9091"}},
		{":9091",
			[]string{"10.20.0.10:9091", "192.0.2.1", "[2001:db8::1]:9091", "localhost:9091"},
			[]string{"attacker.example:9091", "gw.internal:9091"}},
		{"gw.internal:9091",
			[]string{"gw.internal:9091", "GW.internal"},
			[]string{"10.20.0.10:9091", "attacker.example:9091", "localhost:9091"}},
	}
	for _, c := range cases {
		srv := NewServer(c.bind, testAPIKey, map[string]lb.Balancer{}, denylist.New())
		try := func(host string) int {
			req := authedRequest("GET", "/api/v1/stats")
			req.Host = host
			return serve(srv, req).Code
		}
		for _, h := range c.ok {
			if code := try(h); code != http.StatusOK {
				t.Errorf("bind %s, Host %q: expected 200, got %d", c.bind, h, code)
			}
		}
		for _, h := range c.notOK {
			if code := try(h); code != http.StatusForbidden {
				t.Errorf("bind %s, Host %q: expected 403, got %d", c.bind, h, code)
			}
		}
	}
}

// TestAdminAPI_CrossOriginRefused (CSRF): a browser request marked
// cross-site, or carrying a foreign Origin, cannot change state even if it
// somehow carries the key. Non-browser clients (no such headers) are fine.
func TestAdminAPI_CrossOriginRefused(t *testing.T) {
	srv := NewServer("10.20.0.10:9091", testAPIKey, map[string]lb.Balancer{}, denylist.New())
	post := func(hdr map[string]string) int {
		req := httptest.NewRequest("POST", "http://10.20.0.10:9091/api/v1/denylist", strings.NewReader(`{"ip":"203.0.113.7","ttl_seconds":60}`))
		req.RemoteAddr = "10.0.0.5:40000"
		req.Header.Set("X-API-Key", testAPIKey)
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return serve(srv, req).Code
	}
	for _, hdr := range []map[string]string{
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "same-site"},
		{"Origin": "http://attacker.example"},
		{"Origin": "null"},
	} {
		if code := post(hdr); code != http.StatusForbidden {
			t.Errorf("POST with %v: expected 403, got %d", hdr, code)
		}
	}
	if srv.dynDeny.Blocked(net.ParseIP("203.0.113.7")) {
		t.Fatal("a cross-origin POST changed the denylist")
	}
	if code := post(nil); code != http.StatusOK {
		t.Fatalf("POST without browser headers (curl, scripts): expected 200, got %d", code)
	}
	if code := post(map[string]string{"Sec-Fetch-Site": "same-origin"}); code != http.StatusOK {
		t.Errorf("same-origin POST: expected 200, got %d", code)
	}
}

// TestAdminAPI_RequiresJSONContentType: a state-changing request needs
// Content-Type: application/json, so an HTML form (urlencoded, multipart,
// text/plain) can never drive the API — including the body-less backend
// actions that take their target from the query. A body-less DELETE
// ?cidr= (what a script sends to unblock) needs none.
func TestAdminAPI_RequiresJSONContentType(t *testing.T) {
	balancers := map[string]lb.Balancer{"web": lb.NewRoundRobin([]string{"s1:80", "s2:80"})}
	srv := NewServer("10.20.0.10:9091", testAPIKey, balancers, denylist.New())
	do := func(method, target, ctype, body string) int {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "http://10.20.0.10:9091"+target, rd)
		req.RemoteAddr = "10.0.0.5:40000"
		req.Header.Set("X-API-Key", testAPIKey)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		return serve(srv, req).Code
	}

	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		if code := do("POST", "/api/v1/denylist", ct, `{"ip":"203.0.113.7"}`); code != http.StatusUnsupportedMediaType {
			t.Errorf("denylist POST with Content-Type %q: expected 415, got %d", ct, code)
		}
		if code := do("POST", "/api/v1/backends/web/drain?server=s1:80", ct, ""); code != http.StatusUnsupportedMediaType {
			t.Errorf("drain POST with Content-Type %q: expected 415, got %d", ct, code)
		}
	}
	if srv.dynDeny.Blocked(net.ParseIP("203.0.113.7")) || !balancers["web"].IsHealthy("s1:80") {
		t.Fatal("a non-JSON request changed state")
	}

	if code := do("POST", "/api/v1/denylist", "application/json; charset=utf-8", `{"ip":"203.0.113.7"}`); code != http.StatusOK {
		t.Fatalf("JSON denylist POST: expected 200, got %d", code)
	}
	if code := do("POST", "/api/v1/backends/web/drain?server=s1:80", "application/json", ""); code != http.StatusOK || balancers["web"].IsHealthy("s1:80") {
		t.Fatalf("JSON drain POST: code %d, drained=%v", code, !balancers["web"].IsHealthy("s1:80"))
	}
	if code := do("DELETE", "/api/v1/denylist", "text/plain", `{"ip":"203.0.113.7"}`); code != http.StatusUnsupportedMediaType {
		t.Errorf("DELETE with a text/plain body: expected 415, got %d", code)
	}
	if code := do("DELETE", "/api/v1/denylist?cidr=203.0.113.7", "", ""); code != http.StatusOK {
		t.Errorf("body-less DELETE ?cidr=: expected 200, got %d", code)
	}
	if srv.dynDeny.Blocked(net.ParseIP("203.0.113.7")) {
		t.Error("DELETE ?cidr= did not unblock")
	}
}

func TestAdminAPI_Denylist(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{"s1:80"})})

	post := func(jsonBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/denylist", strings.NewReader(jsonBody))
		req.Header.Set("X-API-Key", testAPIKey)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleDenylist)(w, req)
		return w
	}

	// Add a block.
	if w := post(`{"ip":"203.0.113.7","ttl_seconds":3600}`); w.Code != 200 {
		t.Fatalf("POST add: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if !srv.dynDeny.Blocked(net.ParseIP("203.0.113.7")) {
		t.Error("203.0.113.7 should be blocked after POST")
	}

	// List shows it.
	wl := httptest.NewRecorder()
	srv.authenticate(srv.handleDenylist)(wl, authedRequest("GET", "/api/v1/denylist"))
	if wl.Code != 200 {
		t.Fatalf("GET list: expected 200, got %d", wl.Code)
	}
	var listResp struct {
		Entries []denylist.Entry `json:"entries"`
	}
	json.NewDecoder(wl.Body).Decode(&listResp)
	if len(listResp.Entries) != 1 || listResp.Entries[0].CIDR != "203.0.113.7" {
		t.Errorf("list should contain 203.0.113.7, got %+v", listResp.Entries)
	}

	// Delete via query param.
	wd := httptest.NewRecorder()
	srv.authenticate(srv.handleDenylist)(wd, authedRequest("DELETE", "/api/v1/denylist?cidr=203.0.113.7"))
	if wd.Code != 200 {
		t.Fatalf("DELETE: expected 200, got %d", wd.Code)
	}
	if srv.dynDeny.Blocked(net.ParseIP("203.0.113.7")) {
		t.Error("203.0.113.7 should be unblocked after DELETE")
	}

	// Invalid IP is rejected.
	if w := post(`{"ip":"not-an-ip"}`); w.Code != http.StatusBadRequest {
		t.Errorf("invalid IP should be 400, got %d", w.Code)
	}

	// Ranges that cover everything (or more than a /8 v4, /16 v6) are
	// refused, permanent (ttl 0) or not, and block nothing.
	for _, ip := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96", "64.0.0.0/2", "2000::/3"} {
		for _, ttl := range []int{0, 60} {
			if w := post(fmt.Sprintf(`{"ip":%q,"ttl_seconds":%d}`, ip, ttl)); w.Code != http.StatusBadRequest {
				t.Errorf("POST %s ttl=%d: expected 400, got %d", ip, ttl, w.Code)
			}
		}
	}
	for _, ip := range []string{"198.51.100.1", "100.64.0.1", "2001:db8::9"} {
		if srv.dynDeny.Blocked(net.ParseIP(ip)) {
			t.Errorf("%s blocked after refused block-all requests", ip)
		}
	}
}

// scriptBlock, scriptUnblock and scriptPing build the requests a typical
// non-browser API client sends: block (POST JSON), unblock (DELETE ?cidr=,
// no body) and a health ping (GET). With apiKey "" no X-API-Key header is
// set, as a client without a configured key does.
func scriptBlock(base, apiKey, ip string, ttlSec int) *http.Request {
	payload, _ := json.Marshal(map[string]interface{}{"ip": ip, "ttl_seconds": ttlSec})
	req, _ := http.NewRequest(http.MethodPost, base+"/api/v1/denylist", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	return req
}

func scriptUnblock(base, apiKey, ip string) *http.Request {
	req, _ := http.NewRequest(http.MethodDelete, base+"/api/v1/denylist?cidr="+url.QueryEscape(ip), nil)
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	return req
}

func scriptPing(base, apiKey string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/denylist", nil)
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	return req
}

// TestAdminAPI_ScriptClientCompat replays those three calls — block (POST
// JSON), unblock (DELETE ?cidr=, no body, no Content-Type) and the ping
// (GET) — over real HTTP/1.1 against an admin API bound to a private or VPN
// address with an API key and called by that address. Each call succeeds with the
// key and is refused (401, nothing changes) without it or with a wrong one.
func TestAdminAPI_ScriptClientCompat(t *testing.T) {
	for _, bind := range []string{
		"10.20.0.10:9091", "10.20.0.20:9091", // private-network gateways
		"10.30.0.10:9091", "10.30.0.11:9091", "10.30.0.20:9091",
		"10.40.0.2:9091", "10.40.0.3:9091", // VPN addresses
	} {
		t.Run(bind, func(t *testing.T) {
			srv := NewServer(bind, testAPIKey, map[string]lb.Balancer{}, denylist.New())
			type seen struct {
				host, ctype string
				length      int64
			}
			var mu sync.Mutex
			var last seen
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				last = seen{r.Host, r.Header.Get("Content-Type"), r.ContentLength}
				mu.Unlock()
				srv.httpServer.Handler.ServeHTTP(w, r)
			}))
			defer ts.Close()
			// Every dial goes to the test server; the URL, and so the Host
			// header, stays the gateway's http://<bind>.
			tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
			}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			base := "http://" + bind

			do := func(req *http.Request) (int, seen) {
				t.Helper()
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s %s: %v", req.Method, req.URL, err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				mu.Lock()
				defer mu.Unlock()
				return resp.StatusCode, last
			}
			const ip = "198.51.100.23"
			blocked := func() bool { return srv.dynDeny.Blocked(net.ParseIP(ip)) }

			for _, key := range []string{"", "not-the-key"} {
				if code, _ := do(scriptBlock(base, key, ip, 3600)); code != http.StatusUnauthorized {
					t.Errorf("Block with key %q: status %d, want 401", key, code)
				}
				if code, _ := do(scriptPing(base, key)); code != http.StatusUnauthorized {
					t.Errorf("ping with key %q: status %d, want 401", key, code)
				}
			}
			if blocked() {
				t.Fatal("an unauthenticated Block changed the denylist")
			}

			code, req := do(scriptBlock(base, testAPIKey, ip, 3600))
			if code != http.StatusOK || !blocked() {
				t.Fatalf("Block with the key: status %d, blocked=%v", code, blocked())
			}
			if req.host != bind || req.ctype != "application/json" {
				t.Errorf("Block arrived as Host %q, Content-Type %q", req.host, req.ctype)
			}
			if code, _ := do(scriptPing(base, testAPIKey)); code != http.StatusOK {
				t.Fatalf("ping with the key: status %d", code)
			}

			for _, key := range []string{"", "not-the-key"} {
				if code, _ := do(scriptUnblock(base, key, ip)); code != http.StatusUnauthorized {
					t.Errorf("Unblock with key %q: status %d, want 401", key, code)
				}
			}
			if !blocked() {
				t.Fatal("an unauthenticated Unblock changed the denylist")
			}
			code, req = do(scriptUnblock(base, testAPIKey, ip))
			if code != http.StatusOK || blocked() {
				t.Fatalf("Unblock with the key: status %d, still blocked=%v", code, blocked())
			}
			if req.host != bind || req.ctype != "" || req.length != 0 {
				t.Errorf("Unblock arrived as Host %q, Content-Type %q, length %d; want the bind, none, 0", req.host, req.ctype, req.length)
			}
		})
	}
}

// TestAdminAPI_StartServesOnBind: Start listens on the configured address
// and serves an authenticated request end to end.
func TestAdminAPI_StartServesOnBind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	srv := NewServer(addr, testAPIKey, map[string]lb.Balancer{"be": lb.NewRoundRobin([]string{"s1:80"})}, denylist.New())
	if srv.httpServer.ReadHeaderTimeout == 0 || srv.httpServer.MaxHeaderBytes == 0 {
		t.Error("admin server must set ReadHeaderTimeout and MaxHeaderBytes")
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop(context.Background())

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/stats", nil)
		req.Header.Set("X-API-Key", testAPIKey)
		resp, err = http.DefaultClient.Do(req)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("GET stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET stats: status %d", resp.StatusCode)
	}
}

func TestAdminAPI_Backends(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"web": lb.NewRoundRobin([]string{"s1:80"}),
	})

	w := httptest.NewRecorder()
	srv.handleBackends(w, authedRequest("GET", "/api/v1/backends"))

	var backends []BackendStatus
	json.NewDecoder(w.Body).Decode(&backends)
	if len(backends) != 1 {
		t.Errorf("expected 1 backend, got %d", len(backends))
	}
}

func TestAdminAPI_DrainServer(t *testing.T) {
	balancers := map[string]lb.Balancer{
		"web": lb.NewRoundRobin([]string{"s1:80", "s2:80"}),
	}
	srv := newTestServer(balancers)

	w := httptest.NewRecorder()
	srv.handleBackendAction(w, authedRequest("POST", "/api/v1/backends/web/drain?server=s1:80"))

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if balancers["web"].IsHealthy("s1:80") {
		t.Error("s1 should be drained")
	}
}

func TestAdminAPI_EnableDisable(t *testing.T) {
	balancers := map[string]lb.Balancer{
		"web": lb.NewRoundRobin([]string{"s1:80"}),
	}
	srv := newTestServer(balancers)

	// Disable
	w := httptest.NewRecorder()
	srv.handleBackendAction(w, authedRequest("POST", "/api/v1/backends/web/disable?server=s1:80"))
	if balancers["web"].IsHealthy("s1:80") {
		t.Error("s1 should be disabled")
	}

	// Enable
	w = httptest.NewRecorder()
	srv.handleBackendAction(w, authedRequest("POST", "/api/v1/backends/web/enable?server=s1:80"))
	if !balancers["web"].IsHealthy("s1:80") {
		t.Error("s1 should be enabled")
	}
}

func TestAdminAPI_NotFound(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{})

	w := httptest.NewRecorder()
	srv.handleBackendAction(w, authedRequest("POST", "/api/v1/backends/missing/drain?server=s1"))
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

// TestAdminAPI_ValidKeyServedDuringLockout (L1): authFailThreshold failed
// attempts from one IP lock that IP's FAILURES out (429 + Retry-After), but a
// request from the same IP with the valid key is still served — an attacker
// sharing an address with the legitimate caller (NAT, SNAT'd pods) cannot
// lock it out.
func TestAdminAPI_ValidKeyServedDuringLockout(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"be": lb.NewRoundRobin([]string{"s1:80"}),
	})

	bad := func() *httptest.ResponseRecorder {
		req := localRequest("GET", "/api/v1/stats")
		req.Header.Set("X-API-Key", "wrong")
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleStats)(w, req)
		return w
	}

	// The first authFailThreshold failures get 401; the last starts the lockout.
	for i := 0; i < authFailThreshold; i++ {
		if w := bad(); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, w.Code)
		}
	}

	// A good request from the same IP is served.
	w := httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, authedRequest("GET", "/api/v1/stats"))
	if w.Code != http.StatusOK {
		t.Fatalf("valid key after %d failures: expected 200, got %d", authFailThreshold, w.Code)
	}

	// Lock out again; failures during the lockout are throttled.
	for i := 0; i < authFailThreshold; i++ {
		bad()
	}
	w = bad()
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("failure during lockout: expected 429, got %d", w.Code)
	}
	if ra := w.Header().Get("Retry-After"); ra == "" || ra == "0" {
		t.Errorf("429 without a usable Retry-After (%q)", ra)
	}
	// ...and the valid key is still served during the lockout.
	w = httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, authedRequest("GET", "/api/v1/stats"))
	if w.Code != http.StatusOK {
		t.Errorf("valid key during lockout: expected 200, got %d", w.Code)
	}
}

// TestAdminAPI_SuccessClearsFailures verifies that a successful auth
// resets the failure counter, so one success absolves prior misfires.
func TestAdminAPI_SuccessClearsFailures(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"be": lb.NewRoundRobin([]string{"s1:80"}),
	})

	// A few failures, but below threshold.
	for i := 0; i < 3; i++ {
		req := localRequest("GET", "/api/v1/stats")
		req.Header.Set("X-API-Key", "wrong")
		srv.authenticate(srv.handleStats)(httptest.NewRecorder(), req)
	}

	// One success clears counters.
	srv.authenticate(srv.handleStats)(httptest.NewRecorder(), authedRequest("GET", "/api/v1/stats"))

	// Now we should be able to accumulate full threshold-1 NEW failures.
	for i := 0; i < authFailThreshold-1; i++ {
		req := localRequest("GET", "/api/v1/stats")
		req.Header.Set("X-API-Key", "wrong")
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleStats)(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d after success-clear: expected 401, got %d", i+1, w.Code)
		}
	}

	// Valid key must still work — we haven't hit threshold yet post-clear.
	w := httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, authedRequest("GET", "/api/v1/stats"))
	if w.Code != http.StatusOK {
		t.Errorf("post-clear valid key must succeed, got %d", w.Code)
	}
}

// TestAdminAPI_AuthFailureTableBounded: failures from many source IPs never
// grow the table past authMaxTracked; once full, a failure from a new IP is
// throttled without a record (a valid key from a new IP is still served),
// and expired records are pruned.
func TestAdminAPI_AuthFailureTableBounded(t *testing.T) {
	// Thousands of failures: keep their Warn lines out of the test output.
	logging.Init("error", "", "")
	defer logging.Init("debug", "", "")
	srv := newTestServer(map[string]lb.Balancer{})
	fail := func(ip string) int {
		req := localRequest("GET", "/api/v1/stats")
		req.RemoteAddr = ip + ":1234"
		req.Header.Set("X-API-Key", "wrong")
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleStats)(w, req)
		return w.Code
	}

	for i := 0; i < authMaxTracked+500; i++ {
		fail(fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff))
	}
	srv.authMu.Lock()
	n := len(srv.authFailures)
	srv.authMu.Unlock()
	if n > authMaxTracked {
		t.Fatalf("failure table grew to %d entries, cap %d", n, authMaxTracked)
	}
	if code := fail("192.0.2.200"); code != http.StatusTooManyRequests {
		t.Errorf("failure from a new IP with the table full: expected 429, got %d", code)
	}
	req := authedRequest("GET", "/api/v1/stats")
	req.RemoteAddr = "192.0.2.201:1234"
	w := httptest.NewRecorder()
	srv.authenticate(srv.handleStats)(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("valid key from a new IP with the table full: expected 200, got %d", w.Code)
	}

	// Age every record past its window (none is locked) → the next failure
	// prunes them all.
	srv.authMu.Lock()
	old := time.Now().Add(-authFailWindow - time.Minute)
	for _, a := range srv.authFailures {
		a.firstFailAt = old
	}
	srv.lastPrune = old
	srv.authMu.Unlock()
	if code := fail("192.0.2.202"); code != http.StatusUnauthorized {
		t.Errorf("failure after the prune: expected 401, got %d", code)
	}
	srv.authMu.Lock()
	n = len(srv.authFailures)
	srv.authMu.Unlock()
	if n != 1 {
		t.Errorf("after pruning expired records the table holds %d entries, want 1", n)
	}
}

func TestAdminAPI_BackendsPopulatesServersAndNonNullJSON(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{
		"web":   lb.NewRoundRobin([]string{"s1:80", "s2:80"}),
		"empty": lb.NewRoundRobin(nil),
	})

	w := httptest.NewRecorder()
	srv.handleBackends(w, authedRequest("GET", "/api/v1/backends"))
	raw := strings.TrimSpace(w.Body.String())
	if strings.Contains(raw, "null") {
		t.Fatalf("expected non-null JSON arrays, got: %s", raw)
	}
	var backends []BackendStatus
	if err := json.Unmarshal([]byte(raw), &backends); err != nil {
		t.Fatal(err)
	}
	if len(backends) != 2 || backends[0].Name != "empty" || len(backends[0].Servers) != 0 ||
		backends[1].Name != "web" || len(backends[1].Servers) != 2 {
		t.Fatalf("unexpected backends response: %+v", backends)
	}

	// Empty balancer map also emits [] rather than null.
	emptySrv := newTestServer(map[string]lb.Balancer{})
	w2 := httptest.NewRecorder()
	emptySrv.handleBackends(w2, authedRequest("GET", "/api/v1/backends"))
	if got := strings.TrimSpace(w2.Body.String()); got != "[]" {
		t.Errorf("empty backends JSON = %q, want []", got)
	}
}

func TestAdminAPI_BackendActionUnknownServerReturns404(t *testing.T) {
	balancers := map[string]lb.Balancer{
		"web": lb.NewRoundRobin([]string{"s1:80"}),
	}
	srv := newTestServer(balancers)

	w := httptest.NewRecorder()
	srv.handleBackendAction(w, authedRequest("POST", "/api/v1/backends/web/drain?server=nonexistent:80"))
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown server: expected 404, got %d", w.Code)
	}
}

func TestAdminAPI_DenylistTTLOverflowRejected(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{})

	// 10_000_000_000 seconds (~317 years) would overflow int64 nanoseconds and wrap negative.
	for _, ttl := range []int64{MaxDenylistTTLSeconds + 1, 10000000000, 9223372036854} {
		body := fmt.Sprintf(`{"ip":"203.0.113.55","ttl_seconds":%d}`, ttl)
		req := httptest.NewRequest("POST", "/api/v1/denylist", strings.NewReader(body))
		req.Header.Set("X-API-Key", testAPIKey)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		srv.authenticate(srv.handleDenylist)(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("ttl=%d: expected 400 Bad Request, got %d (%s)", ttl, w.Code, w.Body.String())
		}
	}
	if srv.dynDeny.Blocked(net.ParseIP("203.0.113.55")) {
		t.Fatal("overflow TTL request must not add an entry")
	}

	// Exact boundary MaxDenylistTTLSeconds is accepted and has a finite ExpiresAt.
	body := fmt.Sprintf(`{"ip":"203.0.113.56","ttl_seconds":%d}`, MaxDenylistTTLSeconds)
	req := httptest.NewRequest("POST", "/api/v1/denylist", strings.NewReader(body))
	req.Header.Set("X-API-Key", testAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	srv.authenticate(srv.handleDenylist)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("boundary TTL: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	entries := srv.dynDeny.List()
	if len(entries) != 1 || entries[0].ExpiresAt == nil {
		t.Fatalf("expected finite ExpiresAt at boundary TTL, got %+v", entries)
	}
}

func TestAdminAPI_BackendsWeightedBackupMetadata(t *testing.T) {
	wrr := lb.NewRoundRobinSpecs([]lb.ServerSpec{
		{Address: "10.0.0.1:80", Weight: 5, Backup: false},
		{Address: "10.0.0.2:80", Weight: 2, Backup: false},
		{Address: "10.0.0.3:80", Weight: 1, Backup: true},
	})
	wrr.UpdateStatus("10.0.0.2:80", false)

	p2c := lb.NewP2C([]lb.ServerSpec{
		{Address: "10.0.1.1:8080", Weight: 3, Backup: false},
	})
	ch := lb.NewConsistentHash([]lb.ServerSpec{
		{Address: "10.0.2.1:9000", Weight: 4, Backup: false},
	})

	srv := newTestServer(map[string]lb.Balancer{
		"api":  wrr,
		"p2c":  p2c,
		"hash": ch,
	})

	req := authedRequest("GET", "http://127.0.0.1/api/v1/backends")
	w := serve(srv, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/backends: status %d (%s)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "null") {
		t.Fatalf("unexpected null in backends JSON: %s", w.Body.String())
	}

	var got []BackendStatus
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode backends: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 backends, got %d", len(got))
	}

	// Sorted alphabetically: api, hash, p2c.
	if got[0].Name != "api" || got[0].Balance != "roundrobin" {
		t.Fatalf("api metadata mismatch: %+v", got[0])
	}
	wantServers := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"}
	if !reflect.DeepEqual(got[0].Servers, wantServers) {
		t.Fatalf("api servers = %v, want %v", got[0].Servers, wantServers)
	}
	wantDetails := []ServerDetail{
		{Address: "10.0.0.1:80", Weight: 5, Backup: false, Healthy: true},
		{Address: "10.0.0.2:80", Weight: 2, Backup: false, Healthy: false},
		{Address: "10.0.0.3:80", Weight: 1, Backup: true, Healthy: true},
	}
	if !reflect.DeepEqual(got[0].ServerDetails, wantDetails) {
		t.Fatalf("api server_details mismatch:\ngot:  %+v\nwant: %+v", got[0].ServerDetails, wantDetails)
	}

	if got[1].Name != "hash" || got[1].Balance != "consistent_hash" || len(got[1].ServerDetails) != 1 || got[1].ServerDetails[0].Weight != 4 {
		t.Fatalf("hash metadata mismatch: %+v", got[1])
	}
	if got[2].Name != "p2c" || got[2].Balance != "p2c" || len(got[2].ServerDetails) != 1 || got[2].ServerDetails[0].Weight != 3 {
		t.Fatalf("p2c metadata mismatch: %+v", got[2])
	}
}

func TestAdminAPI_CachePurge(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{})

	post := func(key, ctype, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/cache/purge", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:12345"
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		return serve(srv, req)
	}

	// 1. Auth required.
	if w := post("", "application/json", `{"all":true}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing key: expected 401, got %d", w.Code)
	}
	if w := post("wrong-key", "application/json", `{"all":true}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: expected 401, got %d", w.Code)
	}

	// 2. Non-JSON Content-Type rejected (415).
	if w := post(testAPIKey, "text/plain", `{"all":true}`); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: expected 415, got %d", w.Code)
	}

	// 3. Non-POST method rejected (405).
	getReq := authedRequest(http.MethodGet, "http://127.0.0.1/api/v1/cache/purge")
	if w := serve(srv, getReq); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/v1/cache/purge: expected 405, got %d", w.Code)
	}

	// 4. Bad JSON -> 400.
	if w := post(testAPIKey, "application/json", `{not-json`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON: expected 400, got %d", w.Code)
	}

	// 5. Empty filter (neither all=true nor non-empty prefix) -> 400.
	for _, body := range []string{`{}`, `{"listener":"web"}`, `{"listener":"web","prefix":"","all":false}`} {
		if w := post(testAPIKey, "application/json", body); w.Code != http.StatusBadRequest {
			t.Fatalf("empty filter %s: expected 400, got %d", body, w.Code)
		}
	}

	// 6. Oversized body (> maxBodyBytes) -> 400.
	bigBody := fmt.Sprintf(`{"prefix":"/%s"}`, strings.Repeat("a", maxBodyBytes+100))
	if w := post(testAPIKey, "application/json", bigBody); w.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: expected 400, got %d", w.Code)
	}

	// 7. No purger wired -> 200 with purged: 0.
	w := post(testAPIKey, "application/json", `{"all":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("no purger wired: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Status string `json:"status"`
		Purged int    `json:"purged"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode no-purger response: %v", err)
	}
	if resp.Status != "ok" || resp.Purged != 0 {
		t.Fatalf("no-purger response = %+v, want {status:ok purged:0}", resp)
	}

	// Wire a mock purger.
	var mu sync.Mutex
	var lastListener, lastPrefix string
	var lastAll bool
	srv.SetCachePurger(func(listener, prefix string, all bool) (int, error) {
		mu.Lock()
		lastListener, lastPrefix, lastAll = listener, prefix, all
		mu.Unlock()
		if listener != "" && listener != "web" {
			return 0, errors.New("listener not found: " + listener)
		}
		if all {
			return 42, nil
		}
		return 7, nil
	})

	// 8. Prefix purge scoped to listener "web".
	w = post(testAPIKey, "application/json", `{"listener":"web","prefix":"/assets/","all":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("prefix purge: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode prefix purge response: %v", err)
	}
	if resp.Status != "ok" || resp.Purged != 7 {
		t.Fatalf("prefix purge response = %+v, want {status:ok purged:7}", resp)
	}
	mu.Lock()
	if lastListener != "web" || lastPrefix != "/assets/" || lastAll {
		t.Fatalf("purger args = (%q, %q, %v), want (\"web\", \"/assets/\", false)", lastListener, lastPrefix, lastAll)
	}
	mu.Unlock()

	// 9. Full purge across all listeners.
	w = post(testAPIKey, "application/json", `{"all":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("all purge: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode all purge response: %v", err)
	}
	if resp.Status != "ok" || resp.Purged != 42 {
		t.Fatalf("all purge response = %+v, want {status:ok purged:42}", resp)
	}
	mu.Lock()
	if lastListener != "" || lastPrefix != "" || !lastAll {
		t.Fatalf("purger args = (%q, %q, %v), want (\"\", \"\", true)", lastListener, lastPrefix, lastAll)
	}
	mu.Unlock()

	// 10. Unknown listener -> 404.
	w = post(testAPIKey, "application/json", `{"listener":"unknown","all":true}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown listener: expected 404, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestMatchesETag(t *testing.T) {
	cases := []struct {
		hdr, cur string
		want     bool
	}{
		{`"abc"`, "abc", true},
		{`W/"abc"`, "abc", true},
		{`abc`, "abc", true},
		{`"one", "abc", "two"`, "abc", true},
		{`"one", W/"abc"`, "abc", true},
		{` "abc" `, "abc", true},
		{`"a,b", "c"`, "a,b", true},
		{`"other"`, "abc", false},
		{`W/abc`, "abc", false},
		{`"abc`, "abc", false},
		{`*`, "abc", false},
		{``, "abc", false},
		{`"abc"`, "", false},
	}
	for _, tc := range cases {
		if got := matchesETag(tc.hdr, tc.cur); got != tc.want {
			t.Errorf("matchesETag(%q, %q) = %v, want %v", tc.hdr, tc.cur, got, tc.want)
		}
	}
}

func TestAdminAPI_DenylistSync(t *testing.T) {
	srv := newTestServer(map[string]lb.Balancer{})

	doSync := func(method, key, ctype, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1/api/v1/denylist/sync", rd)
		req.RemoteAddr = "127.0.0.1:12345"
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		return serve(srv, req)
	}

	// 1. Auth required.
	if w := doSync(http.MethodHead, "", "", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthed HEAD: expected 401, got %d", w.Code)
	}
	if w := doSync(http.MethodPut, "wrong-key", "application/json", `{"entries":[]}`, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key PUT: expected 401, got %d", w.Code)
	}

	// 2. Content-Type: HEAD allowed without Content-Type; PUT requires application/json.
	if w := doSync(http.MethodPut, testAPIKey, "text/plain", `{"entries":[]}`, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("PUT text/plain: expected 415, got %d", w.Code)
	}
	if w := doSync(http.MethodPut, testAPIKey, "", `{"entries":[]}`, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("PUT empty Content-Type: expected 415, got %d", w.Code)
	}

	// 3. Disallowed methods return 405 with Allow: HEAD, PUT.
	for _, m := range []struct{ method, ctype string }{
		{http.MethodGet, ""},
		{http.MethodPost, "application/json"},
		{http.MethodDelete, ""},
	} {
		w := doSync(m.method, testAPIKey, m.ctype, "", nil)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /sync: expected 405, got %d", m.method, w.Code)
		}
		if allow := w.Header().Get("Allow"); allow != "HEAD, PUT" {
			t.Errorf("%s /sync: Allow = %q, want %q", m.method, allow, "HEAD, PUT")
		}
	}

	// 4. HEAD on boot (no ETag yet) -> 200 OK, no ETag header, empty body.
	w := doSync(http.MethodHead, testAPIKey, "", "", map[string]string{"If-None-Match": `"rev-1"`})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != "" || w.Body.Len() != 0 {
		t.Fatalf("initial HEAD: code=%d etag=%q body=%q", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	// Track OnAdd invocations.
	var onAddCalls atomic.Int32
	removeSub := srv.dynDeny.OnAdd(func() { onAddCalls.Add(1) })
	defer removeSub()

	// 5. Initial PUT sync.
	w = doSync(http.MethodPut, testAPIKey, "application/json",
		`{"revision":"rev-1","entries":[{"ip":"203.0.113.1","ttl_seconds":300},{"ip":"198.51.100.0/24","ttl_seconds":600}]}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("initial PUT sync: expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if got := w.Header().Get("ETag"); got != `"rev-1"` {
		t.Fatalf("PUT ETag header = %q, want %q", got, `"rev-1"`)
	}
	var syncResp struct {
		Status  string `json:"status"`
		Total   int    `json:"total"`
		Added   int    `json:"added"`
		Updated int    `json:"updated"`
		Removed int    `json:"removed"`
		ETag    string `json:"etag"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatalf("decode sync response: %v", err)
	}
	if syncResp.Status != "synced" || syncResp.Total != 2 || syncResp.Added != 2 || syncResp.Updated != 0 || syncResp.Removed != 0 || syncResp.ETag != "rev-1" {
		t.Fatalf("unexpected sync response: %+v", syncResp)
	}
	if onAddCalls.Load() != 1 {
		t.Fatalf("OnAdd calls = %d, want 1", onAddCalls.Load())
	}

	// 6. HEAD without match -> 200 OK with ETag, no body.
	w = doSync(http.MethodHead, testAPIKey, "", "", nil)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"rev-1"` || w.Body.Len() != 0 {
		t.Fatalf("HEAD after sync: code=%d etag=%q body=%q", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	// HEAD with non-matching If-None-Match -> 200 OK with current ETag.
	w = doSync(http.MethodHead, testAPIKey, "", "", map[string]string{"If-None-Match": `"other"`})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"rev-1"` || w.Body.Len() != 0 {
		t.Fatalf("HEAD miss: code=%d etag=%q body=%q", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	// 7. HEAD 304 Not Modified via quoted, weak, comma-list If-None-Match and X-Denylist-ETag.
	for _, hdrs := range []map[string]string{
		{"If-None-Match": `"rev-1"`},
		{"If-None-Match": `W/"rev-1"`},
		{"If-None-Match": `"old", "rev-1", "other"`},
		{"X-Denylist-ETag": `rev-1`},
		{"X-Denylist-ETag": `"rev-1"`},
	} {
		w = doSync(http.MethodHead, testAPIKey, "", "", hdrs)
		if w.Code != http.StatusNotModified || w.Header().Get("ETag") != `"rev-1"` || w.Body.Len() != 0 {
			t.Errorf("HEAD %v: expected 304 ETag=\"rev-1\", got code=%d etag=%q body=%q", hdrs, w.Code, w.Header().Get("ETag"), w.Body.String())
		}
	}

	// 8. PUT 304 Not Modified short-circuits without decoding/mutating.
	for _, hdrs := range []map[string]string{
		{"If-None-Match": `"rev-1"`},
		{"X-Denylist-ETag": `rev-1`},
	} {
		w = doSync(http.MethodPut, testAPIKey, "application/json", `{"revision":"rev-2","entries":[]}`, hdrs)
		if w.Code != http.StatusNotModified || w.Header().Get("ETag") != `"rev-1"` || w.Body.Len() != 0 {
			t.Errorf("PUT %v: expected 304, got code=%d etag=%q body=%q", hdrs, w.Code, w.Header().Get("ETag"), w.Body.String())
		}
	}
	if !srv.dynDeny.Blocked(net.ParseIP("203.0.113.1")) || srv.dynDeny.Count() != 2 {
		t.Fatal("304 PUT must not modify existing denylist")
	}

	// 9. PUT with non-matching If-None-Match replaces atomically and prunes omitted entries.
	w = doSync(http.MethodPut, testAPIKey, "application/json",
		`{"revision":"rev-2","entries":[{"ip":"203.0.113.1","ttl_seconds":600}]}`,
		map[string]string{"If-None-Match": `"rev-stale"`})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"rev-2"` {
		t.Fatalf("PUT replace: code=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Total != 1 || syncResp.Added != 0 || syncResp.Updated != 1 || syncResp.Removed != 1 {
		t.Fatalf("PUT replace counts = %+v, want total=1 added=0 updated=1 removed=1", syncResp)
	}
	if onAddCalls.Load() != 1 {
		t.Fatalf("OnAdd must not fire when added==0; calls=%d", onAddCalls.Load())
	}
	if srv.dynDeny.Blocked(net.ParseIP("198.51.100.7")) {
		t.Error("198.51.100.0/24 must be pruned after replacement sync")
	}

	// 10. Invalid entry rejects atomically (400) without mutating denylist or ETag.
	w = doSync(http.MethodPut, testAPIKey, "application/json",
		`{"revision":"rev-bad","entries":[{"ip":"203.0.113.99","ttl_seconds":60},{"ip":"0.0.0.0/0","ttl_seconds":60}]}`, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid entry PUT: expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	if srv.dynDeny.ETag() != "rev-2" || !srv.dynDeny.Blocked(net.ParseIP("203.0.113.1")) || srv.dynDeny.Blocked(net.ParseIP("203.0.113.99")) {
		t.Fatal("rejected PUT mutated denylist or ETag")
	}

	// 11. Out-of-band POST /api/v1/denylist invalidates ETag -> HEAD returns 200 with no ETag.
	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/denylist", strings.NewReader(`{"ip":"203.0.113.2","ttl_seconds":60}`))
	postReq.RemoteAddr = "127.0.0.1:12345"
	postReq.Header.Set("X-API-Key", testAPIKey)
	postReq.Header.Set("Content-Type", "application/json")
	if pw := serve(srv, postReq); pw.Code != http.StatusOK {
		t.Fatalf("out-of-band POST: expected 200, got %d", pw.Code)
	}
	w = doSync(http.MethodHead, testAPIKey, "", "", map[string]string{"If-None-Match": `"rev-2"`})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != "" {
		t.Fatalf("HEAD after out-of-band POST: code=%d etag=%q, want 200 with empty ETag", w.Code, w.Header().Get("ETag"))
	}

	// Re-establish ETag, then verify out-of-band DELETE also invalidates ETag.
	if w := doSync(http.MethodPut, testAPIKey, "application/json", `{"revision":"rev-3","entries":[{"ip":"203.0.113.1","ttl_seconds":600},{"ip":"203.0.113.2","ttl_seconds":600}]}`, nil); w.Code != http.StatusOK {
		t.Fatalf("re-sync rev-3: expected 200, got %d", w.Code)
	}
	delReq := authedRequest(http.MethodDelete, "http://127.0.0.1/api/v1/denylist?cidr=203.0.113.2")
	if dw := serve(srv, delReq); dw.Code != http.StatusOK {
		t.Fatalf("out-of-band DELETE: expected 200, got %d", dw.Code)
	}
	w = doSync(http.MethodHead, testAPIKey, "", "", map[string]string{"If-None-Match": `"rev-3"`})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != "" {
		t.Fatalf("HEAD after out-of-band DELETE: code=%d etag=%q, want 200 with empty ETag", w.Code, w.Header().Get("ETag"))
	}

	// 12. Large payload (> 4 KiB, e.g., 500 entries) succeeds and fires OnAdd once.
	entries := make([]denylist.SyncItem, 500)
	for i := range entries {
		entries[i] = denylist.SyncItem{
			IP:         fmt.Sprintf("198.18.%d.%d", i/250, (i%250)+1),
			TTLSeconds: 600,
		}
	}
	bigPayload, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	if len(bigPayload) <= maxBodyBytes {
		t.Fatalf("test payload len=%d must exceed maxBodyBytes (%d)", len(bigPayload), maxBodyBytes)
	}
	beforeCalls := onAddCalls.Load()
	w = doSync(http.MethodPut, testAPIKey, "application/json", string(bigPayload), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("500-entry PUT (%d bytes): expected 200, got %d (%s)", len(bigPayload), w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Total != 500 || syncResp.Added != 500 || syncResp.Removed != 1 || len(syncResp.ETag) != 32 {
		t.Fatalf("500-entry sync result = %+v", syncResp)
	}
	if onAddCalls.Load() != beforeCalls+1 {
		t.Fatalf("OnAdd calls delta = %d, want 1", onAddCalls.Load()-beforeCalls)
	}

	// 13. ErrDenylistFull -> 429 Too Many Requests without mutating existing denylist.
	srv.dynDeny.SetMaxEntries(500)
	tooMany := append(entries, denylist.SyncItem{IP: "203.0.113.250", TTLSeconds: 60})
	tooManyPayload, _ := json.Marshal(map[string]any{"revision": "rev-full", "entries": tooMany})
	w = doSync(http.MethodPut, testAPIKey, "application/json", string(tooManyPayload), nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("ErrDenylistFull PUT: expected 429, got %d (%s)", w.Code, w.Body.String())
	}
	if srv.dynDeny.Count() != 500 || srv.dynDeny.ETag() != syncResp.ETag {
		t.Fatal("429 PUT mutated denylist or ETag")
	}

	// 14. Body exceeding maxSyncBodyBytes -> 413 Request Entity Too Large.
	oversized := `{"revision":"` + strings.Repeat("a", maxSyncBodyBytes+64) + `","entries":[]}`
	w = doSync(http.MethodPut, testAPIKey, "application/json", oversized, nil)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT: expected 413, got %d (%s)", w.Code, w.Body.String())
	}

	// 15. Disabled denylist (dynDeny == nil) -> 503 Service Unavailable.
	nilSrv := NewServer("127.0.0.1:0", testAPIKey, map[string]lb.Balancer{}, nil)
	nilReq := authedRequest(http.MethodHead, "http://127.0.0.1/api/v1/denylist/sync")
	if w := serve(nilSrv, nilReq); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil dynDeny HEAD: expected 503, got %d", w.Code)
	}
}
