package health

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
)

func init() {
	logging.Init("debug", "", "")
}

// mockTCPServer starts a listener and accepts connections until ctx is canceled.
// It returns the listener address.
func mockTCPServer(t *testing.T, ctx context.Context) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock TCP server: %v", err)
	}

	go func() {
		defer l.Close()
		for {
			select {
			case <-ctx.Done():
				return
			default:
				if tcpl, ok := l.(*net.TCPListener); ok {
					tcpl.SetDeadline(time.Now().Add(100 * time.Millisecond))
				}
				c, err := l.Accept()
				if err != nil {
					continue
				}
				c.Close()
			}
		}
	}()
	return l.Addr().String()
}

// mockHTTPServer starts an HTTP server and returns its address.
func mockHTTPServer(t *testing.T, handler http.Handler) (string, func()) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(l)
	return l.Addr().String(), func() { server.Close() }
}

func TestCheckTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := mockTCPServer(t, ctx)

	checker := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{
			Type: "tcp",
		},
	}, nil)

	// Test Success
	if !checker.checkTCP(addr, 100*time.Millisecond) {
		t.Errorf("checkTCP failed for active server")
	}

	// Test Failure (port closed, hopefully)
	// We just use a random high port that is likely closed
	closedAddr := "127.0.0.1:54321"
	if checker.checkTCP(closedAddr, 10*time.Millisecond) {
		t.Errorf("checkTCP succeeded for closed port")
	}
}

func TestCheckHTTP(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})

	addr, closeFn := mockHTTPServer(t, handler)
	defer closeFn()

	checker := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{
			Type: "http",
			Path: "/health",
		},
	}, nil)

	// Test Success
	if !checker.checkHTTP(addr, 100*time.Millisecond) {
		t.Errorf("checkHTTP failed for active server")
	}

	// Test Failure (Wrong Path)
	checker.Config.Active.Path = "/bad"
	if checker.checkHTTP(addr, 100*time.Millisecond) {
		t.Errorf("checkHTTP succeeded for bad path (500)")
	}
}

func TestLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := mockTCPServer(t, ctx)

	backend := &config.Backend{
		Name:    "test-backend",
		Servers: []string{addr},
	}

	chkConfig := config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{
			Type:     "tcp",
			Interval: "100ms",
			Timeout:  "50ms",
		},
	}

	checker := NewChecker(chkConfig, backend)

	statusCh := make(chan struct{})
	checker.OnStatusChange = func(server string, healthy bool) {
		if server == addr && healthy {
			close(statusCh)
		}
	}

	checker.Start()
	defer checker.Stop()

	// Wait for initial health check
	select {
	case <-statusCh:
		// Success
	case <-time.After(1 * time.Second):
		t.Fatal("timeout waiting for health check success")
	}

	// Verify internal state
	checker.mu.Lock()
	healthy := checker.status[addr]
	checker.mu.Unlock()

	if !healthy {
		t.Error("expected server to be marked healthy in map")
	}
}

// localHeaderServer answers HTTP on connections that start with a PROXY
// protocol v2 LOCAL header, as a server set up for send_proxy_v2 does: any
// other connection is closed unanswered. It counts both kinds.
type localHeaderServer struct {
	addr              string
	withHeader, other atomic.Int64
}

func startLocalHeaderServer(t *testing.T) *localHeaderServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &localHeaderServer{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, len(localProxyHeader))
				if _, err := io.ReadFull(c, hdr); err != nil || !bytes.Equal(hdr, localProxyHeader) {
					s.other.Add(1)
					return
				}
				s.withHeader.Add(1)
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					code := http.StatusOK
					if req.URL.Path != "/health" {
						code = http.StatusInternalServerError
					}
					fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
				}
			}()
		}
	}()
	return s
}

// The HTTP checks of a send_proxy_v2 backend start with a LOCAL PROXY
// header: the backend expects a header on every connection, and a request
// without one would fail however healthy the server is. Its TCP checks
// send nothing, like any backend's.
func TestChecks_SendProxyV2(t *testing.T) {
	srv := startLocalHeaderServer(t)
	cfg := config.HealthCheckConfig{Active: config.ActiveHealthCheck{Type: "http", Path: "/health"}}

	with := NewChecker(cfg, &config.Backend{Name: "be", Servers: []string{srv.addr}, SendProxyV2: true})
	defer with.Stop()
	for i := 0; i < 3; i++ {
		if !with.checkHTTP(srv.addr, time.Second) {
			t.Fatalf("HTTP check %d of a send_proxy_v2 backend failed", i)
		}
	}
	if n := srv.other.Load(); n != 0 {
		t.Errorf("%d connections came without the header", n)
	}
	with.Config.Active.Path = "/bad"
	if with.checkHTTP(srv.addr, time.Second) {
		t.Errorf("HTTP check passed for a path the server answers 500")
	}
	// A TCP check connects and closes: it sends nothing, no header either.
	withHeader := srv.withHeader.Load()
	if !with.checkTCP(srv.addr, time.Second) {
		t.Errorf("TCP check of a send_proxy_v2 backend failed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.other.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the server did not see the TCP check's connection end without a byte")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := srv.withHeader.Load(); n != withHeader {
		t.Errorf("the TCP check sent a header")
	}
	srv.other.Store(0)

	// The same server, checked as a backend without send_proxy_v2: no
	// header is sent, and the server does not answer.
	without := NewChecker(cfg, &config.Backend{Name: "be", Servers: []string{srv.addr}})
	defer without.Stop()
	if without.checkHTTP(srv.addr, 500*time.Millisecond) {
		t.Errorf("HTTP check without a header passed against a server that requires one")
	}
	if srv.other.Load() == 0 {
		t.Errorf("the check without send_proxy_v2 sent a header")
	}
}

func TestStart_NonPositiveIntervalAndDoubleStop(t *testing.T) {
	for _, iv := range []string{"0s", "-5s", "not-a-duration"} {
		c := NewChecker(config.HealthCheckConfig{
			Active: config.ActiveHealthCheck{Type: "tcp", Interval: iv},
		}, &config.Backend{Name: "be"})
		c.Start() // must not panic
		c.Stop()
		c.Stop() // second Stop must not panic
	}
}

func TestCheckHTTP_NoRedirectFollow(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector, closeFn := mockHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/secret", http.StatusFound)
	}))
	defer closeFn()

	c := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "http", Path: "/health"},
	}, &config.Backend{Name: "be"})
	defer c.Stop()

	if !c.checkHTTP(redirector, time.Second) {
		t.Error("expected 302 health check response to return healthy without following")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("health checker followed redirect %d times (SSRF risk)", targetHits.Load())
	}
}

func TestCheckHTTP_TLSBackend(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	// Via SetTLSConfig
	c1 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "http", Path: "/healthz"},
	}, &config.Backend{Name: "tls-be"})
	c1.SetTLSConfig(&tls.Config{InsecureSkipVerify: true})
	defer c1.Stop()
	if !c1.checkHTTP(addr, time.Second) {
		t.Error("HTTPS health check with SetTLSConfig failed")
	}

	// Via Backend.BackendTLS.Enabled
	c2 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "http", Path: "/healthz"},
	}, &config.Backend{
		Name:       "tls-be-cfg",
		BackendTLS: config.BackendTLSConfig{Enabled: true, Insecure: true},
	})
	defer c2.Stop()
	if !c2.checkHTTP(addr, time.Second) {
		t.Error("HTTPS health check with BackendTLS.Enabled failed")
	}

	// Broken BackendTLS config must fail closed (never fall back to HTTP).
	c3 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "http", Path: "/healthz"},
	}, &config.Backend{
		Name:       "tls-be-broken",
		BackendTLS: config.BackendTLSConfig{Enabled: true, CACert: "/nonexistent/ca.pem"},
	})
	defer c3.Stop()
	if c3.checkHTTP(addr, time.Second) {
		t.Error("broken BackendTLS config must fail closed")
	}
}

func TestChecker_DynamicServersFuncAndCallbackOutsideLock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := mockTCPServer(t, ctx)

	c := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "tcp", Timeout: "100ms"},
	}, &config.Backend{Name: "dyn-be", Servers: nil})
	c.SetServersFunc(func() []string { return []string{addr} })

	var called atomic.Bool
	c.OnStatusChange = func(server string, healthy bool) {
		// Re-acquiring c.mu here would deadlock if updateStatus held c.mu across callback.
		c.mu.Lock()
		got := c.status[server]
		c.mu.Unlock()
		if server == addr && healthy && got {
			called.Store(true)
		}
	}
	c.checkAll()
	if !called.Load() {
		t.Fatal("expected dynamic Servers func to probe addr and invoke OnStatusChange outside c.mu")
	}
}

// decodeTestGRPCHealthReq decodes a gRPC-framed grpc.health.v1.HealthCheckRequest
// and returns the requested service string.
func decodeTestGRPCHealthReq(body []byte) (string, error) {
	if len(body) < 5 {
		return "", fmt.Errorf("short gRPC frame: %d bytes", len(body))
	}
	if body[0] != 0 {
		return "", fmt.Errorf("unexpected compression flag: %d", body[0])
	}
	n := binary.BigEndian.Uint32(body[1:5])
	if uint64(len(body)-5) != uint64(n) {
		return "", fmt.Errorf("frame length mismatch: hdr=%d actual=%d", n, len(body)-5)
	}
	msg := body[5 : 5+n]
	var svc string
	for len(msg) > 0 {
		tag, tn := binary.Uvarint(msg)
		if tn <= 0 {
			return "", fmt.Errorf("bad varint tag")
		}
		msg = msg[tn:]
		if tag == 0x0a { // field 1, wire type 2 (string)
			l, ln := binary.Uvarint(msg)
			if ln <= 0 || l > uint64(len(msg)-ln) {
				return "", fmt.Errorf("bad string length")
			}
			svc = string(msg[ln : ln+int(l)])
			msg = msg[ln+int(l):]
		} else {
			return "", fmt.Errorf("unexpected tag 0x%x", tag)
		}
	}
	return svc, nil
}

// encodeTestGRPCHealthResp encodes a gRPC frame with protobuf HealthCheckResponse.
func encodeTestGRPCHealthResp(status uint64, extraFields []byte) []byte {
	var msg []byte
	msg = append(msg, extraFields...)
	if status != 0 {
		msg = append(msg, 0x08) // field 1, wire type 0 (varint)
		msg = binary.AppendUvarint(msg, status)
	}
	frame := make([]byte, 5+len(msg))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(msg)))
	copy(frame[5:], msg)
	return frame
}

func startH2CServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen h2c: %v", err)
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   handler,
		Protocols: p,
	}
	go srv.Serve(ln)
	t.Cleanup(func() {
		srv.Close()
		ln.Close()
	})
	return ln.Addr().String()
}

func TestCheckGRPC_H2C(t *testing.T) {
	type mode struct {
		status       uint64
		grpcStatus   string // sent as trailer (or header if trailersOnly)
		trailersOnly bool
		extraFields  []byte
		rawBody      []byte // overrides encoded frame when non-nil
		httpCode     int
		delay        time.Duration
	}

	var mu sync.Mutex
	cur := mode{status: 1, grpcStatus: "0", httpCode: http.StatusOK}
	var lastService string
	var lastProtoMajor int
	var lastContentType string
	var lastPath string

	addr := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		svc, decErr := decodeTestGRPCHealthReq(body)

		mu.Lock()
		m := cur
		if decErr == nil {
			lastService = svc
		} else {
			lastService = "ERR:" + decErr.Error()
		}
		lastProtoMajor = r.ProtoMajor
		lastContentType = r.Header.Get("Content-Type")
		lastPath = r.URL.Path
		mu.Unlock()

		if m.delay > 0 {
			select {
			case <-time.After(m.delay):
			case <-r.Context().Done():
				return
			}
		}

		w.Header().Set("Content-Type", "application/grpc")
		if m.trailersOnly {
			if m.grpcStatus != "" {
				w.Header().Set("Grpc-Status", m.grpcStatus)
			}
			w.WriteHeader(m.httpCode)
			return
		}
		if m.grpcStatus != "" {
			w.Header().Set("Trailer", "Grpc-Status")
		}
		w.WriteHeader(m.httpCode)
		if m.rawBody != nil {
			_, _ = w.Write(m.rawBody)
		} else {
			_, _ = w.Write(encodeTestGRPCHealthResp(m.status, m.extraFields))
		}
		if m.grpcStatus != "" {
			w.Header().Set("Grpc-Status", m.grpcStatus)
		}
	}))

	newGRPCChecker := func(service string, timeout string) *Checker {
		c := NewChecker(config.HealthCheckConfig{
			Active: config.ActiveHealthCheck{
				Type:    "grpc",
				Service: service,
				Timeout: timeout,
			},
		}, &config.Backend{Name: "grpc-be"})
		t.Cleanup(c.Stop)
		return c
	}

	// 1. SERVING with default empty service.
	cEmpty := newGRPCChecker("", "1s")
	if !cEmpty.probe(addr) {
		t.Fatal("expected SERVING gRPC health check to be healthy")
	}
	mu.Lock()
	if lastProtoMajor != 2 || lastPath != grpcHealthCheckPath || lastContentType != "application/grpc" || lastService != "" {
		t.Fatalf("unexpected request: proto=%d path=%q ct=%q service=%q",
			lastProtoMajor, lastPath, lastContentType, lastService)
	}
	mu.Unlock()

	// 2. SERVING with custom service name decoded accurately on server.
	cSvc := newGRPCChecker("acme.orders.v1.OrderService", "1s")
	if !cSvc.probe(addr) {
		t.Fatal("expected SERVING gRPC health check with custom service to be healthy")
	}
	mu.Lock()
	if lastService != "acme.orders.v1.OrderService" {
		t.Fatalf("server decoded service=%q, want acme.orders.v1.OrderService", lastService)
	}
	mu.Unlock()

	// 3. Unknown protobuf fields (varint, 64-bit, length-delimited, 32-bit) skipped cleanly.
	var unknownFields []byte
	unknownFields = append(unknownFields, (2<<3)|0, 42)                     // field 2 varint
	unknownFields = append(unknownFields, (3<<3)|1, 1, 2, 3, 4, 5, 6, 7, 8) // field 3 fixed64
	unknownFields = append(unknownFields, (4<<3)|2, 3, 'f', 'o', 'o')       // field 4 string
	unknownFields = append(unknownFields, (5<<3)|5, 9, 8, 7, 6)             // field 5 fixed32
	mu.Lock()
	cur = mode{status: 1, grpcStatus: "0", extraFields: unknownFields, httpCode: http.StatusOK}
	mu.Unlock()
	if !cEmpty.probe(addr) {
		t.Fatal("expected SERVING response with unknown protobuf fields to be healthy")
	}

	// 4. NOT_SERVING (2) -> unhealthy.
	mu.Lock()
	cur = mode{status: 2, grpcStatus: "0", httpCode: http.StatusOK}
	mu.Unlock()
	if cEmpty.probe(addr) {
		t.Fatal("expected NOT_SERVING to be unhealthy")
	}

	// 5. SERVICE_UNKNOWN (3) -> unhealthy.
	mu.Lock()
	cur = mode{status: 3, grpcStatus: "0", httpCode: http.StatusOK}
	mu.Unlock()
	if cEmpty.probe(addr) {
		t.Fatal("expected SERVICE_UNKNOWN to be unhealthy")
	}

	// 6. grpc-status: 5 (NOT_FOUND) as Trailers-Only header -> unhealthy.
	mu.Lock()
	cur = mode{grpcStatus: "5", trailersOnly: true, httpCode: http.StatusOK}
	mu.Unlock()
	if cEmpty.probe(addr) {
		t.Fatal("expected Trailers-Only grpc-status=5 to be unhealthy")
	}

	// 7. grpc-status: 5 (NOT_FOUND) as HTTP/2 trailer even after SERVING body -> unhealthy.
	mu.Lock()
	cur = mode{status: 1, grpcStatus: "5", httpCode: http.StatusOK}
	mu.Unlock()
	if cEmpty.probe(addr) {
		t.Fatal("expected trailer grpc-status=5 to be unhealthy")
	}

	// 8. Truncated gRPC response frame -> unhealthy.
	mu.Lock()
	cur = mode{grpcStatus: "0", rawBody: []byte{0x00, 0x00, 0x00, 0x00, 0x10, 0x08, 0x01}, httpCode: http.StatusOK}
	mu.Unlock()
	if cEmpty.probe(addr) {
		t.Fatal("expected truncated gRPC frame to be unhealthy")
	}

	// 9. Timeout -> unhealthy within bounded time.
	mu.Lock()
	cur = mode{status: 1, grpcStatus: "0", httpCode: http.StatusOK, delay: 500 * time.Millisecond}
	mu.Unlock()
	cFast := newGRPCChecker("", "80ms")
	start := time.Now()
	if cFast.probe(addr) {
		t.Fatal("expected timed-out gRPC probe to be unhealthy")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("gRPC probe timeout took %v, expected close to 80ms", elapsed)
	}
}

func TestCheckGRPC_TLS(t *testing.T) {
	var sawTLS atomic.Bool
	var sawH2 atomic.Bool
	var mu sync.Mutex
	var gotSvc string

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			sawTLS.Store(true)
		}
		if r.ProtoMajor == 2 {
			sawH2.Store(true)
		}
		body, _ := io.ReadAll(r.Body)
		if svc, err := decodeTestGRPCHealthReq(body); err == nil {
			mu.Lock()
			gotSvc = svc
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encodeTestGRPCHealthResp(1, nil))
		w.Header().Set("Grpc-Status", "0")
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	// Via Backend.BackendTLS.Enabled.
	c1 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{
			Type:    "grpc",
			Service: "tls.svc",
			Timeout: "1s",
		},
	}, &config.Backend{
		Name:       "grpc-tls-be",
		BackendTLS: config.BackendTLSConfig{Enabled: true, Insecure: true},
	})
	defer c1.Stop()
	if !c1.probe(addr) {
		t.Fatal("TLS gRPC health check with BackendTLS.Enabled failed")
	}
	if !sawTLS.Load() || !sawH2.Load() {
		t.Fatalf("expected TLS HTTP/2 request, sawTLS=%v sawH2=%v", sawTLS.Load(), sawH2.Load())
	}
	mu.Lock()
	if gotSvc != "tls.svc" {
		t.Fatalf("TLS gRPC server saw service=%q, want tls.svc", gotSvc)
	}
	mu.Unlock()

	// Via SetTLSConfig.
	c2 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "grpc", Timeout: "1s"},
	}, &config.Backend{Name: "grpc-tls-set"})
	c2.SetTLSConfig(&tls.Config{InsecureSkipVerify: true})
	defer c2.Stop()
	if !c2.probe(addr) {
		t.Fatal("TLS gRPC health check with SetTLSConfig failed")
	}

	// Broken BackendTLS config must fail closed.
	c3 := NewChecker(config.HealthCheckConfig{
		Active: config.ActiveHealthCheck{Type: "grpc", Timeout: "1s"},
	}, &config.Backend{
		Name:       "grpc-tls-broken",
		BackendTLS: config.BackendTLSConfig{Enabled: true, CACert: "/nonexistent/ca.pem"},
	})
	defer c3.Stop()
	if c3.probe(addr) {
		t.Fatal("broken BackendTLS config on gRPC checker must fail closed")
	}
}

func TestDecodeGRPCHealthServing_EdgeCases(t *testing.T) {
	cases := []struct {
		name string
		body []byte
		want bool
	}{
		{"empty", nil, false},
		{"short_hdr", []byte{0, 0, 0, 0}, false},
		{"compressed", []byte{1, 0, 0, 0, 2, 0x08, 0x01}, false},
		{"empty_msg_unknown", []byte{0, 0, 0, 0, 0}, false},
		{"serving", []byte{0, 0, 0, 0, 2, 0x08, 0x01}, true},
		{"not_serving", []byte{0, 0, 0, 0, 2, 0x08, 0x02}, false},
		{"trailing_garbage", []byte{0, 0, 0, 0, 2, 0x08, 0x01, 0xFF}, false},
		{"bad_wire_type", []byte{0, 0, 0, 0, 2, 0x0b, 0x01}, false},
		{"wrong_wire_type_field1", []byte{0, 0, 0, 0, 3, 0x0a, 0x01, 0x01}, false},
		{"last_field1_wins_not_serving", []byte{0, 0, 0, 0, 4, 0x08, 0x01, 0x08, 0x02}, false},
		{"last_field1_wins_serving", []byte{0, 0, 0, 0, 4, 0x08, 0x02, 0x08, 0x01}, true},
	}
	for _, tc := range cases {
		if got := decodeGRPCHealthServing(tc.body); got != tc.want {
			t.Errorf("%s: decodeGRPCHealthServing = %v, want %v", tc.name, got, tc.want)
		}
	}
}
