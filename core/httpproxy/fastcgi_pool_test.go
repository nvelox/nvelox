package httpproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/core/logging"

	"github.com/yookoala/gofast"
)

type mockFCGIReq struct {
	id     uint16
	role   uint16
	flags  uint8
	params map[string]string
	stdin  []byte
}

type mockFCGIHandler func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) (keepOpen bool)

// mockKeepaliveFCGI is an in-process FastCGI server supporting FCGI_KEEP_CONN
// over TCP or Unix sockets with atomic connection and request counters.
type mockKeepaliveFCGI struct {
	ln          net.Listener
	network     string
	pass        string
	root        string
	accepted    atomic.Int64
	requests    atomic.Int64
	activeConns atomic.Int64
	closedConns atomic.Int64

	mu      sync.Mutex
	flags   []uint8
	conns   map[net.Conn]struct{}
	handler mockFCGIHandler
	wg      sync.WaitGroup
}

func startMockKeepaliveFCGI(t *testing.T, network string) *mockKeepaliveFCGI {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php echo 'ok';"), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		ln   net.Listener
		pass string
		err  error
	)
	switch network {
	case "tcp":
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pass = ln.Addr().String()
	case "unix":
		sock := filepath.Join(t.TempDir(), "fcgi.sock")
		ln, err = net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		pass = "unix:" + sock
	default:
		t.Fatalf("unsupported network %q", network)
	}

	srv := &mockKeepaliveFCGI{
		ln:      ln,
		network: network,
		pass:    pass,
		root:    root,
		conns:   make(map[net.Conn]struct{}),
	}
	srv.handler = srv.defaultHandler

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connID := srv.accepted.Add(1)
			srv.activeConns.Add(1)
			srv.mu.Lock()
			srv.conns[c] = struct{}{}
			srv.mu.Unlock()

			srv.wg.Add(1)
			go func(conn net.Conn, id int64) {
				defer srv.wg.Done()
				defer func() {
					_ = conn.Close()
					srv.mu.Lock()
					delete(srv.conns, conn)
					srv.mu.Unlock()
					srv.activeConns.Add(-1)
					srv.closedConns.Add(1)
				}()
				srv.serveConn(conn, id)
			}(c, connID)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		srv.closeAllActiveConns()
		srv.wg.Wait()
	})
	return srv
}

func (s *mockKeepaliveFCGI) setHandler(h mockFCGIHandler) {
	s.mu.Lock()
	if h == nil {
		s.handler = s.defaultHandler
	} else {
		s.handler = h
	}
	s.mu.Unlock()
}

func (s *mockKeepaliveFCGI) getHandler() mockFCGIHandler {
	s.mu.Lock()
	h := s.handler
	s.mu.Unlock()
	return h
}

func (s *mockKeepaliveFCGI) observedFlags() []uint8 {
	s.mu.Lock()
	out := append([]uint8(nil), s.flags...)
	s.mu.Unlock()
	return out
}

func (s *mockKeepaliveFCGI) closeAllActiveConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *mockKeepaliveFCGI) waitActiveConns(t *testing.T, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.activeConns.Load() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("activeConns = %d after %v, want %d", s.activeConns.Load(), timeout, want)
}

func (s *mockKeepaliveFCGI) serveConn(c net.Conn, connID int64) {
	for {
		req, err := readMockFCGIRequest(c)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.flags = append(s.flags, req.flags)
		s.mu.Unlock()
		reqSeq := s.requests.Add(1)

		keepOpen := s.getHandler()(connID, reqSeq, req, c)
		if !keepOpen || req.flags&1 == 0 {
			return
		}
	}
}

func (s *mockKeepaliveFCGI) defaultHandler(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
	body := fmt.Sprintf("conn=%d req=%d body=%s", connID, reqSeq, string(req.stdin))
	resp := "Content-Type: text/plain\r\n\r\n" + body
	if err := writeFCGIRecord(c, 6, req.id, []byte(resp)); err != nil {
		return false
	}
	if err := writeFCGIRecord(c, 6, req.id, nil); err != nil {
		return false
	}
	if err := writeFCGIEndRequest(c, req.id, 0, 0); err != nil {
		return false
	}
	return true
}

func writeFCGIEndRequest(w io.Writer, id uint16, appStatus uint32, protocolStatus uint8) error {
	var body [8]byte
	binary.BigEndian.PutUint32(body[0:4], appStatus)
	body[4] = protocolStatus
	return writeFCGIRecord(w, 3, id, body[:])
}

func readMockFCGIRequest(r io.Reader) (*mockFCGIReq, error) {
	req := &mockFCGIReq{params: make(map[string]string)}
	var paramsBuf bytes.Buffer
	var stdinBuf bytes.Buffer
	gotBegin := false
	for {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		if h[0] != 1 {
			return nil, fmt.Errorf("invalid fcgi version %d", h[0])
		}
		typ := h[1]
		id := binary.BigEndian.Uint16(h[2:4])
		n := int(binary.BigEndian.Uint16(h[4:6]))
		pad := int(h[6])
		payload := make([]byte, n+pad)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		content := payload[:n]
		switch typ {
		case 1: // FCGI_BEGIN_REQUEST
			if len(content) != 8 {
				return nil, fmt.Errorf("bad begin request len %d", len(content))
			}
			gotBegin = true
			req.id = id
			req.role = binary.BigEndian.Uint16(content[0:2])
			req.flags = content[2]
		case 4: // FCGI_PARAMS
			if n > 0 {
				paramsBuf.Write(content)
			}
		case 5: // FCGI_STDIN
			if n == 0 {
				if !gotBegin {
					return nil, fmt.Errorf("stdin without begin request")
				}
				parseMockFCGIParams(paramsBuf.Bytes(), req.params)
				req.stdin = stdinBuf.Bytes()
				return req, nil
			}
			stdinBuf.Write(content)
		case 2: // FCGI_ABORT_REQUEST
			return nil, io.EOF
		}
	}
}

func parseMockFCGIParams(b []byte, dst map[string]string) {
	readLen := func(s []byte) (int, int) {
		if len(s) == 0 {
			return 0, 0
		}
		if s[0]&0x80 == 0 {
			return int(s[0]), 1
		}
		if len(s) < 4 {
			return 0, 0
		}
		return int(binary.BigEndian.Uint32(s[:4]) & 0x7fffffff), 4
	}
	for len(b) > 0 {
		kLen, n := readLen(b)
		if n == 0 {
			return
		}
		b = b[n:]
		vLen, n := readLen(b)
		if n == 0 {
			return
		}
		b = b[n:]
		if len(b) < kLen+vLen {
			return
		}
		dst[string(b[:kLen])] = string(b[kLen : kLen+vLen])
		b = b[kLen+vLen:]
	}
}

func initQuietFCGILog(t *testing.T) {
	t.Helper()
	if err := logging.Init("error", "", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logging.Init("info", "", "") })
}

func TestFastCGI_PoolReuse_TCPAndUnix(t *testing.T) {
	initQuietFCGILog(t)

	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			srv := startMockKeepaliveFCGI(t, network)
			s := &HTTPServer{}
			t.Cleanup(func() { closeFCGIPool(s) })

			cfg := config.FastCGIConfig{
				Pass:             srv.pass,
				DocumentRoot:     srv.root,
				Keepalive:        4,
				KeepaliveTimeout: "30s",
			}

			// 1. 10 sequential requests must reuse exactly 1 connection.
			for i := 1; i <= 10; i++ {
				rec := httptest.NewRecorder()
				r := httptest.NewRequest("GET", fmt.Sprintf("/index.php?n=%d", i), nil)
				s.serveFastCGI(rec, r, cfg, nil, "127.0.0.1", nil)
				if rec.Code != http.StatusOK {
					t.Fatalf("seq req %d: status=%d body=%q", i, rec.Code, rec.Body.String())
				}
				wantPrefix := fmt.Sprintf("conn=1 req=%d ", i)
				if !strings.HasPrefix(rec.Body.String(), wantPrefix) {
					t.Fatalf("seq req %d: body=%q, want prefix %q", i, rec.Body.String(), wantPrefix)
				}
			}
			if got := srv.accepted.Load(); got != 1 {
				t.Fatalf("sequential accepted=%d, want 1", got)
			}
			if got := srv.requests.Load(); got != 10 {
				t.Fatalf("sequential requests=%d, want 10", got)
			}
			for i, fl := range srv.observedFlags() {
				if fl != 1 {
					t.Fatalf("req %d: FCGI_BEGIN_REQUEST flags=%d, want 1 (FCGI_KEEP_CONN)", i+1, fl)
				}
			}
			addr := strings.TrimPrefix(srv.pass, "unix:")
			if got := fcgiPoolFor(s).IdleCount(network, addr); got != 1 {
				t.Fatalf("idle count after sequential = %d, want 1", got)
			}

			// 2. 10 concurrent requests across 4 worker slots reuse <= 4 connections.
			sem := make(chan struct{}, 4)
			var wg sync.WaitGroup
			errCh := make(chan error, 10)
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					rec := httptest.NewRecorder()
					r := httptest.NewRequest("GET", fmt.Sprintf("/index.php?c=%d", idx), nil)
					s.serveFastCGI(rec, r, cfg, nil, "127.0.0.1", nil)
					if rec.Code != http.StatusOK {
						errCh <- fmt.Errorf("concurrent req %d: status=%d body=%q", idx, rec.Code, rec.Body.String())
					}
				}(i)
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatal(err)
			}
			if got := srv.accepted.Load(); got > 4 {
				t.Fatalf("10 concurrent requests (concurrency 4) opened %d connections, want <= 4", got)
			}
			if got := srv.requests.Load(); got != 20 {
				t.Fatalf("total requests=%d, want 20", got)
			}
			if got := fcgiPoolFor(s).IdleCount(network, addr); got < 1 || got > 4 {
				t.Fatalf("idle count=%d, want 1..4", got)
			}

			// 3. Burst of 10 simultaneous requests: idle pool remains bounded at maxIdle=4
			// and excess connections are closed immediately.
			release := make(chan struct{})
			var arrived atomic.Int32
			srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
				if arrived.Add(1) == 10 {
					close(release)
				}
				select {
				case <-release:
				case <-time.After(5 * time.Second):
				}
				return srv.defaultHandler(connID, reqSeq, req, c)
			})
			errCh2 := make(chan error, 10)
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					rec := httptest.NewRecorder()
					r := httptest.NewRequest("GET", "/index.php", nil)
					s.serveFastCGI(rec, r, cfg, nil, "127.0.0.1", nil)
					if rec.Code != http.StatusOK {
						errCh2 <- fmt.Errorf("burst req %d: status=%d", idx, rec.Code)
					}
				}(i)
			}
			wg.Wait()
			close(errCh2)
			for err := range errCh2 {
				t.Fatal(err)
			}
			if got := fcgiPoolFor(s).IdleCount(network, addr); got != 4 {
				t.Fatalf("idle count after 10-way burst = %d, want 4 (maxIdle cap)", got)
			}
			srv.waitActiveConns(t, 4, 2*time.Second)
		})
	}
}

func TestFastCGI_KeepaliveDisabled(t *testing.T) {
	initQuietFCGILog(t)

	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			srv := startMockKeepaliveFCGI(t, network)
			s := &HTTPServer{}
			t.Cleanup(func() { closeFCGIPool(s) })

			cfg := config.FastCGIConfig{
				Pass:         srv.pass,
				DocumentRoot: srv.root,
				Keepalive:    0,
			}

			for i := 1; i <= 5; i++ {
				rec := httptest.NewRecorder()
				r := httptest.NewRequest("GET", "/index.php", nil)
				s.serveFastCGI(rec, r, cfg, nil, "127.0.0.1", nil)
				if rec.Code != http.StatusOK {
					t.Fatalf("req %d: status=%d", i, rec.Code)
				}
			}
			if got := srv.accepted.Load(); got != 5 {
				t.Fatalf("keepalive=0 accepted=%d, want 5", got)
			}
			if got := srv.requests.Load(); got != 5 {
				t.Fatalf("keepalive=0 requests=%d, want 5", got)
			}
			for i, fl := range srv.observedFlags() {
				if fl != 0 {
					t.Fatalf("req %d: FCGI_BEGIN_REQUEST flags=%d, want 0", i+1, fl)
				}
			}
			addr := strings.TrimPrefix(srv.pass, "unix:")
			if got := fcgiPoolFor(s).IdleCount(network, addr); got != 0 {
				t.Fatalf("idle count with keepalive=0 = %d, want 0", got)
			}
			srv.waitActiveConns(t, 0, 2*time.Second)
		})
	}
}

func TestFastCGI_PoolStaleRetry(t *testing.T) {
	initQuietFCGILog(t)

	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			srv := startMockKeepaliveFCGI(t, network)
			s := &HTTPServer{}
			t.Cleanup(func() { closeFCGIPool(s) })
			addr := strings.TrimPrefix(srv.pass, "unix:")

			cfg := config.FastCGIConfig{
				Pass:             srv.pass,
				DocumentRoot:     srv.root,
				Keepalive:        4,
				KeepaliveTimeout: "30s",
			}

			// 1. Warm one idle pooled connection.
			rec1 := httptest.NewRecorder()
			s.serveFastCGI(rec1, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if rec1.Code != http.StatusOK || srv.accepted.Load() != 1 {
				t.Fatalf("warm req: code=%d accepted=%d", rec1.Code, srv.accepted.Load())
			}

			// 2. Server closes the idle connection out from under the pool.
			srv.closeAllActiveConns()
			srv.waitActiveConns(t, 0, 2*time.Second)
			time.Sleep(20 * time.Millisecond)

			// 3. Next GET transparently retries on a fresh connection and returns 200 OK.
			rec2 := httptest.NewRecorder()
			s.serveFastCGI(rec2, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if rec2.Code != http.StatusOK {
				t.Fatalf("stale retry GET: code=%d body=%q, want 200", rec2.Code, rec2.Body.String())
			}
			if !strings.HasPrefix(rec2.Body.String(), "conn=2 req=2 ") {
				t.Fatalf("stale retry GET: body=%q, want fresh conn=2 req=2", rec2.Body.String())
			}
			if got := fcgiPoolFor(s).IdleCount(network, addr); got != 1 {
				t.Fatalf("idle count after stale retry = %d, want 1", got)
			}

			// 4. Subsequent request reuses conn #2 without dialing.
			rec3 := httptest.NewRecorder()
			s.serveFastCGI(rec3, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if rec3.Code != http.StatusOK || srv.accepted.Load() != 2 {
				t.Fatalf("reuse after retry: code=%d accepted=%d, want 200 and accepted=2", rec3.Code, srv.accepted.Load())
			}

			// 5. Real application HTTP 500 on a reused connection must NOT be retried,
			// and the healthy FastCGI connection remains reusable.
			srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
				resp := "Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\napp-error-500"
				_ = writeFCGIRecord(c, 6, req.id, []byte(resp))
				_ = writeFCGIRecord(c, 6, req.id, nil)
				_ = writeFCGIEndRequest(c, req.id, 0, 0)
				return true
			})
			rec500 := httptest.NewRecorder()
			s.serveFastCGI(rec500, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if rec500.Code != http.StatusInternalServerError || rec500.Body.String() != "app-error-500" {
				t.Fatalf("real app 500: code=%d body=%q, want 500 app-error-500", rec500.Code, rec500.Body.String())
			}
			if got := srv.accepted.Load(); got != 2 {
				t.Fatalf("real app 500 triggered dial: accepted=%d, want 2", got)
			}
			if got := srv.requests.Load(); got != 4 {
				t.Fatalf("real app 500 was retried: requests=%d, want 4", got)
			}

			// Restoring normal handler reuses the same connection #2.
			srv.setHandler(nil)
			recAfter500 := httptest.NewRecorder()
			s.serveFastCGI(recAfter500, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if recAfter500.Code != http.StatusOK || srv.accepted.Load() != 2 {
				t.Fatalf("after app 500: code=%d accepted=%d, want 200 and accepted=2", recAfter500.Code, srv.accepted.Load())
			}
		})
	}

	// POST with body on a stale Unix socket fails with EPIPE on FCGI_BEGIN_REQUEST
	// BEFORE reading r.Body, so it transparently retries with the full body intact.
	t.Run("unix_post_pre_body_write_retry", func(t *testing.T) {
		srv := startMockKeepaliveFCGI(t, "unix")
		s := &HTTPServer{}
		t.Cleanup(func() { closeFCGIPool(s) })
		cfg := config.FastCGIConfig{
			Pass:             srv.pass,
			DocumentRoot:     srv.root,
			Keepalive:        2,
			KeepaliveTimeout: "30s",
		}

		rec1 := httptest.NewRecorder()
		s.serveFastCGI(rec1, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
		if rec1.Code != http.StatusOK {
			t.Fatalf("warm req failed: %d", rec1.Code)
		}
		srv.closeAllActiveConns()
		srv.waitActiveConns(t, 0, 2*time.Second)

		recPost := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/index.php", strings.NewReader("payload-12345"))
		s.serveFastCGI(recPost, r, cfg, nil, "127.0.0.1", nil)
		if recPost.Code != http.StatusOK || !strings.Contains(recPost.Body.String(), "body=payload-12345") {
			t.Fatalf("stale retry POST: code=%d body=%q", recPost.Code, recPost.Body.String())
		}
		if got := srv.accepted.Load(); got != 2 {
			t.Fatalf("stale retry POST accepted=%d, want 2", got)
		}
	})
}

func TestFastCGI_PoolZeroPoisoning(t *testing.T) {
	initQuietFCGILog(t)

	type poisonCase struct {
		name     string
		setup    func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc)
		wantCode int
	}

	cases := []poisonCase{
		{
			name: "malformed_cgi_headers",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					_ = writeFCGIRecord(c, 6, req.id, []byte("Status: abc\r\nContent-Type: text/plain\r\n\r\nbad"))
					_ = writeFCGIRecord(c, 6, req.id, nil)
					_ = writeFCGIEndRequest(c, req.id, 0, 0)
					return true
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusInternalServerError,
		},
		{
			name: "invalid_status_code_502",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					_ = writeFCGIRecord(c, 6, req.id, []byte("Status: 099 Weird\r\nContent-Type: text/plain\r\n\r\nbad"))
					_ = writeFCGIRecord(c, 6, req.id, nil)
					_ = writeFCGIEndRequest(c, req.id, 0, 0)
					return true
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusBadGateway,
		},
		{
			name: "nonzero_protocol_status",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					_ = writeFCGIRecord(c, 6, req.id, []byte("Content-Type: text/plain\r\n\r\noverloaded"))
					_ = writeFCGIRecord(c, 6, req.id, nil)
					_ = writeFCGIEndRequest(c, req.id, 0, 2) // FCGI_OVERLOADED
					return true
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusOK,
		},
		{
			name: "missing_end_request",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					_ = writeFCGIRecord(c, 6, req.id, []byte("Content-Type: text/plain\r\n\r\nno-end"))
					_ = writeFCGIRecord(c, 6, req.id, nil)
					return false // closes without FCGI_END_REQUEST
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusOK,
		},
		{
			name: "mismatched_request_id",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					wrongID := req.id + 7
					_ = writeFCGIRecord(c, 6, wrongID, []byte("Content-Type: text/plain\r\n\r\nwrong-id"))
					_ = writeFCGIEndRequest(c, wrongID, 0, 0)
					return true
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusInternalServerError,
		},
		{
			name: "upstream_response_header_timeout",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				cfg.Timeouts.ResponseHeader = "120ms"
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					// Stall until client closes the connection on timeout.
					var b [1]byte
					_, _ = c.Read(b[:])
					return false
				})
				return httptest.NewRequest("GET", "/index.php", nil), nil
			},
			wantCode: http.StatusGatewayTimeout,
		},
		{
			name: "client_abort_mid_response",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				headSent := make(chan struct{})
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					_ = writeFCGIRecord(c, 6, req.id, []byte("Content-Type: text/plain\r\n\r\npartial"))
					close(headSent)
					var b [1]byte
					_, _ = c.Read(b[:])
					return false
				})
				go func() {
					<-headSent
					time.Sleep(30 * time.Millisecond)
					cancel()
				}()
				return httptest.NewRequest("GET", "/index.php", nil).WithContext(ctx), cancel
			},
			wantCode: http.StatusOK,
		},
		{
			name: "request_body_too_large_413",
			setup: func(t *testing.T, srv *mockKeepaliveFCGI, cfg *config.FastCGIConfig) (*http.Request, context.CancelFunc) {
				srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
					return srv.defaultHandler(connID, reqSeq, req, c)
				})
				r := httptest.NewRequest("POST", "/index.php", strings.NewReader(strings.Repeat("A", 1024)))
				r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, 16)
				return r, nil
			},
			wantCode: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startMockKeepaliveFCGI(t, "tcp")
			s := &HTTPServer{}
			t.Cleanup(func() { closeFCGIPool(s) })
			addr := srv.pass

			cfg := config.FastCGIConfig{
				Pass:             srv.pass,
				DocumentRoot:     srv.root,
				Keepalive:        4,
				KeepaliveTimeout: "30s",
			}

			// Warm up one clean connection first (conn #1).
			recWarm := httptest.NewRecorder()
			s.serveFastCGI(recWarm, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if recWarm.Code != http.StatusOK || srv.accepted.Load() != 1 {
				t.Fatalf("warmup: code=%d accepted=%d", recWarm.Code, srv.accepted.Load())
			}

			// Trigger the failure case on the reused connection #1.
			req, cancel := tc.setup(t, srv, &cfg)
			if cancel != nil {
				defer cancel()
			}
			recBad := httptest.NewRecorder()
			s.serveFastCGI(recBad, req, cfg, nil, "127.0.0.1", nil)
			if recBad.Code != tc.wantCode {
				t.Fatalf("bad req: code=%d, want %d (body=%q)", recBad.Code, tc.wantCode, recBad.Body.String())
			}

			// Poisoned connection MUST NOT be in the pool and MUST be closed.
			if got := fcgiPoolFor(s).IdleCount("tcp", addr); got != 0 {
				t.Fatalf("poisoned conn leaked into pool: idle=%d, want 0", got)
			}
			srv.waitActiveConns(t, 0, 2*time.Second)

			// Subsequent clean request MUST dial a fresh connection (conn #2) and succeed.
			srv.setHandler(nil)
			cfg.Timeouts.ResponseHeader = ""
			recGood := httptest.NewRecorder()
			s.serveFastCGI(recGood, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if recGood.Code != http.StatusOK {
				t.Fatalf("follow-up req: code=%d body=%q, want 200", recGood.Code, recGood.Body.String())
			}
			if !strings.HasPrefix(recGood.Body.String(), "conn=2 ") {
				t.Fatalf("follow-up req reused poisoned conn: body=%q, want conn=2", recGood.Body.String())
			}
			if got := srv.accepted.Load(); got != 2 {
				t.Fatalf("accepted=%d, want 2 (fresh conn after poison)", got)
			}
		})
	}
}

func TestFastCGI_PoolKeepaliveTimeoutExpiry(t *testing.T) {
	initQuietFCGILog(t)

	srv := startMockKeepaliveFCGI(t, "tcp")
	s := &HTTPServer{}
	t.Cleanup(func() { closeFCGIPool(s) })

	cfg := config.FastCGIConfig{
		Pass:             srv.pass,
		DocumentRoot:     srv.root,
		Keepalive:        4,
		KeepaliveTimeout: "100ms",
	}

	// Request 1 puts conn #1 into the pool with a 100ms idle timeout.
	rec1 := httptest.NewRecorder()
	s.serveFastCGI(rec1, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
	if rec1.Code != http.StatusOK || srv.accepted.Load() != 1 {
		t.Fatalf("req1: code=%d accepted=%d", rec1.Code, srv.accepted.Load())
	}
	if got := fcgiPoolFor(s).IdleCount("tcp", srv.pass); got != 1 {
		t.Fatalf("idle count right after req1 = %d, want 1", got)
	}

	// Wait past keepalive_timeout: proactive reaper closes idle connection.
	srv.waitActiveConns(t, 0, 2*time.Second)
	if got := fcgiPoolFor(s).IdleCount("tcp", srv.pass); got != 0 {
		t.Fatalf("idle count after keepalive_timeout = %d, want 0", got)
	}

	// Request 2 dials a brand-new connection #2.
	rec2 := httptest.NewRecorder()
	s.serveFastCGI(rec2, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
	if rec2.Code != http.StatusOK || srv.accepted.Load() != 2 {
		t.Fatalf("req2 after expiry: code=%d accepted=%d, want 200 and accepted=2", rec2.Code, srv.accepted.Load())
	}
	if !strings.HasPrefix(rec2.Body.String(), "conn=2 req=2 ") {
		t.Fatalf("req2 body=%q, want conn=2 req=2", rec2.Body.String())
	}

	// Also verify lazy expiry inside Get() when caller passes a tighter idleTimeout.
	pool := newFCGIConnPool()
	defer pool.Close()
	c3, c4 := net.Pipe()
	defer c4.Close()
	pool.Put("tcp", srv.pass, c3, 2, 10*time.Second)
	time.Sleep(30 * time.Millisecond)
	fresh, reused, err := pool.Get(context.Background(), "tcp", srv.pass, time.Second, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("lazy expiry Get: %v", err)
	}
	defer fresh.Close()
	if reused {
		t.Fatalf("lazy expiry Get returned expired connection as reused=true")
	}
	// c3 should have been closed, so reading from its peer c4 returns EOF.
	_ = c4.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, rerr := c4.Read(one[:]); rerr == nil {
		t.Fatalf("expired idle conn c3 was not closed on lazy eviction")
	}
}

func TestFastCGI_ClosePoolNoLeaks(t *testing.T) {
	initQuietFCGILog(t)

	srv := startMockKeepaliveFCGI(t, "tcp")
	s := &HTTPServer{}

	cfg := config.FastCGIConfig{
		Pass:             srv.pass,
		DocumentRoot:     srv.root,
		Keepalive:        4,
		KeepaliveTimeout: "30s",
	}

	// Open 4 simultaneous connections so all 4 land in s's idle pool.
	release := make(chan struct{})
	var arrived atomic.Int32
	srv.setHandler(func(connID, reqSeq int64, req *mockFCGIReq, c net.Conn) bool {
		if arrived.Add(1) == 4 {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		return srv.defaultHandler(connID, reqSeq, req, c)
	})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			s.serveFastCGI(rec, httptest.NewRequest("GET", "/index.php", nil), cfg, nil, "127.0.0.1", nil)
			if rec.Code != http.StatusOK {
				t.Errorf("status=%d, want 200", rec.Code)
			}
		}()
	}
	wg.Wait()

	pool := fcgiPoolFor(s)
	if got := pool.IdleCount("tcp", srv.pass); got != 4 {
		t.Fatalf("idle count before close = %d, want 4", got)
	}
	srv.waitActiveConns(t, 4, 2*time.Second)

	beforeG := runtime.NumGoroutine()

	// Closing the server's pool closes all 4 idle FDs immediately (and is idempotent).
	closeFCGIPool(s)
	closeFCGIPool(s)

	if got := pool.IdleCount("tcp", srv.pass); got != 0 {
		t.Fatalf("idle count after closeFCGIPool = %d, want 0", got)
	}
	srv.waitActiveConns(t, 0, 2*time.Second)

	// Put into an already-closed pool must close the connection immediately (no FD leak).
	c1, c2 := net.Pipe()
	defer c2.Close()
	pool.Put("tcp", srv.pass, c1, 4, time.Minute)
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c2.Read(b[:]); err == nil {
		t.Fatalf("Put on closed pool did not close conn")
	}

	// Verify server entry was removed from fcgiServerPools (no memory leak across reloads).
	if _, loaded := fcgiServerPools.Load(s); loaded {
		t.Fatalf("closeFCGIPool did not remove *HTTPServer from fcgiServerPools")
	}

	// Goroutine count should not grow after closing.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutines grew after closeFCGIPool: before=%d after=%d", beforeG, afterG)
	}
}

func TestGoFast_SimpleClientKeepConnAndRequestIDReuse(t *testing.T) {
	srv := startMockKeepaliveFCGI(t, "tcp")

	rawConn, err := net.Dial("tcp", srv.pass)
	if err != nil {
		t.Fatal(err)
	}
	client := gofast.NewKeepConnClient(rawConn)
	if !client.KeepConn() {
		t.Fatalf("NewKeepConnClient: KeepConn()=false, want true")
	}

	// Reuse the exact same *gofast.SimpleClient for 10 sequential requests.
	for i := 1; i <= 10; i++ {
		req := gofast.NewRequest(httptest.NewRequest("GET", "/index.php", nil))
		req.Params["SCRIPT_FILENAME"] = filepath.Join(srv.root, "index.php")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("req %d Do: %v", i, err)
		}
		rec := httptest.NewRecorder()
		if err := resp.WriteTo(rec, io.Discard); err != nil {
			t.Fatalf("req %d WriteTo: %v", i, err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("req %d code=%d, want 200", i, rec.Code)
		}
		if !resp.CleanEnd() || !resp.GotRecord() || resp.ProtocolStatus() != 0 {
			t.Fatalf("req %d: CleanEnd=%v GotRecord=%v ProtocolStatus=%d", i, resp.CleanEnd(), resp.GotRecord(), resp.ProtocolStatus())
		}
		if !client.Reusable() {
			t.Fatalf("req %d: client.Reusable()=false, want true", i)
		}
	}
	if got := srv.accepted.Load(); got != 1 || srv.requests.Load() != 10 {
		t.Fatalf("accepted=%d requests=%d, want 1 and 10", got, srv.requests.Load())
	}

	// Detach relinquishes ownership so Close() does NOT close rawConn.
	if !client.Detach() {
		t.Fatalf("first Detach()=false, want true")
	}
	if client.Detach() {
		t.Fatalf("second Detach()=true, want false")
	}
	if client.Reusable() {
		t.Fatalf("Reusable() after Detach()=true, want false")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close after Detach: %v", err)
	}

	// Prove rawConn is STILL open by wrapping it in a second SimpleClient!
	client2 := gofast.NewClient(rawConn)
	if client2.KeepConn() {
		t.Fatalf("NewClient: KeepConn()=true, want false")
	}
	req := gofast.NewRequest(httptest.NewRequest("GET", "/index.php", nil))
	resp, err := client2.Do(req)
	if err != nil {
		t.Fatalf("client2 Do on detached conn: %v", err)
	}
	rec := httptest.NewRecorder()
	if err := resp.WriteTo(rec, io.Discard); err != nil {
		t.Fatalf("client2 WriteTo: %v", err)
	}
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "conn=1 req=11 ") {
		t.Fatalf("client2 response: code=%d body=%q", rec.Code, rec.Body.String())
	}
	// client2 had KeepConn=false, so Reusable/CleanEnd MUST be false and flags==0.
	if client2.Reusable() || resp.CleanEnd() {
		t.Fatalf("non-keepalive client reported Reusable=%v CleanEnd=%v", client2.Reusable(), resp.CleanEnd())
	}
	flags := srv.observedFlags()
	if flags[len(flags)-1] != 0 {
		t.Fatalf("non-keepalive client sent flags=%d, want 0", flags[len(flags)-1])
	}
	if err := client2.Close(); err != nil {
		t.Fatalf("client2 Close: %v", err)
	}
	if client2.Detach() {
		t.Fatalf("Detach after Close returned true, want false")
	}
	srv.waitActiveConns(t, 0, 2*time.Second)
}
