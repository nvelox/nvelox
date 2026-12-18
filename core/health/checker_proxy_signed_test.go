package health

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/proxy"
)

// SEC-NV-4: When SendProxyKey is configured on a send_proxy_v2 backend, active
// HTTP and gRPC health checks must send a signed PROXY v2 LOCAL header that
// passes proxy.Trust.StreamClient with signing keys (and replay window required),
// while an unsigned LOCAL header must be refused.
func TestSECNV4_HealthCheckSignedLocalProxyHeader(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef-hc-key")
	trust := proxy.NewTrust([]string{"127.0.0.0/8"}, [][]byte{key})
	trust.SetReplayWindow(true)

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
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				hdr, herr := proxy.ReadStreamHeader(conn)
				_, reason, _ := trust.StreamClient(hdr, herr, proxy.ReceiverEnds(conn.LocalAddr(), conn.RemoteAddr()))
				if reason != "" {
					return
				}
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				code := http.StatusOK
				if req.URL.Path != "/health" {
					code = http.StatusNotFound
				}
				fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
			}(c)
		}
	}()

	addr := ln.Addr().String()
	cfg := config.HealthCheckConfig{Active: config.ActiveHealthCheck{Type: "http", Path: "/health"}}

	// 1. Unsigned LOCAL health check (SendProxyKey empty) must be rejected by keyed receiver.
	unsignedChecker := NewChecker(cfg, &config.Backend{
		Name:        "be-unsigned",
		Servers:     []string{addr},
		SendProxyV2: true,
	})
	defer unsignedChecker.Stop()
	if unsignedChecker.checkHTTP(addr, time.Second) {
		t.Fatal("unsigned LOCAL health check was accepted by HMAC-keyed receiver")
	}

	// 2. Signed LOCAL health check with wrong key must be rejected.
	wrongKeyChecker := NewChecker(cfg, &config.Backend{
		Name:         "be-wrong-key",
		Servers:      []string{addr},
		SendProxyV2:  true,
		SendProxyKey: []byte("wrong-key-0123456789abcdef0123456789abc"),
	})
	defer wrongKeyChecker.Stop()
	if wrongKeyChecker.checkHTTP(addr, time.Second) {
		t.Fatal("wrong-key LOCAL health check was accepted by HMAC-keyed receiver")
	}

	// 3. Signed LOCAL health check with matching key must succeed.
	signedChecker := NewChecker(cfg, &config.Backend{
		Name:         "be-signed",
		Servers:      []string{addr},
		SendProxyV2:  true,
		SendProxyKey: key,
	})
	defer signedChecker.Stop()
	if !signedChecker.checkHTTP(addr, time.Second) {
		t.Fatal("signed LOCAL health check failed against HMAC-keyed receiver")
	}

	// 4. gRPC health check with SendProxyKey also signs LOCAL header.
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer grpcLn.Close()

	// Serve h2c behind a PROXY v2 verifying listener.
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	grpcSrv := &http.Server{
		Protocols: p,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Protobuf HealthCheckResponse{status: SERVING(1)} => 0x08 0x01
			payload := []byte{0x08, 0x01}
			frame := make([]byte, 5+len(payload))
			binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
			copy(frame[5:], payload)
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "0")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(frame)
		}),
	}
	verifyingLn := &signedProxyListener{Listener: grpcLn, trust: trust}
	go grpcSrv.Serve(verifyingLn)
	defer grpcSrv.Close()

	grpcCfg := config.HealthCheckConfig{Active: config.ActiveHealthCheck{Type: "grpc"}}
	grpcUnsigned := NewChecker(grpcCfg, &config.Backend{
		Name:        "grpc-unsigned",
		Servers:     []string{grpcLn.Addr().String()},
		SendProxyV2: true,
	})
	defer grpcUnsigned.Stop()
	if grpcUnsigned.checkGRPC(grpcLn.Addr().String(), time.Second) {
		t.Fatal("unsigned LOCAL gRPC health check was accepted by HMAC-keyed receiver")
	}

	grpcSigned := NewChecker(grpcCfg, &config.Backend{
		Name:         "grpc-signed",
		Servers:      []string{grpcLn.Addr().String()},
		SendProxyV2:  true,
		SendProxyKey: key,
	})
	defer grpcSigned.Stop()
	if !grpcSigned.checkGRPC(grpcLn.Addr().String(), time.Second) {
		t.Fatal("signed LOCAL gRPC health check failed against HMAC-keyed receiver")
	}
}

type signedProxyListener struct {
	net.Listener
	trust *proxy.Trust
}

func (l *signedProxyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr, herr := proxy.ReadStreamHeader(c)
		c.SetReadDeadline(time.Time{})
		_, reason, _ := l.trust.StreamClient(hdr, herr, proxy.ReceiverEnds(c.LocalAddr(), c.RemoteAddr()))
		if reason != "" {
			c.Close()
			continue
		}
		return c, nil
	}
}
