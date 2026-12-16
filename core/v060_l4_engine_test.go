package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/lb"
	"nvelox/proxy"
)

// issueServerCertFile issues a server certificate signed by p for the given DNS
// names and writes PEM files into p.dir.
func (p *stPKI) issueServerCertFile(t *testing.T, tag string, dns []string) (certPath, keyPath string, cert tls.Certificate) {
	t.Helper()
	certPEM, keyPEM := p.issue(t, dns[0], x509.ExtKeyUsageServerAuth, dns, []net.IP{net.IPv4(127, 0, 0, 1)})
	certPath = filepath.Join(p.dir, tag+"-srv.pem")
	keyPath = filepath.Join(p.dir, tag+"-srv.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, c
}

// issueClientCertFile issues a client certificate signed by p and writes PEM
// files into p.dir.
func (p *stPKI) issueClientCertFile(t *testing.T, cn string) (certPath, keyPath string) {
	t.Helper()
	certPEM, keyPEM := p.issue(t, cn, x509.ExtKeyUsageClientAuth, nil, nil)
	certPath = filepath.Join(p.dir, cn+"-cli.pem")
	keyPath = filepath.Join(p.dir, cn+"-cli.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// stTaggedTCPBackend replies with "tag:<line>" for every line/chunk received
// and counts accepted connections.
func stTaggedTCPBackend(t *testing.T, tag string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = conn.Write(append([]byte(tag+":"), buf[:n]...))
			}(c)
		}
	}()
	return ln.Addr().String(), &hits
}

// stTaggedTLSBackend listens on TCP and terminates TLS with tlsCfg, echoing
// "tag:<payload>" and recording the observed SNI and client cert CN.
type tlsBackendStats struct {
	hits      atomic.Int64
	mu        sync.Mutex
	lastSNI   string
	lastCliCN string
}

func (s *tlsBackendStats) snapshot() (hits int64, sni, cliCN string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits.Load(), s.lastSNI, s.lastCliCN
}

func stTaggedTLSBackend(t *testing.T, tlsCfg *tls.Config, tag string) (string, *tlsBackendStats) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	st := &tlsBackendStats{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				tc.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				cs := tc.ConnectionState()
				cliCN := ""
				if len(cs.PeerCertificates) > 0 {
					cliCN = cs.PeerCertificates[0].Subject.CommonName
				}
				st.mu.Lock()
				st.lastSNI = cs.ServerName
				st.lastCliCN = cliCN
				st.mu.Unlock()
				st.hits.Add(1)

				buf := make([]byte, 4096)
				n, err := tc.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = tc.Write(append([]byte(tag+":"), buf[:n]...))
			}(c)
		}
	}()
	return ln.Addr().String(), st
}

// chunkedWriteConn splits every Write into small chunks with a tiny pause to
// exercise TCP fragmentation during ClientHello inspection.
type chunkedWriteConn struct {
	net.Conn
	chunk int
	delay time.Duration
}

func (c *chunkedWriteConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := c.chunk
		if n > len(p) {
			n = len(p)
		}
		w, err := c.Conn.Write(p[:n])
		total += w
		if err != nil {
			return total, err
		}
		p = p[w:]
		if len(p) > 0 && c.delay > 0 {
			time.Sleep(c.delay)
		}
	}
	return total, nil
}

// bufReaderConn serves buffered bytes from r before delegating to the
// underlying net.Conn. Used by test backends that read a PROXY v2 header
// before running tls.Server over the same connection.
type bufReaderConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufReaderConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// -----------------------------------------------------------------------------
// M1: Weighted SWRR, P2C, Consistent-Hash (L4), Backup, DNS Inheritance, Reload
// -----------------------------------------------------------------------------

func TestV060_M1_WeightedBackupP2C_SlowStart_Reconcile(t *testing.T) {
	cfg := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:    "app",
			Balance: "roundrobin",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 3},
				{Address: "10.0.0.2:8080", Weight: 1},
				{Address: "10.0.0.9:8080", Weight: 1, Backup: true},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.9:8080"},
		}},
	}
	e := NewEngine(cfg)
	e.initBackends()
	e.publishBackends()

	bal := e.Balancers["app"]
	counts := map[string]int{}
	for i := 0; i < 40; i++ {
		s, err := bal.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		counts[s]++
	}
	if counts["10.0.0.1:8080"] != 30 || counts["10.0.0.2:8080"] != 10 || counts["10.0.0.9:8080"] != 0 {
		t.Fatalf("SWRR counts = %v, want 30/10/0 (backup unused while primaries healthy)", counts)
	}

	// Mark both primaries down -> backup takes over.
	bal.UpdateStatus("10.0.0.1:8080", false)
	bal.UpdateStatus("10.0.0.2:8080", false)
	for i := 0; i < 5; i++ {
		s, err := bal.Next()
		if err != nil || s != "10.0.0.9:8080" {
			t.Fatalf("backup failover: got (%q, %v), want 10.0.0.9:8080", s, err)
		}
	}
	bal.UpdateStatus("10.0.0.1:8080", true)
	bal.UpdateStatus("10.0.0.2:8080", true)

	// Reconcile weight change ONLY (same server addresses) -> preserves balancer
	// instance and updates ServerSpecs to 1:3 ratio!
	nextWeights := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:    "app",
			Balance: "roundrobin",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 1},
				{Address: "10.0.0.2:8080", Weight: 3},
				{Address: "10.0.0.9:8080", Weight: 1, Backup: true},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.9:8080"},
		}},
	}
	_, _, updated := e.reconcileBackends(nextWeights)
	if updated != 1 {
		t.Fatalf("weight change reconcile: updated=%d, want 1", updated)
	}
	if e.Balancers["app"] != bal {
		t.Fatal("weight-only reload rebuilt balancer instead of calling UpdateServerSpecs")
	}
	counts = map[string]int{}
	for i := 0; i < 40; i++ {
		s, _ := bal.Next()
		counts[s]++
	}
	if counts["10.0.0.1:8080"] != 10 || counts["10.0.0.2:8080"] != 30 {
		t.Fatalf("after weight reload counts = %v, want 10/30", counts)
	}

	// Reconcile slow_start ONLY -> preserves balancer instance and applies SetSlowStart!
	nextSlow := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:      "app",
			Balance:   "roundrobin",
			SlowStart: "2s",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 1},
				{Address: "10.0.0.2:8080", Weight: 3},
				{Address: "10.0.0.9:8080", Weight: 1, Backup: true},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.9:8080"},
		}},
	}
	_, _, updated = e.reconcileBackends(nextSlow)
	if updated != 1 {
		t.Fatalf("slow_start change reconcile: updated=%d, want 1", updated)
	}
	if e.Balancers["app"] != bal {
		t.Fatal("slow_start-only reload rebuilt balancer instead of calling SetSlowStart")
	}

	// Reconcile balance -> p2c -> rebuilds balancer to *lb.P2C.
	nextP2C := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:    "app",
			Balance: "p2c",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 1},
				{Address: "10.0.0.2:8080", Weight: 1},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080"},
		}},
	}
	_, _, updated = e.reconcileBackends(nextP2C)
	if updated != 1 {
		t.Fatalf("p2c reconcile: updated=%d, want 1", updated)
	}
	p2cBal, ok := e.Balancers["app"].(*lb.P2C)
	if !ok {
		t.Fatalf("expected *lb.P2C, got %T", e.Balancers["app"])
	}
	// Saturate server 1 with in-flight connections; P2C should pick server 2.
	for i := 0; i < 20; i++ {
		p2cBal.OnConnect("10.0.0.1:8080")
	}
	if picked, err := p2cBal.Next(); err != nil || picked != "10.0.0.2:8080" {
		t.Fatalf("P2C picked %q (err=%v), want less-loaded 10.0.0.2:8080", picked, err)
	}

	// Reconcile balance -> consistent_hash + hash_key / protocol diff detection.
	nextCH := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:     "app",
			Balance:  "consistent_hash",
			HashKey:  "client_ip",
			Protocol: "h2c",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 2},
				{Address: "10.0.0.2:8080", Weight: 1},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080"},
		}},
	}
	_, _, updated = e.reconcileBackends(nextCH)
	if updated != 1 {
		t.Fatalf("consistent_hash reconcile: updated=%d, want 1", updated)
	}
	chBal, ok := e.Balancers["app"].(*lb.ConsistentHash)
	if !ok {
		t.Fatalf("expected *lb.ConsistentHash, got %T", e.Balancers["app"])
	}
	// Updating only hash_key and protocol must preserve balancer and report updated=1.
	nextCHKey := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:     "app",
			Balance:  "consistent_hash",
			HashKey:  "uri",
			Protocol: "grpc",
			ServerEntries: []config.ServerEntry{
				{Address: "10.0.0.1:8080", Weight: 2},
				{Address: "10.0.0.2:8080", Weight: 1},
			},
			Servers: []string{"10.0.0.1:8080", "10.0.0.2:8080"},
		}},
	}
	_, _, updated = e.reconcileBackends(nextCHKey)
	if updated != 1 {
		t.Fatalf("hash_key/protocol reconcile: updated=%d, want 1", updated)
	}
	if e.Balancers["app"] != chBal {
		t.Fatal("hash_key/protocol change unnecessarily rebuilt ConsistentHash balancer")
	}
}

func TestV060_M1_DNSResolverInheritsWeightAndBackup(t *testing.T) {
	cfg := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:            "dnsbe",
			Balance:         "roundrobin",
			ResolveInterval: "50ms",
			AllowPrivateIPs: true,
			ServerEntries: []config.ServerEntry{
				{Address: "localhost:19001", Weight: 5, Backup: false},
				{Address: "127.0.0.1:19002", Weight: 2, Backup: true},
			},
			Servers: []string{"localhost:19001", "127.0.0.1:19002"},
		}},
	}
	e := NewEngine(cfg)
	e.initBackends()
	t.Cleanup(func() {
		for _, r := range e.DNSResolvers {
			r.Stop()
		}
	})

	sb, ok := e.Balancers["dnsbe"].(lb.SpecBalancer)
	if !ok {
		t.Fatalf("expected SpecBalancer, got %T", e.Balancers["dnsbe"])
	}
	waitFor(t, "DNS resolver updates balancer with inherited weights and backup flags", func() bool {
		specs := sb.ServerSpecs()
		foundPrimary := false
		foundBackup := false
		for _, sp := range specs {
			if (sp.Address == "127.0.0.1:19001" || sp.Address == "[::1]:19001") && sp.Weight == 5 && !sp.Backup {
				foundPrimary = true
			}
			if sp.Address == "127.0.0.1:19002" && sp.Weight == 2 && sp.Backup {
				foundBackup = true
			}
		}
		return foundPrimary && foundBackup
	})
}

func TestV060_M1_L4ConsistentHashSelection(t *testing.T) {
	// Test TCP (fast + fallback) and UDP (fast + fallback) with consistent_hash.
	b1, _ := stTaggedTCPBackend(t, "b1")
	b2, _ := stTaggedTCPBackend(t, "b2")
	b3, _ := stTaggedTCPBackend(t, "b3")

	for _, fastOff := range []bool{false, true} {
		name := "fast"
		if fastOff {
			name = "fallback"
		}
		t.Run("tcp_"+name, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			addr := stFreeTCPAddr(t)
			e := stStart(t, &config.Config{
				Listeners: []config.Listener{{
					Name: "ch-tcp", Bind: addr, Protocol: "tcp", Backend: "ch",
				}},
				Backends: []config.Backend{{
					Name:    "ch",
					Balance: "consistent_hash",
					HashKey: "client_ip",
					Servers: []string{b1, b2, b3},
				}},
			}, nil)
			_ = e
			waitTCP(t, addr)

			// Same client IP (127.0.0.1) across 10 independent TCP connections must
			// always hash to the exact same backend!
			var first string
			for i := 0; i < 10; i++ {
				c, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write([]byte("ping"))
				buf := make([]byte, 64)
				n, err := c.Read(buf)
				c.Close()
				if err != nil {
					t.Fatalf("conn %d read: %v", i, err)
				}
				got := string(buf[:n])
				if first == "" {
					first = got
				} else if got != first {
					t.Fatalf("consistent_hash TCP mismatch on conn %d: got %q, want %q", i, got, first)
				}
			}
		})
	}

	// UDP consistent_hash across both UDP engines (fast + fallback).
	u1, _ := stUDPBackend(t, func(b []byte) []byte { return append([]byte("u1:"), b...) })
	u2, _ := stUDPBackend(t, func(b []byte) []byte { return append([]byte("u2:"), b...) })
	u3, _ := stUDPBackend(t, func(b []byte) []byte { return append([]byte("u3:"), b...) })

	stUDPEngines(t, func(t *testing.T) {
		addr := stFreeUDPAddr(t)
		stStart(t, &config.Config{
			Listeners: []config.Listener{{
				Name: "ch-udp", Bind: addr, Protocol: "udp", Backend: "chu",
			}},
			Backends: []config.Backend{{
				Name:    "chu",
				Balance: "consistent_hash",
				HashKey: "client_ip",
				Servers: []string{u1, u2, u3},
			}},
		}, nil)

		var first string
		for i := 0; i < 8; i++ {
			reply, err := stUDPExchange("127.0.0.1", addr, []byte("hello"), 2*time.Second)
			if err != nil {
				t.Fatalf("udp %d: %v", i, err)
			}
			got := string(reply)
			if first == "" {
				first = got
			} else if got != first {
				t.Fatalf("consistent_hash UDP mismatch on %d: got %q, want %q", i, got, first)
			}
		}
	})
}

// -----------------------------------------------------------------------------
// M2: L4 SNI Passthrough (Fast Path + Fallback, Fragmented, PROXY v2, SIGHUP)
// -----------------------------------------------------------------------------

func TestV060_M2_SNIPassthrough_FastAndFallback(t *testing.T) {
	pki := newSTPKI(t, "sni-pass")
	_, _, certA := pki.issueServerCertFile(t, "a", []string{"a.example.test"})
	_, _, certB := pki.issueServerCertFile(t, "b", []string{"sub.b.example.test", "b.example.test"})
	_, _, certFB := pki.issueServerCertFile(t, "fb", []string{"fallback.example.test"})

	addrA, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{certA}}, "beA")
	addrB, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{certB}}, "beB")
	addrFB, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{certFB}}, "beFB")

	dialSNI := func(t *testing.T, addr, serverName string, fragmented bool) (string, error) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return "", err
		}
		defer raw.Close()
		var c net.Conn = raw
		if fragmented {
			// 3-byte writes split the 5-byte TLS record header AND ClientHello across multiple TCP segments.
			c = &chunkedWriteConn{Conn: raw, chunk: 3, delay: 2 * time.Millisecond}
		}
		tc := tls.Client(c, &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: serverName,
		})
		tc.SetDeadline(time.Now().Add(4 * time.Second))
		if err := tc.Handshake(); err != nil {
			return "", err
		}
		if _, err := tc.Write([]byte("hi")); err != nil {
			return "", err
		}
		buf := make([]byte, 64)
		n, err := tc.Read(buf)
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}

	for _, fastOff := range []bool{false, true} {
		mode := "fast"
		if fastOff {
			mode = "fallback"
		}
		t.Run(mode, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			lines := stAccessLog(t)
			withFallback := stFreeTCPAddr(t)
			strictAddr := stFreeTCPAddr(t)

			e := stStart(t, &config.Config{
				Listeners: []config.Listener{
					{
						Name:     "sni-fb",
						Bind:     withFallback,
						Protocol: "tcp",
						Backend:  "fb",
						Timeouts: config.TimeoutConfig{ReadHeader: "3s"},
						SNIRoutes: []config.SNIRoute{
							{ServerName: "a.example.test", Backend: "beA"},
							{ServerName: "*.b.example.test", Backend: "beB"},
						},
					},
					{
						Name:     "sni-strict",
						Bind:     strictAddr,
						Protocol: "tcp",
						Timeouts: config.TimeoutConfig{ReadHeader: "3s"},
						SNIRoutes: []config.SNIRoute{
							{ServerName: "a.example.test", Backend: "beA"},
						},
					},
				},
				Backends: []config.Backend{
					{Name: "beA", Servers: []string{addrA}},
					{Name: "beB", Servers: []string{addrB}},
					{Name: "fb", Servers: []string{addrFB}},
				},
			}, nil)

			if runtime.GOOS == "linux" && !fastOff && len(e.l4Fast) != 2 {
				t.Fatalf("expected 2 l4Fast listeners on Linux, got %d", len(e.l4Fast))
			}

			// Exact match
			if got, err := dialSNI(t, withFallback, "a.example.test", false); err != nil || got != "beA:hi" {
				t.Fatalf("exact SNI: got (%q, %v), want beA:hi", got, err)
			}
			// Wildcard match
			if got, err := dialSNI(t, withFallback, "sub.b.example.test", false); err != nil || got != "beB:hi" {
				t.Fatalf("wildcard SNI: got (%q, %v), want beB:hi", got, err)
			}
			// Fallback match for unmatched SNI
			if got, err := dialSNI(t, withFallback, "fallback.example.test", false); err != nil || got != "beFB:hi" {
				t.Fatalf("fallback SNI: got (%q, %v), want beFB:hi", got, err)
			}
			// Fragmented ClientHello across multiple tiny TCP writes
			if got, err := dialSNI(t, withFallback, "a.example.test", true); err != nil || got != "beA:hi" {
				t.Fatalf("fragmented ClientHello: got (%q, %v), want beA:hi", got, err)
			}
			if got, err := dialSNI(t, withFallback, "sub.b.example.test", true); err != nil || got != "beB:hi" {
				t.Fatalf("fragmented wildcard ClientHello: got (%q, %v), want beB:hi", got, err)
			}

			// Strict listener (no default fallback): unmatched SNI must be closed
			// and logged with no_route.
			if got, err := dialSNI(t, strictAddr, "fallback.example.test", false); err == nil {
				t.Fatalf("unmatched SNI on strict listener unexpectedly succeeded: %q", got)
			}
			waitFor(t, "no_route access log for unmatched SNI", func() bool {
				return strings.Contains(strings.Join(lines(), "\n"), " no_route ")
			})
		})
	}
}

func TestV060_M2_SNIPassthrough_AcceptProxyFrom(t *testing.T) {
	pki := newSTPKI(t, "sni-relay")
	_, _, certA := pki.issueServerCertFile(t, "a", []string{"a.example.test"})
	addrA, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{certA}}, "beA")

	for _, fastOff := range []bool{false, true} {
		mode := "fast"
		if fastOff {
			mode = "fallback"
		}
		t.Run(mode, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			addr := stFreeTCPAddr(t)
			stStart(t, &config.Config{
				Listeners: []config.Listener{{
					Name:            "sni-proxy",
					Bind:            addr,
					Protocol:        "tcp",
					AcceptProxyFrom: []string{"127.0.0.1/32"},
					IPDenylist:      []string{"203.0.113.99/32"},
					SNIRoutes:       []config.SNIRoute{{ServerName: "a.example.test", Backend: "beA"}},
				}},
				Backends: []config.Backend{{Name: "beA", Servers: []string{addrA}}},
			}, nil)
			waitTCP(t, addr)

			// Allowed relayed client: PROXY v2 header followed by TLS ClientHello.
			raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			stTCPProxyHeader(t, raw, "198.51.100.42:54321")
			tc := tls.Client(raw, &tls.Config{RootCAs: pki.caPool, ServerName: "a.example.test"})
			tc.SetDeadline(time.Now().Add(3 * time.Second))
			if err := tc.Handshake(); err != nil {
				t.Fatalf("relayed SNI handshake failed: %v", err)
			}
			_, _ = tc.Write([]byte("ok"))
			buf := make([]byte, 32)
			n, err := tc.Read(buf)
			if err != nil || string(buf[:n]) != "beA:ok" {
				t.Fatalf("relayed SNI got (%q, %v), want beA:ok", buf[:n], err)
			}

			// Denylisted real client IP behind trusted relay must be rejected before SNI routing.
			raw2, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw2.Close()
			stTCPProxyHeader(t, raw2, "203.0.113.99:12345")
			tc2 := tls.Client(raw2, &tls.Config{RootCAs: pki.caPool, ServerName: "a.example.test"})
			tc2.SetDeadline(time.Now().Add(2 * time.Second))
			if err := tc2.Handshake(); err == nil {
				t.Fatal("denylisted relayed client unexpectedly completed TLS handshake")
			}
		})
	}
}

func TestV060_M2_SNIPassthrough_SendProxyV2_WireOrder(t *testing.T) {
	pki := newSTPKI(t, "sni-ppv2")
	_, _, certA := pki.issueServerCertFile(t, "a", []string{"a.example.test"})

	// Backend verifies PROXY v2 arrives STRICTLY BEFORE the 0x16 TLS ClientHello byte!
	startProxyTLSBackend := func(t *testing.T) (string, *atomic.Bool) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		verified := &atomic.Bool{}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(raw net.Conn) {
					defer raw.Close()
					raw.SetDeadline(time.Now().Add(5 * time.Second))
					br := bufio.NewReader(raw)
					hdr, err := proxyproto.Read(br)
					if err != nil || hdr == nil || hdr.Version != 2 {
						return
					}
					firstByte, err := br.Peek(1)
					if err != nil || firstByte[0] != 0x16 {
						return
					}
					tc := tls.Server(&bufReaderConn{Conn: raw, r: br}, &tls.Config{Certificates: []tls.Certificate{certA}})
					if err := tc.Handshake(); err != nil {
						return
					}
					if tc.ConnectionState().ServerName != "a.example.test" {
						return
					}
					verified.Store(true)
					buf := make([]byte, 64)
					n, err := tc.Read(buf)
					if err != nil || n == 0 {
						return
					}
					_, _ = tc.Write(append([]byte("ppv2-sni:"), buf[:n]...))
				}(c)
			}
		}()
		return ln.Addr().String(), verified
	}

	for _, fastOff := range []bool{false, true} {
		mode := "fast"
		if fastOff {
			mode = "fallback"
		}
		t.Run(mode, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			beAddr, verified := startProxyTLSBackend(t)
			addr := stFreeTCPAddr(t)
			stStart(t, &config.Config{
				Listeners: []config.Listener{{
					Name:      "sni-pp",
					Bind:      addr,
					Protocol:  "tcp",
					SNIRoutes: []config.SNIRoute{{ServerName: "a.example.test", Backend: "beA"}},
				}},
				Backends: []config.Backend{{
					Name:        "beA",
					Servers:     []string{beAddr},
					SendProxyV2: true,
				}},
			}, nil)
			waitTCP(t, addr)

			tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
				&tls.Config{RootCAs: pki.caPool, ServerName: "a.example.test"})
			if err != nil {
				t.Fatalf("tls.Dial: %v", err)
			}
			defer tc.Close()
			tc.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = tc.Write([]byte("ping"))
			buf := make([]byte, 64)
			n, err := tc.Read(buf)
			if err != nil || string(buf[:n]) != "ppv2-sni:ping" {
				t.Fatalf("got (%q, %v), want ppv2-sni:ping", buf[:n], err)
			}
			if !verified.Load() {
				t.Fatal("backend did not verify PROXY v2 header strictly preceding TLS ClientHello")
			}
		})
	}
}

func TestV060_M2_SNIPassthrough_LiveSIGHUPUpdate(t *testing.T) {
	pki := newSTPKI(t, "sni-reload")
	_, _, cert := pki.issueServerCertFile(t, "shared", []string{"a.example.test", "c.example.test"})
	addrA, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{cert}}, "beA")
	addrB, _ := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{cert}}, "beB")

	for _, fastOff := range []bool{false, true} {
		mode := "fast"
		if fastOff {
			mode = "fallback"
		}
		t.Run(mode, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			addr := stFreeTCPAddr(t)
			e := stStart(t, &config.Config{
				Listeners: []config.Listener{{
					Name:      "sni-rel",
					Bind:      addr,
					Protocol:  "tcp",
					SNIRoutes: []config.SNIRoute{{ServerName: "a.example.test", Backend: "beA"}},
				}},
				Backends: []config.Backend{
					{Name: "beA", Servers: []string{addrA}},
					{Name: "beB", Servers: []string{addrB}},
				},
			}, nil)
			waitTCP(t, addr)

			call := func(sniName string) string {
				t.Helper()
				tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
					&tls.Config{RootCAs: pki.caPool, ServerName: sniName})
				if err != nil {
					t.Fatalf("dial %s: %v", sniName, err)
				}
				defer tc.Close()
				tc.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = tc.Write([]byte("go"))
				buf := make([]byte, 32)
				n, err := tc.Read(buf)
				if err != nil {
					t.Fatalf("read %s: %v", sniName, err)
				}
				return string(buf[:n])
			}

			if got := call("a.example.test"); got != "beA:go" {
				t.Fatalf("before reload: got %q, want beA:go", got)
			}

			// Reload: reroute a.example.test -> beB and add c.example.test -> beA.
			err := e.Reload(&config.Config{
				Version: "2",
				Listeners: []config.Listener{{
					Name:     "sni-rel",
					Bind:     addr,
					Protocol: "tcp",
					SNIRoutes: []config.SNIRoute{
						{ServerName: "a.example.test", Backend: "beB"},
						{ServerName: "c.example.test", Backend: "beA"},
					},
				}},
				Backends: []config.Backend{
					{Name: "beA", Servers: []string{addrA}},
					{Name: "beB", Servers: []string{addrB}},
				},
			})
			if err != nil {
				t.Fatalf("Reload: %v", err)
			}

			if got := call("a.example.test"); got != "beB:go" {
				t.Fatalf("after reload a.example.test: got %q, want beB:go", got)
			}
			if got := call("c.example.test"); got != "beA:go" {
				t.Fatalf("after reload c.example.test: got %q, want beA:go", got)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// M2: L4 TCP Upstream backend_tls (Plain->TLS, TLS->$sni, PROXY v2, Rotation)
// -----------------------------------------------------------------------------

func TestV060_M2_L4BackendTLS_PlainClientToMTLSBackend(t *testing.T) {
	pki := newSTPKI(t, "l4-mtls")
	_, _, srvCert := pki.issueServerCertFile(t, "up", []string{"upstream.test"})
	cliCertPath, cliKeyPath := pki.issueClientCertFile(t, "nvelox-l4-client")

	beAddr, stats := stTaggedTLSBackend(t, &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}, "mtls")

	for _, fastOff := range []bool{false, true} {
		mode := "fast"
		if fastOff {
			mode = "fallback"
		}
		t.Run(mode, func(t *testing.T) {
			old := l4FastOff.Swap(fastOff)
			t.Cleanup(func() { l4FastOff.Store(old) })

			addr := stFreeTCPAddr(t)
			stStart(t, &config.Config{
				Listeners: []config.Listener{{
					Name: "tcp-up-tls", Bind: addr, Protocol: "tcp", Backend: "up",
				}},
				Backends: []config.Backend{{
					Name:    "up",
					Servers: []string{beAddr},
					BackendTLS: config.BackendTLSConfig{
						Enabled:    true,
						CACert:     pki.caPath,
						ClientCert: cliCertPath,
						ClientKey:  cliKeyPath,
						ServerName: "upstream.test",
					},
				}},
			}, nil)
			waitTCP(t, addr)

			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Write([]byte("secret")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != "mtls:secret" {
				t.Fatalf("got (%q, %v), want mtls:secret", buf[:n], err)
			}
			_, gotSNI, gotCN := stats.snapshot()
			if gotSNI != "upstream.test" || gotCN != "nvelox-l4-client" {
				t.Fatalf("upstream saw SNI=%q CN=%q, want upstream.test / nvelox-l4-client", gotSNI, gotCN)
			}
		})
	}
}

func TestV060_M2_L4BackendTLS_TLSTerminatingForwardSNI(t *testing.T) {
	frontPKI := newSTPKI(t, "front")
	frontCert, frontKey, _ := frontPKI.issueServerCertFile(t, "front", []string{"alpha.test", "beta.test"})

	backPKI := newSTPKI(t, "back")
	_, _, backCert := backPKI.issueServerCertFile(t, "back", []string{"alpha.test", "beta.test"})
	beAddr, stats := stTaggedTLSBackend(t, &tls.Config{Certificates: []tls.Certificate{backCert}}, "up")

	addr := stFreeTCPAddr(t)
	stStart(t, &config.Config{
		Listeners: []config.Listener{{
			Name:     "tls-reencrypt",
			Bind:     addr,
			Protocol: "tcp",
			Backend:  "up",
			TLS:      config.TLSConfig{Cert: frontCert, Key: frontKey},
		}},
		Backends: []config.Backend{{
			Name:    "up",
			Servers: []string{beAddr},
			BackendTLS: config.BackendTLSConfig{
				Enabled:    true,
				CACert:     backPKI.caPath,
				ServerName: "$sni",
			},
		}},
	}, nil)
	waitTCP(t, addr)

	for _, name := range []string{"alpha.test", "beta.test"} {
		tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
			&tls.Config{RootCAs: frontPKI.caPool, ServerName: name})
		if err != nil {
			t.Fatalf("dial %s: %v", name, err)
		}
		tc.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = tc.Write([]byte(name))
		buf := make([]byte, 64)
		n, err := tc.Read(buf)
		tc.Close()
		if err != nil || string(buf[:n]) != "up:"+name {
			t.Fatalf("SNI %s: got (%q, %v), want up:%s", name, buf[:n], err, name)
		}
		_, gotSNI, _ := stats.snapshot()
		if gotSNI != name {
			t.Fatalf("upstream received SNI %q, want forwarded %q", gotSNI, name)
		}
	}

	// Empty client SNI with server_name: "$sni" and insecure=false MUST fail closed!
	hitsBefore, _, _ := stats.snapshot()
	tcNoSNI, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true}) // no ServerName -> empty client SNI
	if err == nil {
		tcNoSNI.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = tcNoSNI.Write([]byte("nope"))
		buf := make([]byte, 16)
		if n, rerr := tcNoSNI.Read(buf); rerr == nil && n > 0 {
			tcNoSNI.Close()
			t.Fatalf("empty client SNI with $sni unexpectedly relayed: %q", buf[:n])
		}
		tcNoSNI.Close()
	}
	hitsAfter, _, _ := stats.snapshot()
	if hitsAfter != hitsBefore {
		t.Fatalf("empty client SNI reached upstream TLS backend (%d -> %d)", hitsBefore, hitsAfter)
	}
}

func TestV060_M2_L4BackendTLS_SendProxyV2_WireOrder(t *testing.T) {
	frontPKI := newSTPKI(t, "front-pp")
	backPKI := newSTPKI(t, "back-pp")
	_, _, backCert := backPKI.issueServerCertFile(t, "back", []string{"upstream.test"})
	keyBytes := []byte("0123456789abcdef0123456789abcdef-proxy-sign-key")

	// Upstream accepts raw TCP, reads & verifies signed PROXY v2 header FIRST in
	// plaintext, verifies next byte is TLS ClientHello 0x16, then upgrades to TLS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var verified atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(raw)
				hdr, err := proxyproto.Read(br)
				if err != nil || hdr == nil || hdr.Version != 2 {
					return
				}
				if _, _, err := proxy.VerifyFrom(hdr, [][]byte{keyBytes}, nil, time.Now(), proxy.RelayEnds(raw.RemoteAddr(), raw.LocalAddr())); err != nil {
					return
				}
				first, err := br.Peek(1)
				if err != nil || first[0] != 0x16 {
					return
				}
				tc := tls.Server(&bufReaderConn{Conn: raw, r: br}, &tls.Config{Certificates: []tls.Certificate{backCert}})
				if err := tc.Handshake(); err != nil {
					return
				}
				verified.Add(1)
				buf := make([]byte, 64)
				n, err := tc.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = tc.Write(append([]byte("ppv2-tls:"), buf[:n]...))
			}(c)
		}
	}()

	plainAddr := stFreeTCPAddr(t)
	tlsAddr := stFreeTCPAddr(t)
	stStart(t, &config.Config{
		Listeners: []config.Listener{
			{Name: "plain-in", Bind: plainAddr, Protocol: "tcp", Backend: "up"},
			{Name: "tls-in", Bind: tlsAddr, Protocol: "tcp", Backend: "up",
				TLS: config.TLSConfig{Cert: frontPKI.srvCert, Key: frontPKI.srvKey}},
		},
		Backends: []config.Backend{{
			Name:         "up",
			Servers:      []string{ln.Addr().String()},
			SendProxyV2:  true,
			SendProxyKey: keyBytes,
			BackendTLS: config.BackendTLSConfig{
				Enabled:    true,
				CACert:     backPKI.caPath,
				ServerName: "upstream.test",
			},
		}},
	}, nil)
	// 1. Plaintext TCP listener -> signed PROXY v2 -> upstream TLS
	c1, err := net.DialTimeout("tcp", plainAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c1.Write([]byte("one"))
	buf := make([]byte, 64)
	n, err := c1.Read(buf)
	c1.Close()
	if err != nil || string(buf[:n]) != "ppv2-tls:one" {
		t.Fatalf("plain->ppv2+tls got (%q, %v), want ppv2-tls:one", buf[:n], err)
	}

	// 2. TLS-terminating TCP listener -> signed PROXY v2 -> upstream TLS
	c2, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", tlsAddr,
		&tls.Config{RootCAs: frontPKI.caPool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	c2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c2.Write([]byte("two"))
	n, err = c2.Read(buf)
	c2.Close()
	if err != nil || string(buf[:n]) != "ppv2-tls:two" {
		t.Fatalf("tls->ppv2+tls got (%q, %v), want ppv2-tls:two", buf[:n], err)
	}

	if got := verified.Load(); got != 2 {
		t.Fatalf("verified PROXY v2 before upstream TLS count = %d, want 2", got)
	}
}

func TestV060_M2_L4BackendTLS_LiveSIGHUPCertRotation(t *testing.T) {
	pki1 := newSTPKI(t, "rot-v1")
	pki2 := newSTPKI(t, "rot-v2")
	_, _, srv1 := pki1.issueServerCertFile(t, "up1", []string{"upstream.test"})
	_, _, srv2 := pki2.issueServerCertFile(t, "up2", []string{"upstream.test"})
	cli1Cert, cli1Key := pki1.issueClientCertFile(t, "cli-v1")
	cli2Cert, cli2Key := pki2.issueClientCertFile(t, "cli-v2")

	// Write mutable cert/CA paths that we overwrite in place on SIGHUP to test
	// in-place file rotation (same paths in BackendTLSConfig)!
	rotDir := t.TempDir()
	caFile := filepath.Join(rotDir, "ca.pem")
	cliCertFile := filepath.Join(rotDir, "cli.pem")
	cliKeyFile := filepath.Join(rotDir, "cli.key")
	copyFile := func(dst, src string) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(caFile, pki1.caPath)
	copyFile(cliCertFile, cli1Cert)
	copyFile(cliKeyFile, cli1Key)

	// Upstream server swaps its active *tls.Config atomically from v1 -> v2.
	var upTLS atomic.Pointer[tls.Config]
	upTLS.Store(&tls.Config{
		Certificates: []tls.Certificate{srv1},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki1.caPool,
	})
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := tls.Server(conn, upTLS.Load())
				tc.SetDeadline(time.Now().Add(3 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				cn := tc.ConnectionState().PeerCertificates[0].Subject.CommonName
				buf := make([]byte, 32)
				n, err := tc.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = tc.Write([]byte(cn + ":" + string(buf[:n])))
			}(c)
		}
	}()

	addr := stFreeTCPAddr(t)
	mkCfg := func(caPath string) *config.Config {
		return &config.Config{
			Version:   "2",
			Listeners: []config.Listener{{Name: "l4-rot", Bind: addr, Protocol: "tcp", Backend: "up"}},
			Backends: []config.Backend{{
				Name:    "up",
				Servers: []string{rawLn.Addr().String()},
				BackendTLS: config.BackendTLSConfig{
					Enabled:    true,
					CACert:     caPath,
					ClientCert: cliCertFile,
					ClientKey:  cliKeyFile,
					ServerName: "upstream.test",
				},
			}},
		}
	}
	e := stStart(t, mkCfg(caFile), nil)
	waitTCP(t, addr)

	call := func() (string, error) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("ok"))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		return string(buf[:n]), err
	}

	if got, err := call(); err != nil || got != "cli-v1:ok" {
		t.Fatalf("before rotation: got (%q, %v), want cli-v1:ok", got, err)
	}

	// Failed reload with invalid CA must fail preflight and keep v1 working!
	if err := e.Reload(mkCfg(filepath.Join(rotDir, "missing-ca.pem"))); err == nil {
		t.Fatal("expected Reload with missing CA to fail preflight")
	}
	if got, err := call(); err != nil || got != "cli-v1:ok" {
		t.Fatalf("after failed reload: got (%q, %v), want cli-v1:ok", got, err)
	}

	// Rotate upstream + on-disk CA/client cert/key in place and Reload.
	upTLS.Store(&tls.Config{
		Certificates: []tls.Certificate{srv2},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki2.caPool,
	})
	copyFile(caFile, pki2.caPath)
	copyFile(cliCertFile, cli2Cert)
	copyFile(cliKeyFile, cli2Key)

	if err := e.Reload(mkCfg(caFile)); err != nil {
		t.Fatalf("Reload after cert rotation: %v", err)
	}
	if got, err := call(); err != nil || got != "cli-v2:ok" {
		t.Fatalf("after rotation: got (%q, %v), want cli-v2:ok", got, err)
	}
}

func TestV060_M2_SNIPassthrough_InspectTakeToBackendTLS_NoDoubleRateLimit(t *testing.T) {
	outerPKI := newSTPKI(t, "outer")
	innerPKI := newSTPKI(t, "inner")
	_, _, outerCert := outerPKI.issueServerCertFile(t, "outer", []string{"outer.test"})
	_, _, innerCert := innerPKI.issueServerCertFile(t, "inner", []string{"inner.test"})

	// Backend terminates outer TLS (nvelox backend_tls) and then terminates inner
	// TLS (the client's tunneled SNI passthrough stream).
	outerLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{outerCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer outerLn.Close()
	go func() {
		for {
			c, err := outerLn.Accept()
			if err != nil {
				return
			}
			go func(outer net.Conn) {
				defer outer.Close()
				outer.SetDeadline(time.Now().Add(4 * time.Second))
				if err := outer.(*tls.Conn).Handshake(); err != nil {
					return
				}
				inner := tls.Server(outer, &tls.Config{Certificates: []tls.Certificate{innerCert}})
				if err := inner.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 32)
				n, err := inner.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = inner.Write(append([]byte("tls-in-tls:"), buf[:n]...))
			}(c)
		}
	}()

	old := l4FastOff.Swap(false)
	t.Cleanup(func() { l4FastOff.Store(old) })
	lines := stAccessLog(t)

	addr := stFreeTCPAddr(t)
	stStart(t, &config.Config{
		Listeners: []config.Listener{{
			Name:      "sni-take",
			Bind:      addr,
			Protocol:  "tcp",
			RateLimit: config.RateLimitConfig{ConnectionsPerSecond: 0.001, Burst: 1},
			SNIRoutes: []config.SNIRoute{{ServerName: "inner.test", Backend: "tunnel"}},
		}},
		Backends: []config.Backend{{
			Name:    "tunnel",
			Servers: []string{outerLn.Addr().String()},
			BackendTLS: config.BackendTLSConfig{
				Enabled:    true,
				CACert:     outerPKI.caPath,
				ServerName: "outer.test",
			},
		}},
	}, nil)
	// Burst=1: if InspectTake -> Taken double-charged rl.Allow(), this single
	// connection would be rate-limited!
	tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
		&tls.Config{RootCAs: innerPKI.caPool, ServerName: "inner.test"})
	if err != nil {
		t.Fatalf("InspectTake TLS-in-TLS dial failed: %v", err)
	}
	tc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = tc.Write([]byte("yo"))
	buf := make([]byte, 64)
	n, err := tc.Read(buf)
	tc.Close()
	if err != nil || string(buf[:n]) != "tls-in-tls:yo" {
		t.Fatalf("got (%q, %v), want tls-in-tls:yo", buf[:n], err)
	}

	// Verify exactly ONE L4 access log line (not duplicated by Ended(ErrTaken) + serveTCP).
	waitFor(t, "single L4 access log line after InspectTake", func() bool {
		return len(lines()) >= 1
	})
	time.Sleep(50 * time.Millisecond)
	if got := len(lines()); got != 1 {
		t.Fatalf("expected 1 L4 access log line (no duplicate from ErrTaken), got %d:\n%s", got, strings.Join(lines(), "\n"))
	}
}

// -----------------------------------------------------------------------------
// M4: gRPC Active Health Check TLS Wiring
// -----------------------------------------------------------------------------

func TestV060_M4_GRPCHealthCheck_WithBackendTLS(t *testing.T) {
	pki := newSTPKI(t, "grpc-hc")
	_, _, srvCert := pki.issueServerCertFile(t, "grpc", []string{"localhost"})
	cliCert, cliKey := pki.issueClientCertFile(t, "hc-client")

	var serving atomic.Bool
	serving.Store(true)
	var sawMTLS atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/grpc.health.v1.Health/Check", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].Subject.CommonName == "hc-client" {
			sawMTLS.Store(true)
		}
		statusVal := byte(2) // NOT_SERVING
		if serving.Load() {
			statusVal = 1 // SERVING
		}
		// Protobuf HealthCheckResponse{status: statusVal} => tag 0x08, varint statusVal
		msg := []byte{0x08, statusVal}
		frame := make([]byte, 5+len(msg))
		binary.BigEndian.PutUint32(frame[1:5], uint32(len(msg)))
		copy(frame[5:], msg)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(frame)
		w.Header().Set("Grpc-Status", "0")
	})

	p := new(http.Protocols)
	p.SetHTTP2(true)
	srv := &http.Server{
		Handler:   mux,
		Protocols: p,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pki.caPool,
			NextProtos:   []string{"h2"},
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv.TLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	cfg := &config.Config{
		Version: "2",
		Backends: []config.Backend{{
			Name:    "grpc-be",
			Balance: "roundrobin",
			Servers: []string{ln.Addr().String()},
			BackendTLS: config.BackendTLSConfig{
				Enabled:    true,
				CACert:     pki.caPath,
				ClientCert: cliCert,
				ClientKey:  cliKey,
				ServerName: "localhost",
			},
			HealthCheck: config.HealthCheckConfig{
				Active: config.ActiveHealthCheck{
					Type:     "grpc",
					Service:  "my.Service",
					Interval: "40ms",
					Timeout:  "1s",
				},
			},
		}},
	}
	e := NewEngine(cfg)
	e.initBackends()
	t.Cleanup(func() {
		for _, c := range e.Checkers {
			c.Stop()
		}
	})

	bal := e.Balancers["grpc-be"]
	waitFor(t, "gRPC TLS health check probes with mTLS", func() bool {
		return sawMTLS.Load() && bal.IsHealthy(ln.Addr().String())
	})

	// Flip backend to NOT_SERVING -> balancer marks it unhealthy.
	serving.Store(false)
	waitFor(t, "gRPC health check marks NOT_SERVING backend down", func() bool {
		return !bal.IsHealthy(ln.Addr().String())
	})

	// Flip back to SERVING -> balancer marks it healthy again.
	serving.Store(true)
	waitFor(t, "gRPC health check marks recovered backend up", func() bool {
		return bal.IsHealthy(ln.Addr().String())
	})
}

// -----------------------------------------------------------------------------
// M3: L7 SIGHUP Cache Survival & Admin POST /api/v1/cache/purge
// -----------------------------------------------------------------------------

func TestV060_M3_L7CacheSurvivalAcrossReload_AndAdminPurge(t *testing.T) {
	var originHits atomic.Int64
	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := originHits.Add(1)
			w.Header().Set("Cache-Control", "public, max-age=120")
			fmt.Fprintf(w, "hit=%d path=%s", n, r.URL.Path)
		}),
	}
	go originSrv.Serve(originLn)
	t.Cleanup(func() { originSrv.Close() })

	webAddr := stFreeTCPAddr(t)
	adminAddr := stFreeTCPAddr(t)
	const apiKey = "v060-cache-purge-test-key-1234567890"

	mkCfg := func(headerVal string, ttl string) *config.Config {
		return &config.Config{
			Version: "2",
			Admin:   config.AdminConfig{Enabled: true, Bind: adminAddr, APIKey: apiKey},
			Listeners: []config.Listener{{
				Name:     "web",
				Bind:     webAddr,
				Protocol: "http",
				Backend:  "origin",
				Headers:  config.HeadersConfig{ResponseSet: map[string]string{"X-Gen": headerVal}},
				Cache: config.CacheConfig{
					Enabled:      true,
					MaxSize:      "4MB",
					DefaultTTL:   ttl,
					StatusHeader: true,
				},
			}},
			Backends: []config.Backend{{
				Name:    "origin",
				Servers: []string{originLn.Addr().String()},
			}},
		}
	}

	e := stStart(t, mkCfg("v1", "1m"), nil)
	waitTCP(t, webAddr)
	waitTCP(t, adminAddr)

	httpClient := &http.Client{Timeout: 3 * time.Second}
	getWeb := func(path string) (body, gen, cacheStatus string) {
		t.Helper()
		resp, err := httpClient.Get("http://" + webAddr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header.Get("X-Gen"), resp.Header.Get("X-Cache-Status")
	}

	purgeAdmin := func(payload map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/api/v1/cache/purge", bytes.NewReader(raw))
		req.Header.Set("X-API-Key", apiKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/v1/cache/purge: %v", err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Prime cache with two paths.
	b1, g1, _ := getWeb("/items/1")
	b2, _, _ := getWeb("/other/2")
	if g1 != "v1" || originHits.Load() != 2 {
		t.Fatalf("priming: gen=%q hits=%d, want v1 / 2", g1, originHits.Load())
	}
	// Confirm cache hits.
	if got, _, _ := getWeb("/items/1"); got != b1 || originHits.Load() != 2 {
		t.Fatalf("expected cache hit for /items/1: got=%q want=%q hits=%d", got, b1, originHits.Load())
	}

	// Reload with SAME CacheConfig (changing only X-Gen header -> sites swapped).
	// Hot ResponseCache must survive across SIGHUP reload!
	if err := e.Reload(mkCfg("v2", "1m")); err != nil {
		t.Fatalf("Reload (same cache config): %v", err)
	}
	got1, _, st1 := getWeb("/items/1")
	got2, _, st2 := getWeb("/other/2")
	if got1 != b1 || got2 != b2 || originHits.Load() != 2 || st1 != "HIT" || st2 != "HIT" {
		t.Fatalf("cache did not survive SIGHUP reload: got=(%q,%q) want=(%q,%q) hits=%d status=(%q,%q)", got1, got2, b1, b2, originHits.Load(), st1, st2)
	}
	// Verify the site actually swapped to v2 by hitting an uncached path.
	if _, g2, _ := getWeb("/fresh-v2"); g2 != "v2" {
		t.Fatalf("after reload uncached X-Gen=%q, want v2 (site was not swapped)", g2)
	}
	// originHits is now 3 (/items/1, /other/2, /fresh-v2).

	// Admin purge unknown listener -> 404.
	if code, _ := purgeAdmin(map[string]any{"listener": "does-not-exist", "all": true}); code != http.StatusNotFound {
		t.Fatalf("purge unknown listener status = %d, want 404", code)
	}

	// Admin purge prefix "/items/" on listener "web" -> evicts /items/1 only.
	code, resp := purgeAdmin(map[string]any{"listener": "web", "prefix": "/items/"})
	if code != http.StatusOK {
		t.Fatalf("purge prefix status = %d, body = %v", code, resp)
	}
	if purged, _ := resp["purged"].(float64); purged < 1 {
		t.Fatalf("purge prefix purged = %v, want >= 1", resp["purged"])
	}

	// /other/2 must STILL be cached; /items/1 must hit origin again!
	if got, _, _ := getWeb("/other/2"); got != b2 || originHits.Load() != 3 {
		t.Fatalf("prefix purge evicted unrelated /other/2: got=%q hits=%d", got, originHits.Load())
	}
	if _, g2, _ := getWeb("/items/1"); g2 != "v2" || originHits.Load() != 4 {
		t.Fatalf("purged /items/1 did not miss cache: gen=%q hits=%d, want v2 / 4", g2, originHits.Load())
	}

	// Admin purge all -> evicts everything.
	code, resp = purgeAdmin(map[string]any{"all": true})
	if code != http.StatusOK {
		t.Fatalf("purge all status = %d, body = %v", code, resp)
	}
	if _, _, _ = getWeb("/other/2"); originHits.Load() != 5 {
		t.Fatalf("purged-all /other/2 did not miss cache: hits=%d, want 5", originHits.Load())
	}

	// Reload with DIFFERENT CacheConfig (default_ttl: 2m) -> creates fresh cache.
	if err := e.Reload(mkCfg("v3", "2m")); err != nil {
		t.Fatalf("Reload (changed cache config): %v", err)
	}
	if _, g3, _ := getWeb("/other/2"); g3 != "v3" || originHits.Load() != 6 {
		t.Fatalf("changed CacheConfig reload did not replace cache: gen=%q hits=%d, want v3 / 6", g3, originHits.Load())
	}

	_ = logging.InfoLevel
}
