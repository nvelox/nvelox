package sni

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"nvelox/config"
)

func TestSNIRouter_ExactMatch(t *testing.T) {
	r := NewRouter([]config.SNIRoute{
		{ServerName: "api.example.com", Backend: "api"},
		{ServerName: "web.example.com", Backend: "web"},
	})

	if got := r.Match("api.example.com"); got != "api" {
		t.Errorf("expected api, got %s", got)
	}
	if got := r.Match("web.example.com"); got != "web" {
		t.Errorf("expected web, got %s", got)
	}
	if got := r.Match("other.example.com"); got != "" {
		t.Errorf("expected empty, got %s", got)
	}
}

func TestSNIRouter_Wildcard(t *testing.T) {
	r := NewRouter([]config.SNIRoute{
		{ServerName: "*.example.com", Backend: "wildcard"},
	})

	if got := r.Match("sub.example.com"); got != "wildcard" {
		t.Errorf("expected wildcard, got %s", got)
	}
	if got := r.Match("other.example.com"); got != "wildcard" {
		t.Errorf("expected wildcard, got %s", got)
	}
	// sub.sub.example.com should NOT match *.example.com (single level)
	if got := r.Match("sub.sub.example.com"); got != "" {
		t.Errorf("expected empty for multi-level, got %s", got)
	}
}

func TestSNIRouter_CaseInsensitive(t *testing.T) {
	r := NewRouter([]config.SNIRoute{
		{ServerName: "API.Example.COM", Backend: "api"},
	})

	if got := r.Match("api.example.com"); got != "api" {
		t.Errorf("expected api, got %s", got)
	}
}

func TestSNIRouter_NoRoutes(t *testing.T) {
	r := NewRouter(nil)
	if got := r.Match("anything"); got != "" {
		t.Errorf("expected empty, got %s", got)
	}
}

func TestExtractSNI(t *testing.T) {
	// This is a minimal TLS 1.2 ClientHello with SNI "example.com"
	// In real usage, extractSNI is tested via integration tests
	// Here we test the empty/invalid cases
	if got := extractSNI(nil); got != "" {
		t.Errorf("expected empty for nil, got %s", got)
	}
	if got := extractSNI([]byte{0x00}); got != "" {
		t.Errorf("expected empty for non-handshake, got %s", got)
	}
	if got := extractSNI([]byte{0x16, 0x03, 0x01, 0x00, 0x00}); got != "" {
		t.Errorf("expected empty for empty handshake, got %s", got)
	}
}

func TestSNIRouter_ExactBeatsWildcardTrailingDotAndEmptyHead(t *testing.T) {
	// Wildcard listed BEFORE exact — exact must still win.
	r := NewRouter([]config.SNIRoute{
		{ServerName: "*.example.com", Backend: "wildcard"},
		{ServerName: "api.example.com.", Backend: "exact-api"},
	})

	if got := r.Match("api.example.com"); got != "exact-api" {
		t.Errorf("exact must beat wildcard regardless of order: got %q", got)
	}
	if got := r.Match("api.example.com."); got != "exact-api" {
		t.Errorf("trailing dot on exact match: got %q", got)
	}
	if got := r.Match("sub.example.com."); got != "wildcard" {
		t.Errorf("trailing dot on wildcard match: got %q", got)
	}
	if got := r.Match(".example.com"); got != "" {
		t.Errorf("empty wildcard head .example.com must not match, got %q", got)
	}
	if got := r.Match("example.com"); got != "" {
		t.Errorf("apex example.com must not match *.example.com, got %q", got)
	}
}

// captureClientHello uses crypto/tls to generate a real TLS ClientHello record
// (including modern extensions / PQ key shares) for serverName.
func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: serverName})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	var hdr [5]byte
	if _, err := io.ReadFull(c2, hdr[:]); err != nil {
		t.Fatalf("read TLS header: %v", err)
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(c2, payload); err != nil {
		t.Fatalf("read TLS payload: %v", err)
	}
	return append(hdr[:], payload...)
}

func TestParseClientHello_FragmentedReads(t *testing.T) {
	rawHello := captureClientHello(t, "pq.example.com")
	if len(rawHello) < 100 {
		t.Fatalf("unexpectedly small ClientHello: %d bytes", len(rawHello))
	}

	// Drip the ClientHello in tiny 7-byte chunks to simulate extreme TCP fragmentation.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		for off := 0; off < len(rawHello); off += 7 {
			end := off + 7
			if end > len(rawHello) {
				end = len(rawHello)
			}
			_, _ = client.Write(rawHello[off:end])
		}
	}()

	sni, gotRaw, err := ParseClientHello(server)
	if err != nil {
		t.Fatalf("ParseClientHello failed on fragmented input: %v", err)
	}
	if sni != "pq.example.com" {
		t.Errorf("SNI = %q, want pq.example.com", sni)
	}
	if !bytes.Equal(gotRaw, rawHello) {
		t.Errorf("replayed raw bytes differ: got %d bytes, want %d bytes", len(gotRaw), len(rawHello))
	}
}

func TestExtractSNI_ClampsToExtDataLen(t *testing.T) {
	// Construct a ClientHello where the SNI extension claims extDataLen=2
	// (only the 2-byte list length, claiming 50 bytes) followed by another
	// extension whose bytes happen to start with 0x00, 0x00, 0x08, "evil.com".
	// extractSNI must clamp sniEnd to pos+extDataLen and NOT read into the next extension.
	fakeNextExt := []byte{
		0x00, 0x15, // padding extension type
		0x00, 0x0b, // padding extension len = 11
		0x00, 0x00, 0x08, 'e', 'v', 'i', 'l', '.', 'c', 'o', 'm',
	}
	sniExt := []byte{
		0x00, 0x00, // SNI extension type
		0x00, 0x02, // extDataLen = 2 (truncated!)
		0x00, 0x32, // sniListLen = 50 (overflows extDataLen!)
	}
	exts := append(sniExt, fakeNextExt...)

	var hello []byte
	hello = append(hello, 0x03, 0x03)             // TLS 1.2
	hello = append(hello, make([]byte, 32)...)    // random
	hello = append(hello, 0x00)                   // session id len = 0
	hello = append(hello, 0x00, 0x02, 0x13, 0x01) // cipher suites
	hello = append(hello, 0x01, 0x00)             // compression methods
	hello = append(hello, byte(len(exts)>>8), byte(len(exts)))
	hello = append(hello, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(hello)>>16), byte(len(hello)>>8), byte(len(hello)))
	hs = append(hs, hello...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)

	if got := extractSNI(rec); got != "" {
		t.Fatalf("extractSNI read past extDataLen into next extension: got %q, want empty", got)
	}
}

func TestHandleSNIConnection_HalfCloseAndIdleTimeout(t *testing.T) {
	// 1. Half-close propagation over real TCP: client sends data + CloseWrite,
	// backend reads until EOF, then responds and closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		in, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("ECHO:"), in...))
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		HandleSNIConnection(c, ln.Addr().String(), []byte("INIT:"))
	}()

	client, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Write([]byte("PAYLOAD"))
	_ = client.(*net.TCPConn).CloseWrite()

	out, err := io.ReadAll(client)
	client.Close()
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if string(out) != "ECHO:INIT:PAYLOAD" {
		t.Fatalf("got %q, want ECHO:INIT:PAYLOAD", string(out))
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleSNIConnection leaked after half-close")
	}

	// 2. Idle timeout terminates stalled peers cleanly without leaking goroutines.
	origIdle := defaultIdleTimeout
	defaultIdleTimeout = 50 * time.Millisecond
	defer func() { defaultIdleTimeout = origIdle }()

	idleBackend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer idleBackend.Close()
	go func() {
		c, err := idleBackend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Stay completely silent until closed.
		time.Sleep(5 * time.Second)
	}()

	c1, c2 := net.Pipe()
	defer c1.Close()

	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		HandleSNIConnection(c2, idleBackend.Addr().String(), nil)
	}()

	select {
	case <-idleDone:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleSNIConnection did not terminate on idle timeout")
	}
}
