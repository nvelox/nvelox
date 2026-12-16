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

// buildMultiRecordClientHello splits the handshake payload from a single-record
// TLS ClientHello into multiple TLS Handshake records of chunkSize bytes.
func buildMultiRecordClientHello(singleRecord []byte, chunkSize int) []byte {
	hs := singleRecord[5:]
	var out []byte
	for off := 0; off < len(hs); off += chunkSize {
		end := off + chunkSize
		if end > len(hs) {
			end = len(hs)
		}
		chunk := hs[off:end]
		out = append(out, 0x16, 0x03, 0x01, byte(len(chunk)>>8), byte(len(chunk)))
		out = append(out, chunk...)
	}
	return out
}

// buildMinimalClientHelloNoSNI constructs a valid ClientHello without an SNI extension.
func buildMinimalClientHelloNoSNI(withOtherExt bool) []byte {
	var hello []byte
	hello = append(hello, 0x03, 0x03)             // TLS 1.2
	hello = append(hello, make([]byte, 32)...)    // random
	hello = append(hello, 0x00)                   // session id len = 0
	hello = append(hello, 0x00, 0x02, 0x13, 0x01) // cipher suites
	hello = append(hello, 0x01, 0x00)             // compression methods
	if withOtherExt {
		// Extension 0x0017 (extended_master_secret), empty payload.
		hello = append(hello, 0x00, 0x04, 0x00, 0x17, 0x00, 0x00)
	}
	var hs []byte
	hs = append(hs, 0x01, byte(len(hello)>>16), byte(len(hello)>>8), byte(len(hello)))
	hs = append(hs, hello...)
	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestInspectClientHello_ByteByByteFragmentation(t *testing.T) {
	rawHello := captureClientHello(t, "stream.example.com")

	// Every proper prefix must request more bytes.
	for i := 0; i < len(rawHello); i++ {
		sni, st := InspectClientHello(rawHello[:i])
		if st != InspectNeedMore || sni != "" {
			t.Fatalf("prefix len %d/%d: got (%q, %v), want (\"\", InspectNeedMore)", i, len(rawHello), sni, st)
		}
	}

	// Full record matches cleanly.
	sni, st := InspectClientHello(rawHello)
	if st != InspectMatch || sni != "stream.example.com" {
		t.Fatalf("full hello: got (%q, %v), want (\"stream.example.com\", InspectMatch)", sni, st)
	}

	// Trailing pipelined bytes after ClientHello still match cleanly.
	withExtra := append(append([]byte(nil), rawHello...), []byte("EXTRA_DATA")...)
	sni, st = InspectClientHello(withExtra)
	if st != InspectMatch || sni != "stream.example.com" {
		t.Fatalf("hello with trailing bytes: got (%q, %v), want (\"stream.example.com\", InspectMatch)", sni, st)
	}
}

func TestInspectClientHello_MultiRecordFragmented(t *testing.T) {
	single := captureClientHello(t, "multi.example.org")

	for _, chunkSize := range []int{1, 2, 3, 17, 64} {
		multi := buildMultiRecordClientHello(single, chunkSize)
		orig := append([]byte(nil), multi...)

		// Byte-by-byte streaming across multiple TLS records.
		for i := 0; i < len(multi); i++ {
			sni, st := InspectClientHello(multi[:i])
			if st != InspectNeedMore || sni != "" {
				t.Fatalf("chunk=%d prefix %d/%d: got (%q, %v), want (\"\", InspectNeedMore)", chunkSize, i, len(multi), sni, st)
			}
		}

		sni, st := InspectClientHello(multi)
		if st != InspectMatch || sni != "multi.example.org" {
			t.Fatalf("chunk=%d full: got (%q, %v), want (\"multi.example.org\", InspectMatch)", chunkSize, sni, st)
		}
		if !bytes.Equal(multi, orig) {
			t.Fatalf("chunk=%d: InspectClientHello mutated input buffer", chunkSize)
		}
	}
}

func TestInspectClientHello_NonTLS(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"single_http_byte", []byte("G")},
		{"http_get", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")},
		{"ssh_banner", []byte("SSH-2.0-OpenSSH_9.6\r\n")},
		{"bad_tls_major_2bytes", []byte{0x16, 0x02}},
		{"bad_tls_major_3bytes", []byte{0x16, 0x04, 0x01}},
		{"bad_tls_major_full", []byte{0x16, 0x00, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}},
	}
	for _, tc := range cases {
		sni, st := InspectClientHello(tc.data)
		if st != InspectNonTLS || sni != "" {
			t.Errorf("%s: got (%q, %v), want (\"\", InspectNonTLS)", tc.name, sni, st)
		}
	}
}

func TestInspectClientHello_MissingSNI(t *testing.T) {
	for _, withOtherExt := range []bool{false, true} {
		rec := buildMinimalClientHelloNoSNI(withOtherExt)
		sni, st := InspectClientHello(rec)
		if st != InspectMatch || sni != "" {
			t.Errorf("withOtherExt=%v: got (%q, %v), want (\"\", InspectMatch)", withOtherExt, sni, st)
		}
	}
}

func TestInspectClientHello_InvalidCases(t *testing.T) {
	// Empty buffer -> InspectNeedMore (not Invalid).
	if sni, st := InspectClientHello(nil); st != InspectNeedMore || sni != "" {
		t.Fatalf("nil: got (%q, %v), want (\"\", InspectNeedMore)", sni, st)
	}
	if sni, st := InspectClientHello([]byte{}); st != InspectNeedMore || sni != "" {
		t.Fatalf("empty: got (%q, %v), want (\"\", InspectNeedMore)", sni, st)
	}

	// Build an oversized multi-record buffer exceeding maxClientHelloRawBytes.
	var oversized []byte
	// First record: 8000 bytes claiming hsLen = 16380.
	rec1Payload := make([]byte, 8000)
	rec1Payload[0] = 0x01
	rec1Payload[1] = 0x00
	rec1Payload[2] = 0x3f
	rec1Payload[3] = 0xfc // 16380
	oversized = append(oversized, 0x16, 0x03, 0x01, byte(len(rec1Payload)>>8), byte(len(rec1Payload)))
	oversized = append(oversized, rec1Payload...)
	// Second record: 9000 bytes -> total raw = 5+8000+5+9000 = 17010 > 16896.
	oversized = append(oversized, 0x16, 0x03, 0x01, 0x23, 0x28)
	oversized = append(oversized, make([]byte, 9000)...)

	cases := []struct {
		name string
		data []byte
	}{
		{"zero_record_len", []byte{0x16, 0x03, 0x01, 0x00, 0x00}},
		{"record_len_exceeds_16384", []byte{0x16, 0x03, 0x01, 0x40, 0x01, 0x01}},
		{"server_hello_not_client_hello_full", []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}},
		{"server_hello_not_client_hello_partial", []byte{0x16, 0x03, 0x03, 0x00, 0x20, 0x02}},
		{"hs_len_exceeds_limit_partial", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00}},
		{"continuation_non_handshake", []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x30, 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28}},
		{"continuation_partial_non_handshake", []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x30, 0x15}},
		{"oversized_multi_record", oversized},
		{"truncated_client_hello_body", []byte{0x16, 0x03, 0x01, 0x00, 0x0e, 0x01, 0x00, 0x00, 0x0a, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range cases {
		sni, st := InspectClientHello(tc.data)
		if st != InspectInvalid || sni != "" {
			t.Errorf("%s: got (%q, %v), want (\"\", InspectInvalid)", tc.name, sni, st)
		}
	}
}

func FuzzSNIPeekFraming(f *testing.F) {
	// Seed corpus with valid, fragmented, non-TLS, and invalid TLS frames.
	f.Add([]byte{})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
	f.Add([]byte{0x16})
	f.Add([]byte{0x16, 0x02})
	f.Add([]byte{0x16, 0x03, 0x01})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x01, 0x40, 0x01})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
	f.Add(buildMinimalClientHelloNoSNI(false))
	f.Add(buildMinimalClientHelloNoSNI(true))

	// Valid ClientHello with SNI "fuzz.example.com" (single and multi-record).
	sniExt := []byte{
		0x00, 0x00, // SNI ext type
		0x00, 0x15, // ext data len = 21
		0x00, 0x13, // list len = 19
		0x00,       // host_name
		0x00, 0x10, // len = 16
		'f', 'u', 'z', 'z', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
	}
	var hello []byte
	hello = append(hello, 0x03, 0x03)
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	hello = append(hello, byte(len(sniExt)>>8), byte(len(sniExt)))
	hello = append(hello, sniExt...)
	var hs []byte
	hs = append(hs, 0x01, byte(len(hello)>>16), byte(len(hello)>>8), byte(len(hello)))
	hs = append(hs, hello...)
	var single []byte
	single = append(single, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	single = append(single, hs...)
	f.Add(single)
	f.Add(buildMultiRecordClientHello(single, 7))
	f.Add(buildMultiRecordClientHello(single, 1))

	f.Fuzz(func(t *testing.T, data []byte) {
		orig := append([]byte(nil), data...)
		sni, st := InspectClientHello(data)

		// Must never mutate the caller's slice.
		if !bytes.Equal(data, orig) {
			t.Fatalf("InspectClientHello mutated input buffer")
		}
		// Status must be a valid enum value.
		switch st {
		case InspectNeedMore, InspectMatch, InspectNonTLS, InspectInvalid:
		default:
			t.Fatalf("unexpected InspectStatus %v", st)
		}
		if st != InspectMatch && sni != "" {
			t.Fatalf("non-match status %v returned non-empty SNI %q", st, sni)
		}
		if len(data) == 0 && st != InspectNeedMore {
			t.Fatalf("empty input returned %v, want InspectNeedMore", st)
		}
		if len(data) >= 1 && data[0] != 0x16 && st != InspectNonTLS {
			t.Fatalf("non-0x16 first byte 0x%02x returned %v, want InspectNonTLS", data[0], st)
		}
		if len(data) >= 2 && data[0] == 0x16 && data[1] != 0x03 && st != InspectNonTLS {
			t.Fatalf("non-0x03 TLS major version 0x%02x returned %v, want InspectNonTLS", data[1], st)
		}
	})
}
