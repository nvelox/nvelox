package proxy

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

func TestBuildProxyV2Header_MixedIPv4IPv6(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	now := time.Unix(1_800_000_000, 0)

	cases := []struct {
		name     string
		src, dst net.Addr
		wantTP   proxyproto.AddressFamilyAndProtocol
	}{
		{
			name:   "tcp v4 src + v6 dst",
			src:    &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4444},
			dst:    &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443},
			wantTP: proxyproto.TCPv6,
		},
		{
			name:   "tcp v6 src + v4 dst",
			src:    &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 4444},
			dst:    &net.TCPAddr{IP: net.ParseIP("198.51.100.2"), Port: 443},
			wantTP: proxyproto.TCPv6,
		},
		{
			name:   "tcp v4 src + unspec v6 dst",
			src:    &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4444},
			dst:    &net.TCPAddr{IP: net.IPv6unspecified, Port: 443},
			wantTP: proxyproto.TCPv4,
		},
		{
			name:   "udp v4 src + v6 dst",
			src:    &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 5555},
			dst:    &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 8443},
			wantTP: proxyproto.UDPv6,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr, err := BuildProxyV2Header(tc.src, tc.dst)
			if err != nil {
				t.Fatalf("BuildProxyV2Header: %v", err)
			}
			if hdr.TransportProtocol != tc.wantTP {
				t.Fatalf("TransportProtocol = 0x%02x, want 0x%02x", byte(hdr.TransportProtocol), byte(tc.wantTP))
			}
			if err := SignHeaderFrom(hdr, key, now, testEnds); err != nil {
				t.Fatalf("SignHeaderFrom: %v", err)
			}
			raw, err := hdr.Format()
			if err != nil {
				t.Fatalf("Format: %v", err)
			}
			done, parsed, n, err := ParseStreamStrict(raw)
			if !done || err != nil || parsed == nil || n != len(raw) {
				t.Fatalf("ParseStreamStrict: done=%v err=%v n=%d/%d", done, err, n, len(raw))
			}
			if _, counted, err := VerifyFrom(parsed, [][]byte{key}, nil, now, testEnds); err != nil || !counted {
				t.Fatalf("VerifyFrom: counted=%v err=%v", counted, err)
			}
		})
	}
}

func TestReadStreamHeader_RejectsInvalidPrefixBeforeAlloc(t *testing.T) {
	// Only 16 bytes provided with declared payload length 65535 (0xFFFF),
	// but invalid version/cmd or invalid family/proto. ReadStreamHeader must
	// reject immediately with ErrBadHeader without reading or allocating 64 KiB.
	for name, pair := range map[string][2]byte{
		"bad version":       {0x11, 0x11},
		"bad command":       {0x2f, 0x11},
		"bad family/proto":  {0x21, 0x99},
		"PROXY with UNSPEC": {0x21, 0x00},
	} {
		t.Run(name, func(t *testing.T) {
			buf := append(append([]byte(nil), V2Signature...), pair[0], pair[1], 0xFF, 0xFF)
			h, err := ReadStreamHeader(bytes.NewReader(buf))
			if h != nil || !errors.Is(err, ErrBadHeader) {
				t.Fatalf("got (%v, %v), want (nil, ErrBadHeader)", h, err)
			}
		})
	}
}

func TestParseDatagramStrict_LowAllocs(t *testing.T) {
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4321}
	dst := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
	var b bytes.Buffer
	if err := WriteProxyHeaderV2(&b, src, dst); err != nil {
		t.Fatal(err)
	}
	pkt := append(b.Bytes(), "payload"...)

	// Measure bytes allocated per ParseDatagramStrict call: previously >4096 B
	// from bufio.NewReader; direct binary parsing should be tiny (<256 B).
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, _, err := ParseDatagramStrict(pkt); err != nil {
				b.Fatal(err)
			}
		}
	})
	if res.AllocedBytesPerOp() >= 512 {
		t.Fatalf("ParseDatagramStrict allocated %d B/op (expected < 512 B/op, no 4 KiB bufio.Reader)", res.AllocedBytesPerOp())
	}
}
