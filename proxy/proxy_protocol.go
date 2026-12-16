package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"github.com/pires/go-proxyproto"
)

var (
	sigV2 = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
)

const (
	v2CmdProxy = 1
	v2Ver      = 2

	v2FamIPv4  = 0x10
	v2FamIPv6  = 0x20
	v2ProtoTCP = 1
	v2ProtoUDP = 2
)

// extractAddr returns the IP, port, and whether addr is a TCP address.
func extractAddr(addr net.Addr) (ip net.IP, port int, isTCP bool, err error) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil {
			return nil, 0, false, fmt.Errorf("nil TCP address")
		}
		return a.IP, a.Port, true, nil
	case *net.UDPAddr:
		if a == nil {
			return nil, 0, false, fmt.Errorf("nil UDP address")
		}
		return a.IP, a.Port, false, nil
	default:
		return nil, 0, false, fmt.Errorf("unsupported address type: %T", addr)
	}
}

// BuildProxyV2Header constructs a PROXY protocol v2 header for (src, dst).
// Mixed IPv4/IPv6 address pairs are promoted to TCPv6/UDPv6 using 16-byte
// IPv4-mapped addresses (::ffff:a.b.c.d), and an unspecified side (such as
// a dual-stack [::] listener with an IPv4 client) takes the other side's
// family.
func BuildProxyV2Header(src, dst net.Addr) (*proxyproto.Header, error) {
	srcIP, srcPort, srcTCP, err := extractAddr(src)
	if err != nil {
		return nil, err
	}
	dstIP, dstPort, _, err := extractAddr(dst)
	if err != nil {
		return nil, err
	}

	srcIP, dstIP = matchUnspecified(srcIP, dstIP)

	sIP4 := srcIP.To4()
	dIP4 := dstIP.To4()
	if sIP4 != nil && dIP4 != nil {
		if srcTCP {
			return &proxyproto.Header{
				Version:           2,
				Command:           proxyproto.PROXY,
				TransportProtocol: proxyproto.TCPv4,
				SourceAddr:        &net.TCPAddr{IP: sIP4, Port: srcPort},
				DestinationAddr:   &net.TCPAddr{IP: dIP4, Port: dstPort},
			}, nil
		}
		return &proxyproto.Header{
			Version:           2,
			Command:           proxyproto.PROXY,
			TransportProtocol: proxyproto.UDPv4,
			SourceAddr:        &net.UDPAddr{IP: sIP4, Port: srcPort},
			DestinationAddr:   &net.UDPAddr{IP: dIP4, Port: dstPort},
		}, nil
	}

	s16, d16 := srcIP.To16(), dstIP.To16()
	if s16 != nil && d16 != nil {
		if srcTCP {
			return &proxyproto.Header{
				Version:           2,
				Command:           proxyproto.PROXY,
				TransportProtocol: proxyproto.TCPv6,
				SourceAddr:        &net.TCPAddr{IP: s16, Port: srcPort},
				DestinationAddr:   &net.TCPAddr{IP: d16, Port: dstPort},
			}, nil
		}
		return &proxyproto.Header{
			Version:           2,
			Command:           proxyproto.PROXY,
			TransportProtocol: proxyproto.UDPv6,
			SourceAddr:        &net.UDPAddr{IP: s16, Port: srcPort},
			DestinationAddr:   &net.UDPAddr{IP: d16, Port: dstPort},
		}, nil
	}
	return nil, fmt.Errorf("unsupported IP address: %v or %v", srcIP, dstIP)
}

// WriteProxyHeaderV2 writes the PROXY Protocol v2 header to the writer.
// It supports IPv4 and IPv6 over TCP and UDP; an IPv4 address paired with an
// IPv6 one goes as IPv6, in its IPv4-mapped form.
func WriteProxyHeaderV2(w io.Writer, src, dst net.Addr) error {
	srcIP, srcPort, srcTCP, err := extractAddr(src)
	if err != nil {
		return err
	}
	dstIP, dstPort, _, err := extractAddr(dst)
	if err != nil {
		return err
	}

	// A UDP listener bound to all interfaces (":443", ":17000-17100") reports
	// its own address as the dual-stack unspecified [::] while clients arrive
	// as IPv4: the pair failed as a family mismatch, so no header was written
	// and every UDP datagram went to the backend without one (HTTP/3 and UDP
	// tunnels behind send_proxy_v2 dropped all of them). An unspecified side
	// takes the other side's family; the backend reads only its port.
	srcIP, dstIP = matchUnspecified(srcIP, dstIP)

	var header [52]byte
	copy(header[:12], sigV2)
	header[12] = (v2Ver << 4) | v2CmdProxy

	proto := byte(v2ProtoUDP)
	if srcTCP {
		proto = v2ProtoTCP
	}

	sIP4 := srcIP.To4()
	dIP4 := dstIP.To4()
	if sIP4 != nil && dIP4 != nil {
		header[13] = v2FamIPv4 | proto
		binary.BigEndian.PutUint16(header[14:16], 12)
		copy(header[16:20], sIP4)
		copy(header[20:24], dIP4)
		binary.BigEndian.PutUint16(header[24:26], uint16(srcPort))
		binary.BigEndian.PutUint16(header[26:28], uint16(dstPort))
		_, err = w.Write(header[:28])
		return err
	}

	if s16, d16 := srcIP.To16(), dstIP.To16(); s16 != nil && d16 != nil {
		// IPv6. Also when one side is IPv4 and the other IPv6 (a relay names
		// an IPv4 client to an IPv6 listener address, or the reverse): the
		// header has no family for such a pair, so both go as IPv6, the IPv4
		// address in its IPv4-mapped form (::ffff:203.0.113.7), as HAProxy
		// writes it.
		header[13] = v2FamIPv6 | proto
		binary.BigEndian.PutUint16(header[14:16], 36)
		copy(header[16:32], s16)
		copy(header[32:48], d16)
		binary.BigEndian.PutUint16(header[48:50], uint16(srcPort))
		binary.BigEndian.PutUint16(header[50:52], uint16(dstPort))
		_, err = w.Write(header[:52])
		return err
	}

	return fmt.Errorf("unsupported IP address: %v or %v", srcIP, dstIP)
}

// matchUnspecified gives an unspecified (or missing) address the other side's
// family, as that family's zero address: a UDP listener bound to all
// interfaces reports itself as [::] while its client is IPv4, and the pair then
// goes as IPv4 with dst 0.0.0.0 (dst port kept). Two concrete addresses of
// different families are left alone — still a mismatch.
func matchUnspecified(src, dst net.IP) (net.IP, net.IP) {
	unspec := func(ip net.IP) bool { return len(ip) == 0 || ip.IsUnspecified() }
	zeroLike := func(ip net.IP) net.IP {
		if ip.To4() != nil {
			return net.IPv4zero
		}
		return net.IPv6unspecified
	}
	switch {
	case unspec(dst) && !unspec(src):
		return src, zeroLike(src)
	case unspec(src) && !unspec(dst):
		return zeroLike(dst), dst
	}
	return src, dst
}
