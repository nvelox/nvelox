package proxy

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
)

// Signed PROXY v2 headers.
//
// A receiver that trusts a relay's PROXY header by the relay's source address
// alone can be fooled over UDP, where a datagram can claim any source. With a
// shared key, the sender adds a signature TLV and the receiver accepts the
// header only with a valid signature:
//
//	type   0xE4 (PP2 application-specific range)
//	value  version (1 byte, 1) | unix time in seconds (8 bytes, big-endian) |
//	       HMAC-SHA256 (32 bytes)
//
// The HMAC covers the string "nvelox PROXY v2 signature v1", the timestamp,
// the transport protocol byte, the source and destination address (16 bytes
// each, IPv4 in IPv4-mapped form) and ports (2 bytes each, big-endian), and
// for a datagram the payload that follows the header. Other TLVs are not
// covered. A signature is valid for SignatureWindow either side of the
// receiver's clock.
const (
	SignatureTLV    proxyproto.PP2Type = 0xE4
	SignatureWindow                    = 30 * time.Second

	signatureVersion = 1
	signatureLen     = 1 + 8 + sha256.Size
)

var signatureDomain = []byte("nvelox PROXY v2 signature v1")

// Version 2 (accept_proxy_replay_window) binds a header to the connection, or
// the datagram, that carries it, and numbers a relay socket's headers, so
// that a copy of one is refused:
//
//	type   0xE4, as version 1
//	value  version (1 byte, 2) | unix time in seconds (8 bytes) |
//	       counter (8 bytes) | HMAC-SHA256 (32 bytes)
//
// The HMAC covers the string "nvelox PROXY v2 signature v2", the time, the
// counter, the two ends of the connection or datagram that carries the
// header (Ends: the relay's address and port, then the receiver's; 16 bytes
// each address, IPv4 in IPv4-mapped form, and 2 each port), and then what
// version 1 covers. Numbers are big-endian. Both sides must see the same
// ends: no address translation between them. The counter is the relay
// socket's: it starts at the relay's clock in nanoseconds when the socket
// opens and goes up by one with every header, so that a relay that opens a
// socket on the same port again counts on above its last header; it may not
// be ahead of the header's time by more than SignatureWindow. A receiver
// keeps a ReplayWindow per relay socket. A stream has one header, bound to
// its connection by the ends: its counter is 0 and not looked at.
const (
	signatureV2    = 2
	signatureV2Len = 1 + 8 + 8 + sha256.Size
)

var signatureDomainV2 = []byte("nvelox PROXY v2 signature v2")

// Signature errors, distinguishable for logging.
var (
	ErrSignatureMissing   = errors.New("PROXY header has no signature")
	ErrSignatureMalformed = errors.New("PROXY header signature is malformed")
	ErrSignatureExpired   = errors.New("PROXY header signature is outside the time window")
	ErrSignatureInvalid   = errors.New("PROXY header signature does not match any key")
	// ErrSignatureUncounted: a version 1 signature, which has no counter,
	// where the listener requires one (accept_proxy_replay_window:
	// required).
	ErrSignatureUncounted = errors.New("PROXY header signature has no counter (version 1), and the listener requires one")
	// ErrReplayed: the relay socket's counter was taken before, or is older
	// than its window (ReplayWindow).
	ErrReplayed = errors.New("PROXY header counter was taken from this relay socket before, or is older than its window")
	// ErrCounterAhead: a version 2 counter ahead of its header's time by
	// more than SignatureWindow, which no relay's clock gives.
	ErrCounterAhead = errors.New("PROXY header counter is ahead of the header's time")
	// ErrEndsUnknown: the addresses of the connection or datagram a version
	// 2 signature is bound to are not known.
	ErrEndsUnknown = errors.New("PROXY header signature: the addresses of its connection are not known")
	// ErrSignedBeforeStart: a version 2 datagram header signed before this
	// receiver began, which holds none of the counters taken before then
	// (Trust.SetStart, accept_proxy_clock_skew), or no later than the
	// newest one the receiver before it noted for the header's key
	// (Trust.SetNotes, server.state_dir). That time is the oldest a
	// receiver takes for as long as it runs: one whose clock was ahead
	// when it began, or was set back since the note was made, refuses its
	// relays' headers with this until the clock has passed it.
	ErrSignedBeforeStart = errors.New("PROXY header was signed before this receiver started, or no later than the newest one taken before it (a copy of an earlier datagram; a relay whose clock runs behind: accept_proxy_clock_skew; or the receiver's clock was set back: until it has passed that time, the way to take the relays' datagrams is a new key)")
	// ErrSignedPastNote: a version 2 datagram header signed later than the
	// note that is to outlive this receiver reaches for the header's key
	// (KeyNote.Noted, server.state_dir). Taken now, it would be in no note
	// if the receiver were killed before the next one is written. The
	// note is extended at once, to past the header's time (KeyNote.Past):
	// a datagram the relay signs within that passes.
	ErrSignedPastNote = errors.New("PROXY header was signed past the time noted in server.state_dir so far: the note is extended at once, to 5 s past this header's time (a relay whose clock runs more than 4 s ahead of this receiver's: set its clock; the first datagram after the clock was set forward, or with a new key)")
)

// Ends are the two ends of the connection, or of the datagram, that carries
// a header, as each side sees them: the relay's socket and the receiver's
// (the address and port the relay sends to). A version 2 signature is bound
// to them.
type Ends struct {
	Relay, Receiver netip.AddrPort
}

// valid reports whether both ends are known.
func (e Ends) valid() bool { return e.Relay.IsValid() && e.Receiver.IsValid() }

// addrPortOf returns the address and port of a TCP or UDP address; zero
// (an end that is not known) for any other.
func addrPortOf(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.TCPAddr:
		if v != nil {
			return v.AddrPort()
		}
	case *net.UDPAddr:
		if v != nil {
			return v.AddrPort()
		}
	}
	return netip.AddrPort{}
}

// RelayEnds returns the ends of a connection (or connected socket) the relay
// opened to the receiver: its own address is the relay's.
func RelayEnds(local, remote net.Addr) Ends {
	return Ends{Relay: addrPortOf(local), Receiver: addrPortOf(remote)}
}

// ReceiverEnds returns the ends of a connection the receiver accepted from
// the relay: its peer is the relay.
func ReceiverEnds(local, remote net.Addr) Ends {
	return Ends{Relay: addrPortOf(remote), Receiver: addrPortOf(local)}
}

// Sign returns the signature TLV for header h (as the receiver will parse it)
// and payload (nil for a stream), made with key at now.
func Sign(key []byte, h *proxyproto.Header, payload []byte, now time.Time) (proxyproto.TLV, error) {
	ts := uint64(now.Unix())
	mac, err := signatureMAC(key, h, ts, payload)
	if err != nil {
		return proxyproto.TLV{}, err
	}
	v := make([]byte, signatureLen)
	v[0] = signatureVersion
	binary.BigEndian.PutUint64(v[1:9], ts)
	copy(v[9:], mac)
	return proxyproto.TLV{Type: SignatureTLV, Value: v}, nil
}

// SignFrom returns the version 2 signature TLV for header h (as the receiver
// will parse it) and payload (nil for a stream), made with key at now for
// the connection or datagram with the ends ends, as its relay socket's
// header number counter.
func SignFrom(key []byte, h *proxyproto.Header, payload []byte, now time.Time, ends Ends, counter uint64) (proxyproto.TLV, error) {
	if !ends.valid() {
		return proxyproto.TLV{}, ErrEndsUnknown
	}
	ts := uint64(now.Unix())
	mac, err := signatureMACv2(key, h, ts, counter, ends, payload)
	if err != nil {
		return proxyproto.TLV{}, err
	}
	v := make([]byte, signatureV2Len)
	v[0] = signatureV2
	binary.BigEndian.PutUint64(v[1:9], ts)
	binary.BigEndian.PutUint64(v[9:17], counter)
	copy(v[17:], mac)
	return proxyproto.TLV{Type: SignatureTLV, Value: v}, nil
}

// Verify checks that h carries a version 1 signature made at most
// SignatureWindow from now with one of keys over h and payload (nil for a
// stream).
func Verify(h *proxyproto.Header, keys [][]byte, payload []byte, now time.Time) error {
	v, err := signatureValue(h)
	if err != nil {
		return err
	}
	if len(v) != signatureLen || v[0] != signatureVersion {
		return ErrSignatureMalformed
	}
	return verifyV1(h, keys, payload, now, v)
}

// VerifyFrom checks that h carries a signature made at most SignatureWindow
// from now with one of keys over h and payload (nil for a stream). A version
// 2 signature must have been made for ends, the ends of the connection or
// datagram the header came in, and its counter may not be ahead of its time:
// the counter is returned, with counted true. A version 1 signature has no
// counter and is bound to no connection: counted false.
func VerifyFrom(h *proxyproto.Header, keys [][]byte, payload []byte, now time.Time, ends Ends) (counter uint64, counted bool, err error) {
	c, _, err := verifyFrom(h, keys, payload, now, ends, nil)
	return c.Counter, c.Counted, err
}

// Count is what a version 2 signature gives a receiver for the window of
// its relay socket: the header's counter, and the time it was signed at
// (unix seconds). The zero value is a version 1 signature's, which has
// neither.
type Count struct {
	Counter uint64
	Time    uint64
	Counted bool
}

// verifyFrom is VerifyFrom for a receiver that takes no version 2 signature
// made with keys[i] before notBefore[i] (unix nanoseconds; 0, or a nil
// notBefore: any time passes): such a header is refused with
// ErrSignedBeforeStart. key is the index of the key a version 2 signature
// was made with.
func verifyFrom(h *proxyproto.Header, keys [][]byte, payload []byte, now time.Time, ends Ends, notBefore []int64) (c Count, key int, err error) {
	v, err := signatureValue(h)
	if err != nil {
		return Count{}, 0, err
	}
	switch {
	case len(v) == signatureLen && v[0] == signatureVersion:
		return Count{}, 0, verifyV1(h, keys, payload, now, v)
	case len(v) == signatureV2Len && v[0] == signatureV2:
	default:
		return Count{}, 0, ErrSignatureMalformed
	}
	ts, counter := binary.BigEndian.Uint64(v[1:9]), binary.BigEndian.Uint64(v[9:17])
	if expired(ts, now) {
		return Count{}, 0, ErrSignatureExpired
	}
	if !ends.valid() {
		return Count{}, 0, ErrEndsUnknown
	}
	for i, k := range keys {
		mac, err := signatureMACv2(k, h, ts, counter, ends, payload)
		if err != nil {
			return Count{}, 0, fmt.Errorf("%w: %v", ErrSignatureMalformed, err)
		}
		if hmac.Equal(mac, v[17:]) {
			// A relay's counter starts at its clock in nanoseconds and goes
			// up by one a header: it cannot pass that clock, which signed
			// ts. One that does would hold its socket's window above every
			// counter the relay sends next.
			if counter > (ts+uint64(SignatureWindow/time.Second))*uint64(time.Second) {
				return Count{}, 0, ErrCounterAhead
			}
			// The relay's own header, signed before this receiver began,
			// or no later than the newest one the receiver before it
			// noted for this key: refused however long ago that was,
			// since it passes its time check again whenever the
			// receiver's clock is set back to it. (ts is within
			// SignatureWindow of now, so it fits in nanoseconds; as in
			// the time check, a header's time stands for the start of its
			// second.) Looked at once the signature holds: what is
			// refused for it is a relay's, not anyone's who can send from
			// its address.
			if notBefore != nil && int64(ts)*int64(time.Second) < notBefore[i] {
				return Count{}, 0, ErrSignedBeforeStart
			}
			return Count{Counter: counter, Time: ts, Counted: true}, i, nil
		}
	}
	return Count{}, 0, ErrSignatureInvalid
}

// signatureValue returns the value of h's (first) signature TLV.
func signatureValue(h *proxyproto.Header) ([]byte, error) {
	tlvs, err := h.TLVs()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignatureMalformed, err)
	}
	for _, t := range tlvs {
		if t.Type == SignatureTLV {
			return t.Value, nil
		}
	}
	return nil, ErrSignatureMissing
}

// verifyV1 checks the version 1 signature value v of h.
func verifyV1(h *proxyproto.Header, keys [][]byte, payload []byte, now time.Time, v []byte) error {
	ts := binary.BigEndian.Uint64(v[1:9])
	if expired(ts, now) {
		return ErrSignatureExpired
	}
	for _, k := range keys {
		mac, err := signatureMAC(k, h, ts, payload)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSignatureMalformed, err)
		}
		if hmac.Equal(mac, v[9:]) {
			return nil
		}
	}
	return ErrSignatureInvalid
}

// expired reports whether a signature made at the unix time ts is outside
// SignatureWindow either side of now.
func expired(ts uint64, now time.Time) bool {
	d := now.Sub(time.Unix(int64(ts), 0))
	return d > SignatureWindow || d < -SignatureWindow
}

// SignHeader adds a version 1 stream signature TLV to h, computed over h as
// the receiver will parse it.
func SignHeader(h *proxyproto.Header, key []byte, now time.Time) error {
	return signHeader(h, func(parsed *proxyproto.Header) (proxyproto.TLV, error) { return Sign(key, parsed, nil, now) })
}

// SignHeaderFrom adds a version 2 stream signature TLV to h, computed over h
// as the receiver will parse it, for the connection with the ends ends (its
// counter is 0: a stream has one header).
func SignHeaderFrom(h *proxyproto.Header, key []byte, now time.Time, ends Ends) error {
	return signHeader(h, func(parsed *proxyproto.Header) (proxyproto.TLV, error) {
		return SignFrom(key, parsed, nil, now, ends, 0)
	})
}

func signHeader(h *proxyproto.Header, sign func(parsed *proxyproto.Header) (proxyproto.TLV, error)) error {
	raw, err := h.Format()
	if err != nil {
		return err
	}
	parsed, err := proxyproto.Read(bufioReader(raw))
	if err != nil {
		return fmt.Errorf("parse own PROXY header: %w", err)
	}
	t, err := sign(parsed)
	if err != nil {
		return err
	}
	tlvs, err := h.TLVs()
	if err != nil {
		return err
	}
	return h.SetTLVs(append(tlvs, t))
}

// SignedHeaderBytes returns header (a complete PROXY v2 header as written)
// with a version 1 signature TLV for payload appended, its length field
// updated.
func SignedHeaderBytes(header []byte, key []byte, payload []byte, now time.Time) ([]byte, error) {
	h, err := proxyproto.Read(bufioReader(header))
	if err != nil {
		return nil, fmt.Errorf("parse own PROXY header: %w", err)
	}
	t, err := Sign(key, h, payload, now)
	if err != nil {
		return nil, err
	}
	return AppendTLV(header, t)
}

// SignedHeaderBytesFrom is SignedHeaderBytes with a version 2 signature, for
// the datagram with the ends ends, as its relay socket's header number
// counter.
func SignedHeaderBytesFrom(header []byte, key []byte, payload []byte, now time.Time, ends Ends, counter uint64) ([]byte, error) {
	h, err := proxyproto.Read(bufioReader(header))
	if err != nil {
		return nil, fmt.Errorf("parse own PROXY header: %w", err)
	}
	t, err := SignFrom(key, h, payload, now, ends, counter)
	if err != nil {
		return nil, err
	}
	return AppendTLV(header, t)
}

// AppendTLV appends t to a complete PROXY v2 header and updates its length.
func AppendTLV(header []byte, t proxyproto.TLV) ([]byte, error) {
	if len(header) < 16 {
		return nil, errors.New("PROXY v2 header too short")
	}
	n := int(binary.BigEndian.Uint16(header[14:16])) + 3 + len(t.Value)
	if n > 0xFFFF || len(t.Value) > 0xFFFF {
		return nil, errors.New("PROXY v2 header too long")
	}
	out := make([]byte, 0, len(header)+3+len(t.Value))
	out = append(out, header...)
	out = append(out, byte(t.Type), byte(len(t.Value)>>8), byte(len(t.Value)))
	out = append(out, t.Value...)
	binary.BigEndian.PutUint16(out[14:16], uint16(n))
	return out, nil
}

func signatureMAC(key []byte, h *proxyproto.Header, ts uint64, payload []byte) ([]byte, error) {
	m := hmac.New(sha256.New, key)
	m.Write(signatureDomain)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], ts)
	m.Write(b[:])
	if err := writeHeaderParts(m, h); err != nil {
		return nil, err
	}
	m.Write(payload)
	return m.Sum(nil), nil
}

func signatureMACv2(key []byte, h *proxyproto.Header, ts, counter uint64, ends Ends, payload []byte) ([]byte, error) {
	m := hmac.New(sha256.New, key)
	m.Write(signatureDomainV2)
	var b [16 + 2 + 16 + 2]byte
	binary.BigEndian.PutUint64(b[:8], ts)
	m.Write(b[:8])
	binary.BigEndian.PutUint64(b[:8], counter)
	m.Write(b[:8])
	m.Write(appendEnd(appendEnd(b[:0], ends.Relay), ends.Receiver))
	if err := writeHeaderParts(m, h); err != nil {
		return nil, err
	}
	m.Write(payload)
	return m.Sum(nil), nil
}

// appendEnd appends what a signature covers of one end: its address in 16
// bytes (IPv4 in IPv4-mapped form, whichever form it came in; no zone) and
// its port.
func appendEnd(dst []byte, e netip.AddrPort) []byte {
	a := e.Addr().Unmap().As16()
	dst = append(dst, a[:]...)
	return binary.BigEndian.AppendUint16(dst, e.Port())
}

// writeHeaderParts writes what a signature covers of h: the transport
// protocol byte, the source address and port, the destination address and
// port (16 bytes each address, IPv4 in IPv4-mapped form).
func writeHeaderParts(m io.Writer, h *proxyproto.Header) error {
	srcIP, srcPort, err := addrParts(h.SourceAddr)
	if err != nil {
		return fmt.Errorf("source: %w", err)
	}
	dstIP, dstPort, err := addrParts(h.DestinationAddr)
	if err != nil {
		return fmt.Errorf("destination: %w", err)
	}
	var b [2]byte
	m.Write([]byte{byte(h.TransportProtocol)})
	m.Write(srcIP)
	binary.BigEndian.PutUint16(b[:], srcPort)
	m.Write(b[:])
	m.Write(dstIP)
	binary.BigEndian.PutUint16(b[:], dstPort)
	m.Write(b[:])
	return nil
}

// NextCounter returns the counter of the next header a relay socket signs
// in version 2, kept in c (zero: the socket has signed none): the clock in
// nanoseconds (now) for its first header, one more for each after it.
// Safe for concurrent use.
func NextCounter(c *atomic.Uint64, now time.Time) uint64 {
	for {
		n := c.Load()
		next := n + 1
		if n == 0 {
			next = uint64(now.UnixNano())
		}
		if c.CompareAndSwap(n, next) {
			return next
		}
	}
}

// ReplayWindow is what a receiver keeps of one relay socket's counters
// (accept_proxy_replay_window): the highest it took, and which of the 63
// below that it took, as IPsec and WireGuard keep theirs. A datagram that
// arrives out of order within those 64 passes; a counter taken before, or
// older than that, does not. The zero value has taken none.
type ReplayWindow struct {
	top, seen uint64 // bit i of seen: counter top-i was taken
	started   bool
}

// Take reports whether counter c is new to the window, and notes it when it
// is.
func (w *ReplayWindow) Take(c uint64) bool {
	switch {
	case !w.started:
		w.top, w.seen, w.started = c, 1, true
		return true
	case c > w.top:
		if d := c - w.top; d < 64 {
			w.seen = w.seen<<d | 1
		} else {
			w.seen = 1
		}
		w.top = c
		return true
	}
	d := w.top - c
	if d >= 64 || w.seen&(1<<d) != 0 {
		return false
	}
	w.seen |= 1 << d
	return true
}

func addrParts(a net.Addr) (net.IP, uint16, error) {
	var ip net.IP
	var port int
	switch v := a.(type) {
	case *net.TCPAddr:
		ip, port = v.IP, v.Port
	case *net.UDPAddr:
		ip, port = v.IP, v.Port
	default:
		return nil, 0, fmt.Errorf("unsupported address %T", a)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil, 0, errors.New("no IP address")
	}
	return ip16, uint16(port), nil
}

func bufioReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }
