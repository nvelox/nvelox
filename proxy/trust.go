package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"

	"nvelox/core/acl"
)

// Trust decides, per inbound connection, whether an inbound PROXY protocol
// v2 header is believed and its source used as the real client. Only peers
// whose address is in one of the configured accept_proxy_from CIDRs are
// trusted; everyone else (direct clients, attackers) has any inbound PROXY
// header ignored. Over TCP the handshake proves the peer address, so only a
// listed peer can name a client. Over UDP the source address of a datagram
// can be forged: a UDP relay may be listed only where the network drops
// packets that claim its address from anywhere else (see accept_proxy_from
// in nvelox.example.yaml). An empty list trusts nobody.
//
// One Trust serves every path: TCP and UDP listeners, and the HTTP
// listeners (plain, TLS, on the event loops and on net/http).
type Trust struct {
	nets []*net.IPNet // nil/empty => trust nobody
	// state: what a header is checked against (trustState). Replaced as a
	// whole by SetKeys, SetStart and SetClockSkew, which are never called
	// two at once (the engine calls them at its start and under its
	// reload lock).
	state atomic.Pointer[trustState]
	// counted (accept_proxy_replay_window: required): the signature must
	// have a counter, which only version 2 has. Set by a reload.
	counted atomic.Bool
}

// A receiver keeps the counters it took in memory (ReplayWindow): one that
// has just begun holds none, and a copy of a datagram that was signed
// before, and taken by the process before it, would pass once wherever its
// time check lets it: for SignatureWindow after it was signed, and again
// whenever the receiver's clock is set back to it. So a receiver refuses a
// datagram's version 2 header signed more than its clock skew before it
// began, for as long as it runs: its start, by its clock as read then, is
// the oldest time it takes. A receiver whose clock was ahead when it began,
// and was set right afterwards, therefore refuses its relays' datagrams
// until the clock has passed the time it showed at the start.
const (
	// DefaultClockSkew is how far a relay's clock may run behind the
	// receiver's when accept_proxy_clock_skew is not set. A header's time
	// is in whole seconds, so one signed right after the start can carry a
	// time up to a second before it: with one second, a relay whose clock
	// agrees with the receiver's loses nothing.
	DefaultClockSkew = time.Second
	// MaxClockSkew is the largest accept_proxy_clock_skew: a header older
	// than SignatureWindow fails its time check, whatever the skew.
	MaxClockSkew = SignatureWindow
)

// trustState is one reading of what a trusted peer's header is checked
// against: a header is checked against keys and a start that belong
// together, with one load.
type trustState struct {
	// keys (accept_proxy_key_file): a trusted peer's header must carry a
	// valid signature made with one of them. None: headers need no
	// signature. Replaced by a reload (rotation).
	keys     [][]byte
	macPools []*sync.Pool
	// start is when the receiver began to take headers, by the system's
	// clock as read then (the clock a header's signed time is compared
	// with); skew is accept_proxy_clock_skew. The zero start is long ago:
	// nothing is refused for it. A reload keeps the start and sets the
	// skew.
	start time.Time
	skew  time.Duration
	// notes (server.state_dir): where the receiver notes, for each of its
	// keys, what is to outlive it (KeyNote). Nil: nothing is noted.
	notes func(KeyID) KeyNote
	// notBefore[i] is the time (unix nanoseconds) a datagram's version 2
	// header signed with keys[i] must have been signed at or after: the
	// start less the skew, or one second past the time the receiver
	// before this one noted for the key, whichever is later; whatever the
	// system's clock reads now and however long the receiver has run. 0:
	// any time. Worked out when one of them is set, not for each
	// datagram.
	notBefore []int64
	// note[i] is where what is taken with keys[i] is noted (KeyNote). Nil:
	// nothing is noted.
	note []KeyNote
}

// KeyID names a signing key in a note that outlives the process, without
// giving the key away: the first bytes of an HMAC made with the key.
type KeyID [16]byte

// KeyIDOf returns the KeyID of key.
func KeyIDOf(key []byte) KeyID {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("nvelox PROXY v2 replay note v1"))
	var id KeyID
	copy(id[:], m.Sum(nil))
	return id
}

// KeyNote is what a receiver notes for one of its keys, to outlive it. A
// receiver keeps the counters it took in memory, and its start is read
// from a clock that may have been set back before it: what the receiver
// before it took after that time would be new to it. With the note, a
// receiver takes no datagram signed with the key at or before the newest
// time the receiver before it took one of.
//
// The note is to hold however the receiver ends, killed too. So it is
// kept ahead of what is taken: Noted is the time the note that outlives
// the receiver holds already, and a datagram signed past it is not taken
// before the note reaches it (Past).
type KeyNote struct {
	// Newest is the newest signed time (unix seconds) of the datagram
	// headers this receiver took with the key: it raises it.
	Newest *atomic.Uint64
	// Floor is the newest time the receiver before this one noted for the
	// key (0: none).
	Floor uint64
	// Noted is the time (unix seconds) the note that outlives this
	// receiver holds for the key by now. Nil: no datagram waits for the
	// note.
	Noted *atomic.Uint64
	// Past is told of a datagram signed past Noted, at signed (unix
	// seconds): it has the note reach that time, and reports whether the
	// datagram is taken without waiting for it (the note cannot be
	// written). Nil: it is not taken.
	Past func(signed uint64) bool
}

// current returns the state of p; of a Trust that NewTrust did not build
// (it trusts nobody), no keys and the zero start with DefaultClockSkew.
func (p *Trust) current() trustState {
	if p != nil {
		if s := p.state.Load(); s != nil {
			return *s
		}
	}
	return trustState{skew: DefaultClockSkew}
}

// set replaces the state of p by its present one as change leaves it.
func (p *Trust) set(change func(s *trustState)) {
	s := p.current()
	change(&s)
	s.start = s.start.Round(0)
	var started int64
	if !s.start.IsZero() {
		started = s.start.UnixNano() - int64(s.skew)
	}
	s.notBefore, s.note, s.macPools = make([]int64, len(s.keys)), nil, make([]*sync.Pool, len(s.keys))
	if s.notes != nil {
		s.note = make([]KeyNote, len(s.keys))
	}
	for i, k := range s.keys {
		s.notBefore[i] = started
		s.macPools[i] = newHMACPool(k)
		if s.notes == nil {
			continue
		}
		note := s.notes(KeyIDOf(k))
		s.note[i] = note
		if past := int64(note.Floor+1) * int64(time.Second); note.Floor != 0 && past > started {
			s.notBefore[i] = past
		}
	}
	p.state.Store(&s)
}

// processBegan is the origin of Elapsed.
var processBegan = time.Now()

// Elapsed returns how long this process had run at t, a value of time.Now:
// by the monotonic clock, which setting the system's clock does not move.
func Elapsed(t time.Time) time.Duration { return t.Sub(processBegan) }

// NewTrust builds a Trust for the accept_proxy_from CIDRs and the signing
// keys (nil: headers need no signature). It begins now (SetStart), with
// DefaultClockSkew.
func NewTrust(cidrs []string, keys [][]byte) *Trust {
	p := &Trust{nets: acl.ParseCIDRList(cidrs)}
	p.set(func(s *trustState) { s.start = time.Now() })
	p.SetKeys(keys)
	return p
}

// SetStart sets when this receiver began, by the system's clock: the start
// of its process, which a reload does not change.
func (p *Trust) SetStart(at time.Time) {
	p.set(func(s *trustState) { s.start = at })
}

// SetClockSkew sets how far a relay's clock may run behind this receiver's
// (accept_proxy_clock_skew).
func (p *Trust) SetClockSkew(d time.Duration) {
	p.set(func(s *trustState) { s.skew = d })
}

// SetNotes sets where this receiver notes what is to outlive it
// (server.state_dir): of is asked for each key the receiver has, now and
// whenever its keys are set. Nil: nothing is noted.
func (p *Trust) SetNotes(of func(KeyID) KeyNote) {
	p.set(func(s *trustState) { s.notes = of })
}

// Start returns when this receiver began, by the system's clock as read
// then.
func (p *Trust) Start() time.Time { return p.current().start }

// ClockSkew returns how far a relay's clock may run behind this receiver's.
func (p *Trust) ClockSkew() time.Duration { return p.current().skew }

// SetKeys replaces the signing keys (nil: headers need no signature).
func (p *Trust) SetKeys(keys [][]byte) {
	if len(keys) == 0 {
		keys = nil
	}
	p.set(func(s *trustState) { s.keys = keys })
}

// SetReplayWindow sets whether a signed header must carry a counter
// (accept_proxy_replay_window: required) or passes without one too, a
// version 1 signature (when_present).
func (p *Trust) SetReplayWindow(required bool) { p.counted.Store(required) }

// ReplayWindowRequired reports whether a signed header must carry a counter.
func (p *Trust) ReplayWindowRequired() bool { return p != nil && p.counted.Load() }

// Keys returns the signing keys, nil when headers need no signature. (It
// is asked for every relayed datagram: one load, and nothing copied.)
func (p *Trust) Keys() [][]byte {
	if p != nil {
		if s := p.state.Load(); s != nil {
			return s.keys
		}
	}
	return nil
}

// VerifyFrom checks a trusted peer's header h, which came in a datagram or
// on a stream with the ends ends: with keys configured it must name that
// transport (a signed stream header sent again as a datagram is refused)
// and carry a valid signature over payload (the datagram after the header;
// nil for a stream), made for those ends when it has a counter (version
// 2). It returns that counter and the time it was signed at, for the relay
// socket's window; a version 1 signature has none (Counted false) and
// passes only while the window is not required. A datagram's version 2
// header signed before this receiver began is refused for as long as the
// receiver runs (SetStart): a stream has no window to have lost, its one
// header is bound to its connection. Where the receiver notes what is to
// outlive it (SetNotes), such a header signed past the note is refused
// until the note reaches it (ErrSignedPastNote). Without keys every header
// passes, uncounted.
func (p *Trust) VerifyFrom(h *proxyproto.Header, payload []byte, datagram bool, ends Ends) (Count, error) {
	if s := p.signed(); s != nil {
		return p.verify(s, h, payload, datagram, ends, time.Now())
	}
	return Count{}, nil
}

// VerifyFromAt is VerifyFrom at the time now of the system's clock, for a
// caller that has read it and goes by the same reading afterwards (the
// HTTP/3 pins).
func (p *Trust) VerifyFromAt(h *proxyproto.Header, payload []byte, datagram bool, ends Ends, now time.Time) (Count, error) {
	if s := p.signed(); s != nil {
		return p.verify(s, h, payload, datagram, ends, now)
	}
	return Count{}, nil
}

// signed returns the state of p when its headers must be signed, nil when
// they need no signature: the one load of the state a header costs.
func (p *Trust) signed() *trustState {
	if p == nil {
		return nil
	}
	if s := p.state.Load(); s != nil && len(s.keys) > 0 {
		return s
	}
	return nil
}

// verify is VerifyFrom against the state s, at the time now of the
// system's clock.
func (p *Trust) verify(s *trustState, h *proxyproto.Header, payload []byte, datagram bool, ends Ends, now time.Time) (Count, error) {
	if datagram {
		if !h.TransportProtocol.IsDatagram() {
			return Count{}, fmt.Errorf("%w: its transport protocol is not the connection's", ErrSignatureMalformed)
		}
	} else if h.Command == proxyproto.LOCAL {
		if h.TransportProtocol != proxyproto.UNSPEC {
			return Count{}, fmt.Errorf("%w: signed LOCAL header must use UNSPEC transport", ErrSignatureMalformed)
		}
	} else if !h.TransportProtocol.IsStream() {
		return Count{}, fmt.Errorf("%w: its transport protocol is not the connection's", ErrSignatureMalformed)
	}
	var notBefore []int64
	if datagram {
		notBefore = s.notBefore
	}
	c, key, err := verifyFromPooled(h, s.keys, s.macPools, payload, now, ends, notBefore)
	if err == nil && !c.Counted && p.counted.Load() {
		return Count{}, ErrSignatureUncounted
	}
	if err == nil && datagram && c.Counted && s.note != nil {
		if n := &s.note[key]; n.Newest != nil {
			// Taken only where the note that outlives this receiver
			// holds its time already: a receiver that is killed leaves
			// a note for whatever it took.
			if n.Noted != nil && c.Time > n.Noted.Load() && (n.Past == nil || !n.Past(c.Time)) {
				return Count{}, ErrSignedPastNote
			}
			raise(n.Newest, c.Time)
		}
	}
	return c, err
}

// raise makes *n at least to.
func raise(n *atomic.Uint64, to uint64) {
	for {
		cur := n.Load()
		if to <= cur || n.CompareAndSwap(cur, to) {
			return
		}
	}
}

// Enabled reports whether any peer is trusted.
func (p *Trust) Enabled() bool { return p != nil && len(p.nets) > 0 }

// Nets returns the trusted networks.
func (p *Trust) Nets() []*net.IPNet {
	if p == nil {
		return nil
	}
	return p.nets
}

// Trusts reports whether addr (the immediate TCP/UDP peer) is an allowed
// inbound-PROXY sender. Safe on a nil receiver / empty list (false).
func (p *Trust) Trusts(addr net.Addr) bool {
	if !p.Enabled() || addr == nil {
		return false
	}
	return p.TrustsIP(IPOf(addr))
}

// TrustsIP is Trusts for an address already taken apart.
func (p *Trust) TrustsIP(ip net.IP) bool {
	if !p.Enabled() || ip == nil {
		return false
	}
	for _, n := range p.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IPOf returns the IP of a TCP, UDP or "host:port" address.
func IPOf(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return net.ParseIP(addr.String())
		}
		return net.ParseIP(host)
	}
}

// Why a trusted relay's connection is closed on a listener that requires
// its header (the reason label of nvelox_proxy_header_rejected_total).
const (
	RefusedMissing   = "missing"   // the stream starts with something else
	RefusedMalformed = "malformed" // a header that does not parse, is cut short, or names no stream client
	RefusedSignature = "signature" // keys are set and the signature is absent or wrong
	RefusedTimeout   = "timeout"   // the header did not complete in time
	RefusedReplayed  = "replayed"  // a datagram whose relay socket's counter was taken before, or is too old (ReplayWindow)
	// NothingSent is not a refusal: the relay closed its connection, or
	// stayed silent to the limit, without sending a byte (a TCP health
	// check, a spare connection). Such a connection is closed like any
	// client's that sends nothing: it is not counted and not logged.
	NothingSent = "nothing sent"
)

// ErrNotStream: the header names a datagram's client, or no address.
var ErrNotStream = errors.New("proxy protocol: the header names no stream client")

// StreamClient turns what a trusted relay sent at the start of a stream
// with the ends ends (the result of ReadStreamHeader or ParseStreamStrict)
// into the client's address. It returns nil and no
// reason for a LOCAL header (the relay speaks for itself: it is the
// client), and nil with a reason when the connection is to be closed; cause
// is then the error behind the reason, for the log (which signature check
// failed, what the read returned).
func (p *Trust) StreamClient(hdr *proxyproto.Header, err error, ends Ends) (client *net.TCPAddr, reason string, cause error) {
	var ne net.Error
	switch {
	case err == nil:
	case errors.Is(err, ErrNothingSent):
		return nil, NothingSent, err
	case errors.Is(err, ErrNoHeader):
		return nil, RefusedMissing, err
	case errors.As(err, &ne) && ne.Timeout():
		return nil, RefusedTimeout, err
	default:
		return nil, RefusedMalformed, err
	}
	if hdr == nil {
		if p.signed() != nil {
			return nil, RefusedSignature, ErrSignatureMissing
		}
		return nil, "", nil // LOCAL
	}
	if hdr.Command == proxyproto.LOCAL {
		if p.signed() != nil {
			if _, verr := p.VerifyFrom(hdr, nil, false, ends); verr != nil {
				return nil, RefusedSignature, verr
			}
		}
		return nil, "", nil
	}
	ta, ok := hdr.SourceAddr.(*net.TCPAddr)
	if !ok || ta.IP == nil {
		return nil, RefusedMalformed, ErrNotStream
	}
	if _, verr := p.VerifyFrom(hdr, nil, false, ends); verr != nil {
		return nil, RefusedSignature, verr
	}
	return ta, "", nil
}

// V2Signature is the 12-byte PROXY protocol v2 magic prefix.
var V2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// maxV2Header bounds a v2 header: 16 bytes and the 16-bit length they give.
const maxV2Header = 16 + 65535

// Errors of ReadStreamHeader and ParseStreamStrict: what a trusted relay
// sent is not a usable PROXY v2 header.
var (
	// ErrNoHeader: the stream does not start with a PROXY v2 header.
	ErrNoHeader = errors.New("proxy protocol: no v2 header from a trusted relay")
	// ErrBadHeader: the header is malformed.
	ErrBadHeader = errors.New("proxy protocol: malformed v2 header")
	// ErrNothingSent: the connection ended, or its read gave up at the
	// deadline, before the relay sent a single byte (a TCP health check,
	// a spare connection). Nothing was refused.
	ErrNothingSent = errors.New("proxy protocol: the relay sent nothing")
)

// validV2Prefix validates bytes 12 (version + command) and 13 (address family
// + transport protocol) of a PROXY protocol v2 header.
func validV2Prefix(verCmd, famProto byte) bool {
	cmd := proxyproto.ProtocolVersionAndCommand(verCmd)
	if cmd != proxyproto.LOCAL && cmd != proxyproto.PROXY {
		return false
	}
	switch proxyproto.AddressFamilyAndProtocol(famProto) {
	case proxyproto.UNSPEC:
		return cmd == proxyproto.LOCAL
	case proxyproto.TCPv4, proxyproto.UDPv4,
		proxyproto.TCPv6, proxyproto.UDPv6,
		proxyproto.UnixStream, proxyproto.UnixDatagram:
		return true
	default:
		return false
	}
}

func parseUnixName(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func parseRawTLVs(raw []byte) ([]proxyproto.TLV, error) {
	var stack [4]proxyproto.TLV
	tlvs := stack[:0]
	for i := 0; i < len(raw); {
		if len(raw)-i < 3 {
			return nil, proxyproto.ErrTruncatedTLV
		}
		typ := proxyproto.PP2Type(raw[i])
		l := int(binary.BigEndian.Uint16(raw[i+1 : i+3]))
		i += 3
		if i+l > len(raw) {
			return nil, proxyproto.ErrTruncatedTLV
		}
		tlvs = append(tlvs, proxyproto.TLV{Type: typ, Value: raw[i : i+l]})
		i += l
	}
	return tlvs, nil
}

const maxV2HeaderLen = 4096

// parseV2Direct parses a complete PROXY protocol v2 header directly from data
// without allocating a bufio.Reader. data must begin with V2Signature and have
// length >= 16 + payloadLen.
func parseV2Direct(data []byte) (*proxyproto.Header, error) {
	if len(data) < 16 || !validV2Prefix(data[12], data[13]) {
		return nil, ErrBadHeader
	}
	cmd := proxyproto.ProtocolVersionAndCommand(data[12])
	tp := proxyproto.AddressFamilyAndProtocol(data[13])
	payloadLen := int(binary.BigEndian.Uint16(data[14:16]))
	if 16+payloadLen > maxV2HeaderLen || len(data) < 16+payloadLen {
		return nil, ErrBadHeader
	}
	body := data[16 : 16+payloadLen]

	h := &proxyproto.Header{
		Version:           2,
		Command:           cmd,
		TransportProtocol: tp,
	}

	var tlvOff int
	switch tp {
	case proxyproto.UNSPEC:
		tlvOff = 0
	case proxyproto.TCPv4:
		if len(body) < 12 {
			return nil, ErrBadHeader
		}
		var ips [8]byte
		copy(ips[:], body[:8])
		h.SourceAddr = &net.TCPAddr{IP: net.IP(ips[0:4]), Port: int(binary.BigEndian.Uint16(body[8:10]))}
		h.DestinationAddr = &net.TCPAddr{IP: net.IP(ips[4:8]), Port: int(binary.BigEndian.Uint16(body[10:12]))}
		tlvOff = 12
	case proxyproto.UDPv4:
		if len(body) < 12 {
			return nil, ErrBadHeader
		}
		var ips [8]byte
		copy(ips[:], body[:8])
		h.SourceAddr = &net.UDPAddr{IP: net.IP(ips[0:4]), Port: int(binary.BigEndian.Uint16(body[8:10]))}
		h.DestinationAddr = &net.UDPAddr{IP: net.IP(ips[4:8]), Port: int(binary.BigEndian.Uint16(body[10:12]))}
		tlvOff = 12
	case proxyproto.TCPv6:
		if len(body) < 36 {
			return nil, ErrBadHeader
		}
		var ips [32]byte
		copy(ips[:], body[:32])
		h.SourceAddr = &net.TCPAddr{IP: net.IP(ips[0:16]), Port: int(binary.BigEndian.Uint16(body[32:34]))}
		h.DestinationAddr = &net.TCPAddr{IP: net.IP(ips[16:32]), Port: int(binary.BigEndian.Uint16(body[34:36]))}
		tlvOff = 36
	case proxyproto.UDPv6:
		if len(body) < 36 {
			return nil, ErrBadHeader
		}
		var ips [32]byte
		copy(ips[:], body[:32])
		h.SourceAddr = &net.UDPAddr{IP: net.IP(ips[0:16]), Port: int(binary.BigEndian.Uint16(body[32:34]))}
		h.DestinationAddr = &net.UDPAddr{IP: net.IP(ips[16:32]), Port: int(binary.BigEndian.Uint16(body[34:36]))}
		tlvOff = 36
	case proxyproto.UnixStream, proxyproto.UnixDatagram:
		if len(body) < 216 {
			return nil, ErrBadHeader
		}
		network := "unix"
		if tp == proxyproto.UnixDatagram {
			network = "unixgram"
		}
		h.SourceAddr = &net.UnixAddr{Net: network, Name: parseUnixName(body[0:108])}
		h.DestinationAddr = &net.UnixAddr{Net: network, Name: parseUnixName(body[108:216])}
		tlvOff = 216
	default:
		return nil, ErrBadHeader
	}

	if tlvOff < len(body) {
		tlvs, err := parseRawTLVs(body[tlvOff:])
		if err != nil {
			return nil, ErrBadHeader
		}
		if err := h.SetTLVs(tlvs); err != nil {
			return nil, ErrBadHeader
		}
	}
	return h, nil
}

// ParseStreamStrict parses a PROXY v2 header at the start of buf, the bytes
// read so far from a trusted relay, for listeners that require one. It
// returns done=false while more bytes are needed. Once done: consumed is
// the header's length; hdr is the parsed header (including for LOCAL so
// callers can verify HMAC TLVs when signing keys are configured); err is
// ErrNoHeader when the stream starts with anything else and ErrBadHeader for
// a header that does not parse or names no source.
func ParseStreamStrict(buf []byte) (done bool, hdr *proxyproto.Header, consumed int, err error) {
	n := min(len(buf), len(V2Signature))
	if !bytes.Equal(buf[:n], V2Signature[:n]) {
		return true, nil, 0, ErrNoHeader
	}
	if len(buf) < 16 {
		return false, nil, 0, nil
	}
	total := 16 + (int(buf[14])<<8 | int(buf[15]))
	if len(buf) < total {
		return false, nil, 0, nil
	}
	h, perr := parseV2Direct(buf[:total])
	if perr != nil || h == nil {
		return true, nil, total, ErrBadHeader
	}
	if h.Command == proxyproto.LOCAL {
		return true, h, total, nil
	}
	if h.SourceAddr == nil {
		return true, nil, total, ErrBadHeader
	}
	return true, h, total, nil
}

// ParseDatagramStrict parses the PROXY v2 header a trusted relay puts at the
// start of every datagram it relays. A datagram is whole: there is no
// "more bytes needed". It returns the header and its length, or
// ErrNoHeader when the datagram starts with anything else and ErrBadHeader
// for a header that is cut short, does not parse, or names no datagram
// client (a LOCAL header, a stream one): a relayed datagram without a
// client to attribute it to is not served.
func ParseDatagramStrict(data []byte) (hdr *proxyproto.Header, consumed int, err error) {
	if len(data) < len(V2Signature) || !bytes.Equal(data[:len(V2Signature)], V2Signature) {
		return nil, 0, ErrNoHeader
	}
	if len(data) < 16 {
		return nil, 0, ErrBadHeader
	}
	total := 16 + (int(data[14])<<8 | int(data[15]))
	if len(data) < total {
		return nil, 0, ErrBadHeader
	}
	h, perr := parseV2Direct(data[:total])
	if perr != nil || h == nil || h.Command != proxyproto.PROXY || !h.TransportProtocol.IsDatagram() {
		return nil, total, ErrBadHeader
	}
	if ua, ok := h.SourceAddr.(*net.UDPAddr); !ok || ua.IP == nil {
		return nil, total, ErrBadHeader
	}
	return h, total, nil
}

// ReadStreamHeader reads exactly one PROXY v2 header from r, a trusted
// relay's connection, and nothing after it (the bytes that follow belong
// to TLS or HTTP). Results as ParseStreamStrict; ErrNothingSent when the
// read ended before the first byte, and any other read error as it is.
func ReadStreamHeader(r io.Reader) (hdr *proxyproto.Header, err error) {
	var buf [16]byte
	// The magic, as it arrives: a stream that starts with anything else is
	// recognised at its first bytes, without waiting for twelve of them (a
	// peer that sent a short message and waits for the answer would wait
	// for the whole header limit).
	for got := 0; got < len(V2Signature); {
		n, err := r.Read(buf[got:len(V2Signature)])
		got += n
		if !bytes.Equal(buf[:got], V2Signature[:got]) {
			return nil, ErrNoHeader // whatever came, it is no header
		}
		if err != nil && got < len(V2Signature) {
			switch {
			case got == 0:
				return nil, ErrNothingSent
			case err == io.EOF:
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	if _, err := io.ReadFull(r, buf[len(V2Signature):]); err != nil {
		return nil, err
	}
	// Validate version/command and address-family/protocol before allocating
	// up to 64 KiB for the header body.
	if !validV2Prefix(buf[12], buf[13]) {
		return nil, ErrBadHeader
	}
	total := 16 + (int(buf[14])<<8 | int(buf[15]))
	if total > maxV2HeaderLen {
		// Drain without allocating up to 64 KiB: returns io.ErrUnexpectedEOF
		// if the stream ends short (matching ParseStreamStrict's done=false),
		// or ErrBadHeader once the full oversized header has arrived.
		if _, err := io.CopyN(io.Discard, r, int64(total-len(buf))); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		return nil, ErrBadHeader
	}
	full := make([]byte, total)
	copy(full, buf[:])
	if _, err := io.ReadFull(r, full[16:]); err != nil {
		return nil, err
	}
	_, hdr, _, err = ParseStreamStrict(full)
	return hdr, err
}
