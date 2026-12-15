package httpproxy

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/pires/go-proxyproto"

	"nvelox/core/logging"
	"nvelox/proxy"
)

// HTTP/3 behind a UDP relay (accept_proxy_from on an https listener with
// http3).
//
// A UDP relay keeps one socket per client and puts a PROXY protocol v2
// header, naming that client, in front of every datagram it passes on.
// QUIC must not see the header, and its answers must go back the way the
// packets came. So the group's QUIC socket is wrapped:
//
//   - A datagram from an address that is not a trusted relay goes to QUIC
//     as it is: a direct client.
//   - A datagram from a trusted relay must start with a header that names
//     a datagram client and is signed over the datagram's payload
//     (accept_proxy_key_file: a UDP source address is forged with one
//     packet, so the address alone proves nothing). The header is taken
//     off, and the relay's own address stays the packet's source: QUIC
//     answers the relay, which answers the client.
//   - The relay's address (its socket for that client) is pinned to the
//     client the header named. A later datagram from it that names another
//     client is dropped: a relay's socket has one client. A header signed
//     with a counter (accept_proxy_replay_window) is bound to both ends of
//     its datagram (the relay's socket, and the address and port it was
//     sent to), and its counter is checked against that socket's window,
//     kept with its pin: a copy of a datagram is dropped. The window is
//     kept while a header it took can pass its time check, and leaves the
//     time of its newest header behind for its relay's address when it
//     goes (h3Pin.over, proxy.Floors): as on the udp listeners, so that a
//     system clock that is set takes no window from under a copy.
//   - Requests of a QUIC connection whose peer is a relay are given the
//     pinned client as their remote address (BindGroup.ServeHTTP), so the
//     access policy, the limits, the log and X-Forwarded-For see the
//     client. A relay's connection with no pin is refused.
//
// Whatever does not pass is dropped and counted
// (nvelox_proxy_header_rejected_total), never passed to QUIC.

const (
	// h3RelayPinTTL: a pin unused for this long no longer says which
	// client its relay socket stands for. It is twice the idle timeout of
	// the quic-go server's connections (30 s), so the connection a pin
	// served there is gone by then. A connection on the loops may live
	// longer (the listener's idle timeout): it keeps the client it began
	// with itself (qconn.relayed). It is also twice proxy.SignatureWindow:
	// while the system's clock runs on, a header a pin took passes its
	// time check no longer by then, and the pin goes with its window of
	// counters. It is counted by a clock that cannot be set; the window
	// stays longer when the system's clock was set back (h3Pin.over).
	h3RelayPinTTL = 60 * time.Second
	// h3RelayPinsMax bounds the pins of one socket. Datagrams of a relay
	// socket that would need one more are dropped.
	h3RelayPinsMax = 1 << 16
	// h3RelaySweepEvery is how often expired pins are removed.
	h3RelaySweepEvery = 15 * time.Second
	// h3RelayFullEvery is how often a full table is looked through for
	// room.
	h3RelayFullEvery = time.Second
	// h3RelayDatagramMax: the largest datagram read, with its header.
	h3RelayDatagramMax = 64 << 10
)

// Why a relay's datagram is dropped, beside the reasons shared with the
// stream listeners.
const (
	h3RelayClientChanged = "client_changed"
	h3RelayTableFull     = "table_full"
)

var errH3RelayClientChanged = errors.New("the relay's socket named another client before")

type h3Pin struct {
	client netip.AddrPort
	seen   int64              // when its last datagram came (h3Time.since)
	replay proxy.ReplayWindow // the relay socket's counters
	// latest is the newest signed time (unix seconds) of the headers the
	// window took: the pin is kept while a header of that time can pass
	// its time check (over).
	latest uint64
	// floor is the floor of its relay's address as it was when the pin
	// was made (h3Pins.floors): a header that is not newer may be a copy
	// of one that a window before this one took, and is refused.
	floor uint64
}

// h3Time is a reading of the two clocks the pins go by: the system's
// (wall, unix nanoseconds), which the signed time of a header is compared
// with and which can be set, and one that cannot be set (since,
// nanoseconds: a loop's clock, or the time since the process began).
type h3Time struct{ wall, since int64 }

// h3Now is h3Time for the quic-go path, from one reading of the clock.
func h3Now(now time.Time) h3Time {
	return h3Time{wall: now.UnixNano(), since: int64(proxy.Elapsed(now))}
}

// take reports whether the header that carries c is new to the pin's
// window, and notes its counter and its time when it is. A header no
// newer than the pin's floor is not new. (The udp listeners' windows do
// the same: core's relayWindow.take.)
func (p *h3Pin) take(c proxy.Count) bool {
	if c.Time <= p.floor || !p.replay.Take(c.Counter) {
		return false
	}
	if c.Time > p.latest {
		p.latest = c.Time
	}
	return true
}

// over reports whether the pin has nothing left to refuse at now. Two
// things must hold. It has been unused for more than h3RelayPinTTL, by
// the clock that cannot be set: a system clock set forward, and back
// again later, takes no pin with it. And no header its window took can
// pass its time check, now or later, by the system's clock: when that
// clock is set back, a header passes for longer, or again, and the window
// stays for as long.
func (p *h3Pin) over(now h3Time) bool {
	return now.since-p.seen > int64(h3RelayPinTTL) &&
		now.wall > int64(p.latest)*int64(time.Second)+int64(proxy.SignatureWindow)
}

// h3Pins is the pin table of one socket: which client each relay socket
// that sends to it stands for. It is not safe for concurrent use: the
// quic-go path's socket guards its table (h3RelayConn.mu), a loop's socket
// is read by its loop alone (web.Relays.Datagram).
type h3Pins struct {
	pins map[netip.AddrPort]h3Pin
	// floors: what the pins that went leave behind for their relays'
	// addresses: a pin made from then on takes no header that is not
	// newer (h3Pin.floor; proxy.Floors).
	floors proxy.Floors
	swept  int64 // h3Time.since
	// full is when the table was last looked through for room and had
	// none (h3Time.since; 0: never): while it stays full it is looked
	// through once in h3RelayFullEvery at most, so that the datagrams of
	// relay sockets it has no room for cost nothing more than that.
	full int64
}

// h3RelayConn is the QUIC socket of a bind group with trusted relays. Only
// the methods quic-go's plain socket path uses are offered, with
// SyscallConn and the buffer setters so that it still sets DF and sizes the
// buffers; ReadMsgUDP is not, on purpose: quic-go would then read past this
// type.
type h3RelayConn struct {
	uc *net.UDPConn
	g  *BindGroup
	// rd reads the socket with where each datagram was sent, which a
	// relay's signed header is bound to.
	rd *proxy.DestReader

	// buf is ReadFrom's scratch. quic-go reads a socket from one goroutine.
	buf []byte

	mu sync.Mutex
	h3Pins
}

func newH3RelayConn(uc *net.UDPConn, g *BindGroup) *h3RelayConn {
	c := &h3RelayConn{uc: uc, g: g, buf: make([]byte, h3RelayDatagramMax)}
	if uc != nil { // (the tests of the pins have no socket)
		c.rd = proxy.NewDestReader(uc, true)
	}
	return c
}

func (c *h3RelayConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, to, err := c.rd.ReadFrom(c.buf)
		if err != nil {
			return 0, nil, err
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		tr := c.g.proxyTrust()
		if !trustsAddr(tr, from.Addr()) {
			return copy(p, c.buf[:n]), net.UDPAddrFromAddrPort(from), nil
		}
		payload, reason, cause := c.relayed(tr, from, to, c.buf[:n])
		if reason != "" {
			c.g.proxyRejected(net.UDPAddrFromAddrPort(from), reason, cause)
			continue
		}
		return copy(p, payload), net.UDPAddrFromAddrPort(from), nil
	}
}

// relayed checks a datagram from the trusted relay socket from, sent to to,
// and returns what follows its header, or why it is dropped. The clock is
// read once, and only for a datagram whose header parses.
func (c *h3RelayConn) relayed(tr *proxy.Trust, from, to netip.AddrPort, data []byte) (payload []byte, reason string, cause error) {
	hdr, payload, reason, cause := h3RelayParse(tr, data)
	if reason != "" {
		return nil, reason, cause
	}
	return c.verified(tr, from, to, hdr, payload, h3Now(time.Now()))
}

// verified checks, at the time at of the two clocks, the signature of the
// header hdr of a datagram from the trusted relay socket from, sent to to,
// and pins the socket to the client it names: it returns payload, what
// follows the header, or why the datagram is dropped.
func (c *h3RelayConn) verified(tr *proxy.Trust, from, to netip.AddrPort, hdr *proxyproto.Header, payload []byte, at h3Time) ([]byte, string, error) {
	client, count, reason, cause := h3RelayVerify(tr, hdr, payload, proxy.Ends{Relay: from, Receiver: to}, time.Unix(0, at.wall))
	if reason != "" {
		return nil, reason, cause
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if reason, cause = c.pin(from, client, at, count); reason != "" {
		return nil, reason, cause
	}
	return payload, "", nil
}

// h3RelayParse parses the header a datagram from a trusted relay's socket
// must begin with (it must name a datagram client) and returns it with
// what follows it, or why the datagram is dropped.
func h3RelayParse(tr *proxy.Trust, data []byte) (hdr *proxyproto.Header, payload []byte, reason string, cause error) {
	hdr, consumed, err := proxy.ParseDatagramStrict(data)
	switch {
	case errors.Is(err, proxy.ErrNoHeader):
		return nil, nil, proxy.RefusedMissing, err
	case err != nil:
		return nil, nil, proxy.RefusedMalformed, err
	}
	// Without keys nothing could tell a relay's datagram from one with a
	// forged source address (the configuration is refused at load; a
	// reload that drops the key file must not open this).
	if len(tr.Keys()) == 0 {
		return nil, nil, proxy.RefusedSignature, proxy.ErrSignatureMissing
	}
	return hdr, data[consumed:], "", nil
}

// h3RelayVerify checks that the header hdr of a relay's datagram, which
// has the ends ends, is signed over payload for those ends, at the time
// now of the system's clock, and returns the client it names, and the
// counter it carries with the time it was signed at (Counted false: none),
// or why the datagram is dropped.
func h3RelayVerify(tr *proxy.Trust, hdr *proxyproto.Header, payload []byte, ends proxy.Ends, now time.Time) (client netip.AddrPort, count proxy.Count, reason string, cause error) {
	count, err := tr.VerifyFromAt(hdr, payload, true, ends, now)
	if err != nil {
		return client, proxy.Count{}, proxy.RefusedSignature, err
	}
	ua := hdr.SourceAddr.(*net.UDPAddr)
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return client, proxy.Count{}, proxy.RefusedMalformed, proxy.ErrBadHeader
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)), count, "", nil
}

// h3RelayHeader is h3RelayParse and h3RelayVerify, one after the other.
func h3RelayHeader(tr *proxy.Trust, data []byte, ends proxy.Ends, now time.Time) (payload []byte, client netip.AddrPort, count proxy.Count, reason string, cause error) {
	hdr, payload, reason, cause := h3RelayParse(tr, data)
	if reason != "" {
		return nil, client, count, reason, cause
	}
	if client, count, reason, cause = h3RelayVerify(tr, hdr, payload, ends, now); reason != "" {
		return nil, client, count, reason, cause
	}
	return payload, client, count, "", nil
}

// pin notes, at the time now, that the relay socket from stands for
// client, or says why its datagram is dropped: the socket named another
// client less than h3RelayPinTTL ago, the table is full, or the header's
// counter (c.Counted) was taken from that relay socket before, is older
// than its window, or its time is no newer than the floor of its relay's
// address. A pin unused for h3RelayPinTTL stands for no client any more,
// and keeps its window until it is over and swept (h3Pin.over,
// h3Pins.sweep). A datagram that is dropped leaves nothing behind.
func (t *h3Pins) pin(from, client netip.AddrPort, now h3Time, c proxy.Count) (reason string, cause error) {
	if t.pins == nil {
		t.pins = make(map[netip.AddrPort]h3Pin)
	}
	if now.since-t.swept >= int64(h3RelaySweepEvery) {
		t.sweep(now)
	}
	pin, ok := t.pins[from]
	switch {
	case ok && now.since-pin.seen < int64(h3RelayPinTTL) && pin.client != client:
		return h3RelayClientChanged, errH3RelayClientChanged
	case !ok && len(t.pins) >= h3RelayPinsMax:
		if t.full == 0 || now.since-t.full >= int64(h3RelayFullEvery) {
			t.sweep(now)
			if len(t.pins) >= h3RelayPinsMax {
				t.evict(now)
			}
			t.full = 0
			if len(t.pins) >= h3RelayPinsMax {
				t.full = max(now.since, 1)
			}
		}
		if len(t.pins) >= h3RelayPinsMax {
			return h3RelayTableFull, nil
		}
	}
	if !ok {
		pin.floor = t.floors.Of(from.Addr())
	}
	if c.Counted && !pin.take(c) {
		return proxy.RefusedReplayed, proxy.ErrReplayed
	}
	pin.client, pin.seen = client, now.since
	t.pins[from] = pin
	return "", nil
}

// trustsAddr is tr.TrustsIP for a netip address, without an allocation
// (it runs for every datagram).
func trustsAddr(tr *proxy.Trust, a netip.Addr) bool {
	if a.Is4() {
		b := a.As4()
		return tr.TrustsIP(b[:])
	}
	b := a.As16()
	return tr.TrustsIP(b[:])
}

// sweep removes the pins that are over (h3Pin.over), and their windows
// with them: the time of each one's newest header stays behind as the
// floor of its relay's address.
func (t *h3Pins) sweep(now h3Time) {
	t.swept = now.since
	for k, p := range t.pins {
		if p.over(now) {
			t.floors.Leave(k.Addr(), p.latest)
			delete(t.pins, k)
		}
	}
}

// evict makes room in a full table: it removes the pins unused for more
// than h3RelayPinTTL that a set-back system clock holds (sweep left them:
// a header they took can pass still). Their floors refuse those headers
// from then on, so no copy passes for it; what their relays sign by a
// clock that was set back as far is refused with them, until that clock
// has passed the floor.
func (t *h3Pins) evict(now h3Time) {
	for k, p := range t.pins {
		if now.since-p.seen > int64(h3RelayPinTTL) {
			t.floors.Leave(k.Addr(), p.latest)
			delete(t.pins, k)
		}
	}
}

// client returns the client pinned to the relay socket at addr.
func (c *h3RelayConn) client(addr netip.AddrPort) (netip.AddrPort, bool) {
	since := int64(proxy.Elapsed(time.Now()))
	c.mu.Lock()
	defer c.mu.Unlock()
	pin, ok := c.pins[addr]
	if !ok || since-pin.seen >= int64(h3RelayPinTTL) {
		return netip.AddrPort{}, false
	}
	return pin.client, true
}

func (c *h3RelayConn) WriteTo(p []byte, addr net.Addr) (int, error) { return c.uc.WriteTo(p, addr) }
func (c *h3RelayConn) Close() error                                 { return c.uc.Close() }
func (c *h3RelayConn) LocalAddr() net.Addr                          { return c.uc.LocalAddr() }
func (c *h3RelayConn) SetDeadline(t time.Time) error                { return c.uc.SetDeadline(t) }
func (c *h3RelayConn) SetReadDeadline(t time.Time) error            { return c.uc.SetReadDeadline(t) }
func (c *h3RelayConn) SetWriteDeadline(t time.Time) error           { return c.uc.SetWriteDeadline(t) }
func (c *h3RelayConn) SyscallConn() (syscall.RawConn, error)        { return c.uc.SyscallConn() }
func (c *h3RelayConn) SetReadBuffer(n int) error                    { return c.uc.SetReadBuffer(n) }
func (c *h3RelayConn) SetWriteBuffer(n int) error                   { return c.uc.SetWriteBuffer(n) }

// h3Client resolves the remote address of an HTTP/3 connection or request:
// the address itself for a direct client, the pinned client for a trusted
// relay's socket. ok is false for a relay's socket that has no pin (its
// requests are refused), and for a relay when the group's QUIC socket was
// not started with relays in mind.
func (g *BindGroup) h3Client(remote netip.AddrPort) (client netip.AddrPort, ok bool) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !trustsAddr(g.proxyTrust(), remote.Addr()) {
		return remote, true
	}
	if g.h3Relay == nil {
		return netip.AddrPort{}, false
	}
	return g.h3Relay.client(remote)
}

// h3ClientAddr is h3Client for a net.Addr (a QUIC connection's remote
// address): the address a PROXY header to a backend names. Nil when there
// is none.
func (g *BindGroup) h3ClientAddr(remote net.Addr) net.Addr {
	ua, ok := remote.(*net.UDPAddr)
	if !ok {
		return remote
	}
	client, ok := g.h3Client(ua.AddrPort())
	if !ok {
		return nil
	}
	return net.UDPAddrFromAddrPort(client)
}

// warnH3RelayNeedsRestart: a reload gave an HTTP/3 group relays to trust,
// but its QUIC socket was opened without the relay layer.
func (g *BindGroup) warnH3RelayNeedsRestart() {
	if g.http3Server != nil && g.h3Relay == nil && g.proxyTrust().Enabled() {
		logging.Warn("[HTTP3] %s: accept_proxy_from was added by a reload: HTTP/3 through relays starts with the next restart (HTTP/1.1 and HTTP/2 through relays work now); datagrams from the relays are not served as HTTP/3 until then", g.addr)
	}
}
