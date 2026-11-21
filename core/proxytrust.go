package core

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"

	"nvelox/core/logging"
	"nvelox/proxy"
)

// proxyTrust is the accept_proxy_from trust of a listener: the shared
// proxy.Trust (the HTTP listeners use the same one) under the names this
// package's TCP and UDP paths call it by. A nil *proxyTrust trusts nobody.
type proxyTrust struct{ *proxy.Trust }

func newProxyTrust(cidrs []string, keys [][]byte, replayRequired bool, clockSkew time.Duration) *proxyTrust {
	t := proxy.NewTrust(cidrs, keys)
	t.SetReplayWindow(replayRequired)
	t.SetClockSkew(clockSkew)
	return &proxyTrust{t}
}

// shared returns the proxy.Trust (nil for a nil receiver).
func (p *proxyTrust) shared() *proxy.Trust {
	if p == nil {
		return nil
	}
	return p.Trust
}

// setKeys replaces the signing keys (nil: headers need no signature).
func (p *proxyTrust) setKeys(keys [][]byte) { p.Trust.SetKeys(keys) }

// relayDatagram checks the header of a datagram from a trusted relay's
// socket, with the ends ends (proxy.Trust.VerifyFrom): the counter it
// carries and the time it was signed at (Counted false: neither), for the
// window of that relay socket (relayWindows), or the reason the datagram
// is dropped.
func (p *proxyTrust) relayDatagram(h *proxyproto.Header, payload []byte, ends proxy.Ends) (c proxy.Count, drop string) {
	c, err := p.shared().VerifyFrom(h, payload, true, ends)
	switch {
	case err == nil:
		return c, ""
	case errors.Is(err, proxy.ErrSignedBeforeStart):
		return proxy.Count{}, udpDropBeforeStart
	}
	return proxy.Count{}, udpDropBadSignature
}

const (
	// relayWindowKeep is how long the window of a relay socket is kept
	// once no session uses it: a header taken in it passes its time check
	// until proxy.SignatureWindow after it was signed, which may be
	// proxy.SignatureWindow after it was taken.
	relayWindowKeep = 2 * proxy.SignatureWindow
	// relayWindowExpireMax bounds the windows one call looks at, so that no
	// datagram waits for many: each session that ends adds at most one to
	// remove.
	relayWindowExpireMax = 64
	// relayFloorsMax bounds the relay addresses a table keeps a floor of
	// its own for (relayWindows.floors); the ones past it share one.
	relayFloorsMax = 4096
)

// relayTime is a reading of the two clocks the windows go by: the system's
// (wall, unix nanoseconds), which the signed time of a header is compared
// with and which can be set, and the time since the process began (since,
// nanoseconds), which cannot.
type relayTime struct{ wall, since int64 }

// relayNow reads both clocks.
func relayNow() relayTime {
	now := time.Now()
	return relayTime{wall: now.UnixNano(), since: int64(proxy.Elapsed(now))}
}

// relayWindow is the replay window of one relay socket (a trusted peer's
// address and port; accept_proxy_replay_window): the counters of its
// headers that were taken. The sessions of that socket use it one after
// the other.
type relayWindow struct {
	counters proxy.ReplayWindow
	peer     netip.AddrPort
	sessions int   // the sessions that use it
	ended    int64 // when the last of them ended (relayTime.since)
	// latest is the newest signed time (unix seconds) of the headers it
	// took: the window is kept while a header of that time can pass its
	// time check.
	latest uint64
	// floor is the floor of its relay's address (relayWindows.floorOf) as
	// it was when the window was made, or begun anew: a header that is not
	// newer may be a copy of one that a window before this one took, and
	// is refused.
	floor  uint64
	queued bool // it has an entry in relayWindows.idle
}

// take reports whether the header that carries c is new to the window,
// and notes its counter and its time when it is. A header no newer than
// the window's floor is not new.
func (w *relayWindow) take(c proxy.Count) bool {
	if c.Time <= w.floor || !w.counters.Take(c.Counter) {
		return false
	}
	if c.Time > w.latest {
		w.latest = c.Time
	}
	return true
}

// relayWindowUnused reports whether a window whose last session ended at
// ended (relayTime.since) has been unused for more than relayWindowKeep at
// now: by the clock that cannot be set, so that a system clock set
// forward, and back again later, takes no window with it.
func relayWindowUnused(now relayTime, ended int64) bool {
	return now.since-ended > int64(relayWindowKeep)
}

// over reports whether w, which no session uses, has nothing left to
// refuse at now. Two things must hold. It has been unused for more than
// relayWindowKeep (relayWindowUnused). And no header it took can pass its
// time check, now or later, by the system's clock: when that clock is set
// back, a header passes for longer, or again, and the window stays for as
// long.
func (w *relayWindow) over(now relayTime) bool {
	return relayWindowUnused(now, w.ended) &&
		now.wall > int64(w.latest)*int64(time.Second)+int64(proxy.SignatureWindow)
}

// relayWindows holds the windows of the relay sockets one event loop, or
// one listener socket, serves. A window outlives the sessions that used
// it: the session that took a header may end long before a copy of that
// header stops passing its time check (no answer from the server, a
// failure, a refusal), and the copy would begin a new session. A window is
// made for the first counted header of a relay socket, so only a relay
// that has the key adds one. Not safe for concurrent use.
type relayWindows struct {
	m map[netip.AddrPort]*relayWindow
	// floors: for a relay's address, the newest signed time (unix seconds)
	// of the headers taken by its windows that have gone, or begun anew.
	// Their counters are forgotten, so a window of that address made from
	// then on takes no header that is not newer (relayWindow.floor): a
	// header is bound to its relay's address, so a copy can only come as
	// from there. A window goes only when the system's clock is more than
	// proxy.SignatureWindow past its newest header (relayWindow.over), so
	// while that clock runs on, a floor is below every header that passes
	// its time check and refuses nothing. It refuses when the clock has
	// been set back to a time the relay's windows that went had headers
	// of: a copy of one of those, and with it what that relay signs by a
	// clock set back as far, until its clock is past the floor. One
	// relay's floor is nothing to another's: a relay whose clock was never
	// set is not refused for one whose clock was.
	floors map[netip.Addr]uint64
	// floor is the same for the addresses floors has no room for
	// (relayFloorsMax): it holds for every address.
	floor uint64
	// idle: the windows whose sessions all ended, about in the order the
	// last one did. A window has one entry at most, however many sessions
	// end: the list grows with the relay sockets, not with the sessions
	// (a flood of sessions that are refused at once ends one each). A window
	// used again since its entry was made is put back, at its later end,
	// when the entry comes up.
	idle []idleWindow
}

type idleWindow struct {
	w     *relayWindow
	ended int64 // relayTime.since
}

// attach returns the window of the relay socket at peer for a session that
// takes its counters from now on. A window that is over (relayWindow.over)
// starts empty: what it held passes its time check no longer.
func (t *relayWindows) attach(peer netip.AddrPort, now relayTime) *relayWindow {
	if t.m == nil {
		t.m = make(map[netip.AddrPort]*relayWindow)
	}
	w := t.m[peer]
	switch {
	case w == nil:
		w = &relayWindow{peer: peer, floor: t.floorOf(peer)}
		t.m[peer] = w
	case w.sessions == 0 && w.over(now):
		t.forget(w)
		w.counters, w.latest, w.floor = proxy.ReplayWindow{}, 0, t.floorOf(peer)
	}
	w.sessions++
	t.expire(now)
	return w
}

// floorOf returns the floor of the relay socket peer: its address's, or
// the shared one where that is higher.
func (t *relayWindows) floorOf(peer netip.AddrPort) uint64 {
	return max(t.floors[peer.Addr().Unmap()], t.floor)
}

// forget notes that the counters w took are about to be forgotten: the
// newest time of its headers goes into the floor of its relay's address,
// or into the shared one when the table keeps relayFloorsMax addresses
// already.
func (t *relayWindows) forget(w *relayWindow) {
	if w.latest == 0 {
		return // it took no header
	}
	a := w.peer.Addr().Unmap()
	f, known := t.floors[a]
	switch {
	case known || len(t.floors) < relayFloorsMax:
		if w.latest > f {
			if t.floors == nil {
				t.floors = make(map[netip.Addr]uint64)
			}
			t.floors[a] = w.latest
		}
	case w.latest > t.floor:
		t.floor = w.latest
	}
}

// detach: a session that used w is over.
func (t *relayWindows) detach(w *relayWindow, now relayTime) {
	w.sessions--
	w.ended = now.since
	if w.sessions == 0 && !w.queued {
		w.queued = true
		t.idle = append(t.idle, idleWindow{w, now.since})
	}
	t.expire(now)
}

// expire removes, oldest first, the windows that are over
// (relayWindow.over): it looks at relayWindowExpireMax entries at most,
// each once.
func (t *relayWindows) expire(now relayTime) {
	for n := min(len(t.idle), relayWindowExpireMax); n > 0; n-- {
		e := t.idle[0]
		if !relayWindowUnused(now, e.ended) {
			return
		}
		t.idle[0] = idleWindow{}
		t.idle = t.idle[1:]
		w := e.w
		w.queued = false
		switch {
		case w.sessions > 0:
			// In use: queued again when its last session ends.
		case w.ended != e.ended:
			// Used again since, and idle again from a later end: put
			// back at that end (behind entries that may be older; a
			// window goes at most relayWindowKeep late, never early).
			w.queued = true
			t.idle = append(t.idle, idleWindow{w, w.ended})
		case !w.over(now):
			// Unused for long enough, but the system's clock was set
			// back since it took its newest header, which can pass its
			// time check still, or again: kept, and looked at again
			// when the list has come round.
			w.queued = true
			t.idle = append(t.idle, e)
		case t.m[w.peer] == w:
			t.forget(w)
			delete(t.m, w.peer)
		}
	}
}

func (p *proxyTrust) enabled() bool { return p.shared().Enabled() }

// trusts reports whether addr (the immediate TCP/UDP peer) is an allowed
// inbound-PROXY sender. Safe on a nil receiver / empty list (returns false).
func (p *proxyTrust) trusts(addr net.Addr) bool { return p.shared().Trusts(addr) }

func ipOf(addr net.Addr) net.IP { return proxy.IPOf(addr) }

// relayClient reads the PROXY v2 header a trusted relay's TCP connection
// must start with, waiting at most wait, and returns the client it names:
// the relay's own address for a LOCAL header (the relay speaks for itself,
// as in its health checks). It reads the header's bytes and not one more:
// what follows belongs to the session (or to the TLS handshake).
//
// A reason is returned instead when the connection is to be closed: the
// stream starts with something else (proxy.RefusedMissing), the header does
// not parse or is cut short (RefusedMalformed), did not complete in time
// (RefusedTimeout) or, with accept_proxy_key_file, is not validly signed
// (RefusedSignature). Nothing is guessed: a relay is never taken for the
// client of bytes it relays. proxy.NothingSent (the relay closed or stayed
// silent without sending a byte) closes the connection too, but is no
// refusal.
//
// cause is the error behind a reason, for the log.
func (p *proxyTrust) relayClient(c net.Conn, wait time.Duration) (client net.Addr, reason string, cause error) {
	c.SetReadDeadline(time.Now().Add(wait))
	hdr, err := proxy.ReadStreamHeader(c)
	c.SetReadDeadline(time.Time{})
	named, reason, cause := p.shared().StreamClient(hdr, err, proxy.ReceiverEnds(c.LocalAddr(), c.RemoteAddr()))
	if reason != "" {
		return nil, reason, cause
	}
	if named == nil {
		return c.RemoteAddr(), "", nil // LOCAL
	}
	return named, "", nil
}

// proxyRefusals counts the trusted relays' connections closed for their
// PROXY header (nvelox_proxy_header_rejected_total{listener,reason}, the
// counter of the HTTP listeners) and logs them, at most one line a second.
type proxyRefusals struct {
	lastLog atomic.Int64 // unix nanos
}

// proxyRefused records that relay's connection to listener l was closed for
// reason, with the error behind it (relayClient). proxy.NothingSent is no
// refusal and is not recorded.
func (e *Engine) proxyRefused(l *ListenerConfig, relay net.Addr, reason string, cause error) {
	if reason == proxy.NothingSent {
		return
	}
	if e.Metrics != nil {
		e.Metrics.GetCounter("nvelox_proxy_header_rejected_total", map[string]string{"listener": l.Name, "reason": reason}).Inc()
	}
	now := time.Now().UnixNano()
	if last := e.proxyRefusals.lastLog.Load(); now-last >= int64(time.Second) && e.proxyRefusals.lastLog.CompareAndSwap(last, now) {
		logging.Warn("[PROXY] listener %s: connection from relay %s refused (%s): %v", l.Name, ipStrOf(relay), reason, cause)
	}
}

// parseInboundProxyV2Datagram reads the PROXY v2 header of a datagram, for
// UDP listeners. A UDP datagram is atomic — the whole PROXY-v2 header is
// present in this one datagram or it isn't, so there is no cross-read
// reassembly (no "need more bytes" state).
//
// Returns:
//   - isProxy=false              => not a PROXY-v2 datagram (raw payload); forward
//     as-is, keep the peer addr (consumed=0, src=nil).
//   - isProxy=true, src!=nil, consumed=N => a valid PROXY (non-LOCAL) header: src
//     is the real client; drop the first N bytes before forwarding the payload.
//   - isProxy=true, src=nil, consumed=N  => malformed/LOCAL header: still strip N
//     bytes (don't leak them as payload) but fall back to the peer addr.
func parseInboundProxyV2Datagram(data []byte) (src net.Addr, consumed int, isProxy bool) {
	hdr, consumed, isProxy := parseInboundProxyV2DatagramHeader(data)
	if hdr != nil {
		src = hdr.SourceAddr
	}
	return src, consumed, isProxy
}

// parseInboundProxyV2DatagramHeader is parseInboundProxyV2Datagram returning
// the parsed header (nil when there is no usable one) for a signature check.
// A usable header names a datagram's client by an IP address
// (proxy.ParseDatagramStrict): a LOCAL header, one for a stream, and one
// with a source that is no IP address (AF_UNIX) name none, and such a
// client would pass every check that goes by address.
func parseInboundProxyV2DatagramHeader(data []byte) (hdr *proxyproto.Header, consumed int, isProxy bool) {
	hdr, consumed, err := proxy.ParseDatagramStrict(data)
	switch {
	case err == nil:
		return hdr, consumed, true
	case errors.Is(err, proxy.ErrNoHeader) || consumed == 0:
		return nil, 0, false // no header, or one cut short: nothing of it is taken off
	}
	return nil, consumed, true
}
