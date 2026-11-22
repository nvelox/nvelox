package httpproxy

// HTTP/3 through a relay, and the clocks. A relay socket's window of
// counters is kept with its pin. The pin used to go 60 s after the
// socket's last datagram and the window with it: by the system's clock on
// the quic-go path, by the loop's clock on the loops. A header passes its
// time check by the system's clock, which can be set: back, and a header
// passes for longer or again; forward and back again, and what looked long
// ago is not. The window is kept while a header it took can pass, and
// leaves the time of its newest header behind for its relay's address
// when it goes, as on the udp listeners (core's relayWindows).

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nvelox/ngx/web"

	"nvelox/proxy"
)

// h3Clocks are the two clocks, in seconds: the system's, which set moves,
// and the one that cannot be set.
type h3Clocks struct{ wall, since int64 }

func (c *h3Clocks) pass(s int64) { c.wall += s; c.since += s }
func (c *h3Clocks) set(by int64) { c.wall += by }
func (c h3Clocks) now() h3Time {
	return h3Time{wall: c.wall * int64(time.Second), since: c.since * int64(time.Second)}
}

const h3SignedAt = 1_800_000_000 // when the tests' headers are signed (unix seconds)

var h3ClockServer = netip.MustParseAddrPort("192.0.2.1:443")

// h3Relayed is a datagram of the relay socket from that names client,
// signed at the time signed (unix seconds) with counter.
func h3Relayed(t *testing.T, from netip.AddrPort, client string, signed int64, counter uint64) []byte {
	t.Helper()
	src, err := net.ResolveUDPAddr("udp", client)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := proxy.WriteProxyHeaderV2(&b, src, net.UDPAddrFromAddrPort(h3ClockServer)); err != nil {
		t.Fatal(err)
	}
	payload := []byte("a QUIC packet")
	hdr, err := proxy.SignedHeaderBytesFrom(b.Bytes(), h3RelayKey, payload, time.Unix(signed, 0), proxy.Ends{Relay: from, Receiver: h3ClockServer}, counter)
	if err != nil {
		t.Fatal(err)
	}
	return append(hdr, payload...)
}

// relayedAt is relayed at the time at of the two clocks.
func (c *h3RelayConn) relayedAt(tr *proxy.Trust, from, to netip.AddrPort, data []byte, at h3Time) ([]byte, string, error) {
	hdr, payload, reason, cause := h3RelayParse(tr, data)
	if reason != "" {
		return nil, reason, cause
	}
	return c.verified(tr, from, to, hdr, payload, at)
}

// relayedAt is Datagram for a trusted relay's datagram, at the time at of
// the two clocks.
func (h fastHost) relayedAt(state *any, tr *proxy.Trust, from netip.AddrPort, to web.Dest, d []byte, at h3Time) ([]byte, netip.AddrPort, bool) {
	hdr, payload, reason, cause := h3RelayParse(tr, d)
	if reason != "" {
		h.g.proxyRejected(net.UDPAddrFromAddrPort(from), reason, cause)
		return nil, netip.AddrPort{}, false
	}
	return h.verified(state, tr, from, to, hdr, payload, at)
}

// h3Path is one of the two paths a relay's HTTP/3 datagram takes: take
// gives it the datagram d of the relay socket from at the time at of the
// two clocks, and returns why it was dropped ("": passed on to QUIC); pins
// is the table of the socket the datagrams came to.
type h3Path struct {
	take func(from netip.AddrPort, d []byte, at h3Time) string
	pins func() *h3Pins
}

// h3BothPaths runs body on the quic-go path's socket and on a loop's.
func h3BothPaths(t *testing.T, body func(t *testing.T, p h3Path)) {
	t.Run("quic-go", func(t *testing.T) {
		tr := proxy.NewTrust([]string{"127.0.0.0/8"}, [][]byte{h3RelayKey})
		c := newH3RelayConn(nil, nil)
		body(t, h3Path{
			take: func(from netip.AddrPort, d []byte, at h3Time) string {
				_, reason, _ := c.relayedAt(tr, from, h3ClockServer, d, at)
				return reason
			},
			pins: func() *h3Pins { return &c.h3Pins },
		})
	})
	t.Run("loops", func(t *testing.T) {
		pki := newCAPKI(t, "h3-relay-clock-ca")
		site := h3RelaySite(t, pki, "127.0.0.0/8", nil)
		name := site.Listener.Name
		h := fastHost{startGroup(t, freeAddr(t), site)}
		var state any
		body(t, h3Path{
			take: func(from netip.AddrPort, d []byte, at h3Time) string {
				before := map[string]uint64{}
				reasons := []string{proxy.RefusedReplayed, proxy.RefusedSignature, h3RelayClientChanged, h3RelayTableFull, proxy.RefusedMissing, proxy.RefusedMalformed}
				for _, r := range reasons {
					before[r] = h3Refusals(name, r)
				}
				if _, _, ok := h.relayedAt(&state, h.g.proxyTrust(), from, web.DestAt(h3ClockServer), d, at); ok {
					return ""
				}
				for _, r := range reasons {
					if h3Refusals(name, r) != before[r] {
						return r
					}
				}
				return "dropped, and not counted"
			},
			pins: func() *h3Pins {
				pins, _ := state.(*h3Pins)
				if pins == nil {
					t.Fatal("the socket has no pins yet")
				}
				return pins
			},
		})
	})
}

// passes reports whether a header signed at signed passes its time check
// by the system's clock at c.
func (c h3Clocks) passes(signed int64) bool {
	d := c.wall - signed
	return d <= int64(proxy.SignatureWindow/time.Second) && d >= -int64(proxy.SignatureWindow/time.Second)
}

// The system's clock is set back after a relay socket's datagram was
// taken. Its pin used to go 60 s after that datagram, with the header it
// took still to pass its time check, or to pass it again: a copy was
// passed on to QUIC.
func TestH3Pins_ClockSetBack(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		for i, back := range []int64{31, 45, 100, 3600} {
			relay := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, byte(10 + i)}), 7000)
			d := h3Relayed(t, relay, "203.0.113.9:4321", h3SignedAt, 5)
			c := h3Clocks{wall: h3SignedAt, since: 500}
			if reason := p.take(relay, d, c.now()); reason != "" {
				t.Fatalf("the datagram: %q", reason)
			}
			c.pass(1)
			c.set(-back)
			copies := 0
			// Every second until the copy can pass no longer, and the
			// pins are swept each time.
			for range back + 40 {
				c.pass(1)
				p.pins().sweep(c.now())
				if !c.passes(h3SignedAt) {
					continue
				}
				copies++
				if _, kept := p.pins().pins[relay]; !kept {
					t.Fatalf("the clock set back by %d s: the pin went %d s after its datagram, while the header it took passes its time check", back, c.since-500)
				}
				if reason := p.take(relay, d, c.now()); reason != proxy.RefusedReplayed {
					t.Fatalf("the clock set back by %d s: %d s after its datagram (by the clock that cannot be set), a copy that passes its time check: %q, want %q",
						back, c.since-500, reason, proxy.RefusedReplayed)
				}
			}
			if copies == 0 {
				t.Fatalf("the clock set back by %d s: the copy never passed its time check, the test showed nothing", back)
			}
			// The pin does not stay for good: once its header can pass no
			// longer it is swept, and leaves the header's time behind.
			c.pass(int64(h3RelayPinTTL/time.Second) + 1)
			p.pins().sweep(c.now())
			if _, kept := p.pins().pins[relay]; kept {
				t.Fatalf("the clock set back by %d s: the pin stayed after the header it took stopped passing its time check", back)
			}
			if got := p.pins().floors.Of(relay.Addr()); got != h3SignedAt {
				t.Fatalf("the clock set back by %d s: the floor of the relay's address is %d, want %d", back, got, int64(h3SignedAt))
			}
		}
	})
}

// The system's clock is set forward, and back again a moment later. By
// that clock every pin looked unused for long, and went, with headers a
// few seconds old still to pass their time check once the clock was
// right again.
func TestH3Pins_ClockSetForwardAndBack(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		relay := netip.MustParseAddrPort("127.0.0.20:7000")
		d := h3Relayed(t, relay, "203.0.113.9:4321", h3SignedAt, 5)
		c := h3Clocks{wall: h3SignedAt, since: 500}
		if reason := p.take(relay, d, c.now()); reason != "" {
			t.Fatalf("the datagram: %q", reason)
		}
		c.pass(1)
		c.set(100)
		c.pass(1)
		p.pins().sweep(c.now())
		c.set(-100)
		c.pass(1)
		if reason := p.take(relay, d, c.now()); reason != proxy.RefusedReplayed {
			t.Fatalf("the clock set forward by 100 s for a second and back: a copy of a datagram taken 3 s ago: %q, want %q", reason, proxy.RefusedReplayed)
		}
		if got := p.pins().floors.Len(); got != 0 {
			t.Fatalf("the clock set forward for a second and back: %d floors were left behind", got)
		}
	})
}

// The system's clock is set back after a pin has gone. The headers its
// window took pass their time check again, and nothing was left of their
// counters. The newest time of a pin's headers outlives it: a pin of its
// relay's address made from then on takes no header that is not newer.
// Another relay's address has no such floor.
func TestH3Pins_ClockSetBackAfterThePinWent(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		relay, other := netip.MustParseAddrPort("127.0.0.30:7000"), netip.MustParseAddrPort("127.0.0.31:7000")
		d := h3Relayed(t, relay, "203.0.113.9:4321", h3SignedAt, 5)
		c := h3Clocks{wall: h3SignedAt, since: 500}
		if reason := p.take(relay, d, c.now()); reason != "" {
			t.Fatalf("the datagram: %q", reason)
		}
		c.pass(int64((h3RelayPinTTL+proxy.SignatureWindow)/time.Second) + 1)
		p.pins().sweep(c.now())
		if _, kept := p.pins().pins[relay]; kept {
			t.Fatal("the clock running on: the pin was not swept once its header could pass no longer")
		}
		c.pass(300)
		c.set(h3SignedAt + 10 - c.wall) // set back to ten seconds after the header was signed
		if reason := p.take(relay, d, c.now()); reason != proxy.RefusedReplayed {
			t.Fatalf("the clock set back after the pin went: a copy that passes its time check again: %q, want %q", reason, proxy.RefusedReplayed)
		}
		if _, there := p.pins().pins[relay]; there {
			t.Fatal("a copy that was refused left a pin: what is dropped leaves nothing behind")
		}
		// From another port of that relay too: the floor is its address's.
		// (A copy cannot come from there: its signature is bound to the
		// socket it came from. What is refused here is what the relay
		// itself signs by a clock that was set back as far.)
		port := netip.AddrPortFrom(relay.Addr(), 7001)
		if reason := p.take(port, h3Relayed(t, port, "203.0.113.9:4321", h3SignedAt, 9), c.now()); reason != proxy.RefusedReplayed {
			t.Fatalf("another socket of the relay, a header as old as the floor: %q, want %q", reason, proxy.RefusedReplayed)
		}
		if reason := p.take(port, h3Relayed(t, port, "203.0.113.9:4321", h3SignedAt+1, 10), c.now()); reason != "" {
			t.Fatalf("another socket of the relay, a header newer than the floor: %q, want it passed on", reason)
		}
		if reason := p.take(other, h3Relayed(t, other, "203.0.113.9:4321", h3SignedAt, 5), c.now()); reason != "" {
			t.Fatalf("a relay whose pins left no floor, a header of the same time: %q, want it passed on", reason)
		}
	})
}

// A pin that the clock holds stands for no client after h3RelayPinTTL, as
// before: its relay socket may be given to another client, whose
// datagrams are taken by the counters the window holds.
func TestH3Pins_AHeldPinFreesItsSocket(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		relay := netip.MustParseAddrPort("127.0.0.40:7000")
		c := h3Clocks{wall: h3SignedAt, since: 500}
		if reason := p.take(relay, h3Relayed(t, relay, "203.0.113.9:4321", c.wall, 5), c.now()); reason != "" {
			t.Fatalf("the datagram: %q", reason)
		}
		c.pass(1)
		c.set(-3600) // both clocks, the receiver's and the relay's
		c.pass(10)
		if reason := p.take(relay, h3Relayed(t, relay, "198.51.100.1:5", c.wall, 6), c.now()); reason != h3RelayClientChanged {
			t.Fatalf("another client on the socket 11 s after its last datagram: %q, want %q", reason, h3RelayClientChanged)
		}
		c.pass(int64(h3RelayPinTTL / time.Second))
		p.pins().sweep(c.now())
		if _, kept := p.pins().pins[relay]; !kept {
			t.Fatal("the clocks set back an hour: the pin went while the header it took can pass its time check again")
		}
		if reason := p.take(relay, h3Relayed(t, relay, "198.51.100.1:5", c.wall, 7), c.now()); reason != "" {
			t.Fatalf("the clocks set back an hour: another client on the socket, %d s after its last datagram: %q, want it passed on", int64(h3RelayPinTTL/time.Second)+10, reason)
		}
		if reason := p.take(relay, h3Relayed(t, relay, "198.51.100.1:5", c.wall, 7), c.now()); reason != proxy.RefusedReplayed {
			t.Fatalf("a copy of the new client's datagram: %q, want %q", reason, proxy.RefusedReplayed)
		}
	})
}

// A full table makes room: the pins unused for more than h3RelayPinTTL
// that a set-back clock holds go, and leave their floors. A new relay
// socket is served, and what a pin that went had taken stays refused.
func TestH3Pins_AFullTableMakesRoom(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		first := netip.MustParseAddrPort("127.0.0.50:7000")
		c := h3Clocks{wall: h3SignedAt, since: 500}
		d := h3Relayed(t, first, "203.0.113.9:4321", c.wall, 5)
		if reason := p.take(first, d, c.now()); reason != "" {
			t.Fatalf("the datagram: %q", reason)
		}
		// The table fills with pins of another relay's sockets, one a
		// client, that took a header at the same time.
		pins := p.pins()
		busy := netip.MustParseAddr("127.0.0.52")
		for port := 1; len(pins.pins) < h3RelayPinsMax; port++ {
			pins.pins[netip.AddrPortFrom(busy, uint16(port))] = h3Pin{client: netip.MustParseAddrPort("203.0.113.1:1"), seen: c.now().since, latest: h3SignedAt}
		}
		fresh := netip.MustParseAddrPort("127.0.0.51:7000")
		if reason := p.take(fresh, h3Relayed(t, fresh, "203.0.113.9:4321", c.wall, 1), c.now()); reason != h3RelayTableFull {
			t.Fatalf("a new relay socket with the table full of pins in use: %q, want %q", reason, h3RelayTableFull)
		}
		// The clocks are set back an hour, and the pins are unused for
		// more than h3RelayPinTTL: the clock holds every one of them.
		c.pass(1)
		c.set(-3600)
		c.pass(int64(h3RelayPinTTL/time.Second) + 1)
		pins.sweep(c.now())
		if len(pins.pins) != h3RelayPinsMax {
			t.Fatalf("the clocks set back an hour: %d of %d pins left after a sweep; a header each of them took can pass again", len(pins.pins), h3RelayPinsMax)
		}
		if reason := p.take(fresh, h3Relayed(t, fresh, "203.0.113.9:4321", c.wall, 2), c.now()); reason != "" {
			t.Fatalf("a new relay socket with the table full of pins the clock holds: %q, want it passed on", reason)
		}
		if len(pins.pins) != 1 {
			t.Fatalf("%d pins left once the table made room, want the new socket's alone", len(pins.pins))
		}
		for _, relay := range []netip.Addr{first.Addr(), busy} {
			if got := pins.floors.Of(relay); got != h3SignedAt {
				t.Fatalf("the floor of relay %v, whose pins made room, is %d, want %d, the time of the headers they took", relay, got, int64(h3SignedAt))
			}
		}
		// The hour comes round: the copy passes its time check again.
		c.set(h3SignedAt + 5 - c.wall)
		if reason := p.take(first, d, c.now()); reason != proxy.RefusedReplayed {
			t.Fatalf("a copy of a datagram whose pin made room: %q, want %q", reason, proxy.RefusedReplayed)
		}
	})
}

// A table that is full of pins in use has no room to find: it is looked
// through for room once in h3RelayFullEvery at most, so that the datagrams
// of relay sockets it has no room for do not each cost a walk through
// 65,536 pins. Room that appears is found at the next look.
func TestH3Pins_AFullTableIsLookedThroughOnceASecond(t *testing.T) {
	h3BothPaths(t, func(t *testing.T, p h3Path) {
		first := netip.MustParseAddrPort("127.0.0.70:7000")
		c := h3Clocks{wall: h3SignedAt, since: 500}
		if reason := p.take(first, h3Relayed(t, first, "203.0.113.9:4321", c.wall, 5), c.now()); reason != "" {
			t.Fatalf("the datagram: %q", reason)
		}
		pins := p.pins()
		busy := netip.MustParseAddr("127.0.0.72")
		for port := 1; len(pins.pins) < h3RelayPinsMax; port++ {
			pins.pins[netip.AddrPortFrom(busy, uint16(port))] = h3Pin{client: netip.MustParseAddrPort("203.0.113.1:1"), seen: c.now().since}
		}
		fresh := netip.MustParseAddrPort("127.0.0.71:7000")
		d := h3Relayed(t, fresh, "203.0.113.9:4321", c.wall, 1)
		if reason := p.take(fresh, d, c.now()); reason != h3RelayTableFull {
			t.Fatalf("a new relay socket with the table full of pins in use: %q, want %q", reason, h3RelayTableFull)
		}
		// Ten pins run out: there would be room now.
		for port := 1; port <= 10; port++ {
			k := netip.AddrPortFrom(busy, uint16(port))
			old := pins.pins[k]
			old.seen -= int64(h3RelayPinTTL) + 1
			pins.pins[k] = old
		}
		half := c.now()
		half.wall += int64(h3RelayFullEvery) / 2
		half.since += int64(h3RelayFullEvery) / 2
		if reason := p.take(fresh, d, half); reason != h3RelayTableFull {
			t.Fatalf("half of h3RelayFullEvery after the table was looked through and found full: %q, want %q (it is not looked through again yet)", reason, h3RelayTableFull)
		}
		if len(pins.pins) != h3RelayPinsMax {
			t.Fatalf("%d pins: the table was looked through again within h3RelayFullEvery", len(pins.pins))
		}
		later := c.now()
		later.wall += int64(h3RelayFullEvery)
		later.since += int64(h3RelayFullEvery)
		if reason := p.take(fresh, d, later); reason != "" {
			t.Fatalf("h3RelayFullEvery after the table was found full, with room in it now: %q, want the datagram passed on", reason)
		}
	})
}

// Both paths give a pin both clocks and the time its header was signed
// at: the quic-go path from one reading of the clock, a loop from its own
// clock and the system's.
func TestH3Pins_ClocksAndSignedTimeReachThePin(t *testing.T) {
	relay := netip.MustParseAddrPort("127.0.0.60:7000")
	tr := proxy.NewTrust([]string{"127.0.0.0/8"}, [][]byte{h3RelayKey})
	c := newH3RelayConn(nil, nil)
	pki := newCAPKI(t, "h3-relay-clock-ca")
	site := h3RelaySite(t, pki, "127.0.0.0/8", nil)
	h := fastHost{startGroup(t, freeAddr(t), site)}
	// A relay whose clock runs three seconds ahead: its time is not the
	// time of arrival.
	signed := time.Now().Add(3 * time.Second)

	earlier := int64(proxy.Elapsed(time.Now()))
	if _, reason, _ := c.relayed(tr, relay, h3ClockServer, h3Relayed(t, relay, "203.0.113.9:4321", signed.Unix(), 5)); reason != "" {
		t.Fatalf("the quic-go path: %q", reason)
	}
	later := int64(proxy.Elapsed(time.Now()))
	if pin := c.pins[relay]; pin.latest != uint64(signed.Unix()) || pin.seen < earlier || pin.seen > later {
		t.Errorf("the quic-go path: the pin's newest time is %d and it was seen at %d; want %d, when its header was signed, and between %d and %d, by the clock that cannot be set",
			pin.latest, pin.seen, signed.Unix(), earlier, later)
	}

	var state any
	const loopClock = 7_000_000_000
	before := time.Now().UnixNano()
	if _, _, ok := h.Datagram(&state, relay, web.DestAt(h3ClockServer), h3Relayed(t, relay, "203.0.113.9:4321", signed.Unix(), 5), loopClock); !ok {
		t.Fatal("a loop: the datagram was dropped")
	}
	pins := state.(*h3Pins)
	if pin := pins.pins[relay]; pin.latest != uint64(signed.Unix()) || pin.seen != loopClock {
		t.Errorf("a loop: the pin's newest time is %d and it was seen at %d; want %d, when its header was signed, and %d, the loop's clock",
			pin.latest, pin.seen, signed.Unix(), int64(loopClock))
	}
	// The pin goes by both: 61 s later by the loop's clock, the system's
	// clock unmoved, its header can pass its time check still.
	late := h3Time{wall: before, since: loopClock + int64(h3RelayPinTTL) + int64(time.Second)}
	pins.sweep(late)
	if _, kept := pins.pins[relay]; !kept {
		t.Error("a loop: the pin went 61 s later by the loop's clock, the system's clock unmoved: its header can pass its time check still")
	}
}

// With server.state_dir, both HTTP/3 paths hold a relay's datagram to the
// note of its key (proxy.KeyNote): one signed past what the note holds is
// dropped as "signature", with the note as the cause; it leaves no pin,
// does not count as taken, and has the note asked for. Once the note
// reaches its time the same datagram is taken, and counts.
func TestH3Relay_ADatagramWaitsForItsNote(t *testing.T) {
	relay := netip.MustParseAddrPort("127.0.0.61:7000")
	pki := newCAPKI(t, "h3-relay-note-ca")
	site := h3RelaySite(t, pki, "127.0.0.0/8", nil)
	h := fastHost{startGroup(t, freeAddr(t), site)}
	const loopClock = 7_000_000_000
	for _, path := range []string{"the quic-go path", "a loop"} {
		now := time.Now()
		var newest, held, asked atomic.Uint64
		held.Store(uint64(now.Unix()) + 5)
		tr := proxy.NewTrust([]string{"127.0.0.0/8"}, [][]byte{h3RelayKey})
		tr.SetNotes(func(proxy.KeyID) proxy.KeyNote {
			return proxy.KeyNote{Newest: &newest, Noted: &held, Past: func(signed uint64) bool {
				asked.Store(signed)
				return false
			}}
		})
		c := newH3RelayConn(nil, nil)
		var state any
		// take hands a relay's datagram to the path: whether it was
		// taken, why not, and the newest time its relay socket's pin
		// holds (0: no pin).
		take := func(signed int64, counter uint64) (taken bool, reason string, cause error, pinned uint64) {
			d := h3Relayed(t, relay, "203.0.113.9:4321", signed, counter)
			if path == "a loop" {
				_, _, taken = h.relayedAt(&state, tr, relay, web.DestAt(h3ClockServer), d, h3Time{wall: now.UnixNano(), since: loopClock})
				if pins, ok := state.(*h3Pins); ok {
					pinned = pins.pins[relay].latest
				}
				return taken, "", nil, pinned
			}
			_, reason, cause = c.relayed(tr, relay, h3ClockServer, d)
			return reason == "", reason, cause, c.pins[relay].latest
		}
		ahead, inStep := now.Unix()+20, now.Unix()
		taken, reason, cause, pinned := take(ahead, 5)
		if taken || pinned != 0 {
			t.Fatalf("%s: a datagram signed 20 s ahead, 15 s past what the note holds: taken %v, its pin holds %d; want it dropped, and no pin", path, taken, pinned)
		}
		if path != "a loop" && (reason != proxy.RefusedSignature || !errors.Is(cause, proxy.ErrSignedPastNote)) {
			t.Fatalf("%s: it was dropped as %q (%v); want as %q, for the note", path, reason, cause, proxy.RefusedSignature)
		}
		if asked.Load() != uint64(ahead) || newest.Load() != 0 {
			t.Fatalf("%s: after it the note was asked for the time %d, and the newest time taken is %d; want %d asked for, and nothing taken", path, asked.Load(), newest.Load(), ahead)
		}
		if taken, _, _, _ := take(inStep, 6); !taken || newest.Load() != uint64(inStep) {
			t.Fatalf("%s: a datagram signed by the clock: taken %v, the newest time taken %d; want it taken and noted", path, taken, newest.Load())
		}
		// The note reaches the time: the datagram that waited is taken.
		held.Store(uint64(ahead) + 5)
		if taken, _, _, pinned := take(ahead, 5); !taken || pinned != uint64(ahead) || newest.Load() != uint64(ahead) {
			t.Fatalf("%s: the datagram again, once the note holds its time: taken %v, its pin holds %d, the newest time taken %d; want it taken, pinned and noted at %d", path, taken, pinned, newest.Load(), ahead)
		}
	}
}
