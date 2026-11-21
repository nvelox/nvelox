package core

// The windows and the clocks. A window is removed, or begun anew, once its
// sessions have been over for relayWindowKeep, and a copy of a header it
// took is refused by the header's time check from then on. That check
// goes by the system's clock, which can be set: back, and a header passes
// for longer or again; forward and back again, and what looked long ago is
// not. A window is kept while a header it took can pass.

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/nvelox/ngx/relay"
	"github.com/pires/go-proxyproto"

	"nvelox/config"
	"nvelox/proxy"
)

// stClocks are the two clocks, in seconds: the system's, which set moves,
// and the time since the process began.
type stClocks struct{ wall, since int64 }

func (c *stClocks) pass(s int64) { c.wall += s; c.since += s }
func (c *stClocks) set(by int64) { c.wall += by }
func (c stClocks) now() relayTime {
	return relayTime{wall: c.wall * int64(time.Second), since: c.since * int64(time.Second)}
}

// stRelayed is a relay socket's datagram, signed at the time signed (unix
// seconds) with counter.
type stRelayed struct {
	t       *testing.T
	h       *proxyproto.Header
	payload []byte
	ends    proxy.Ends
	count   proxy.Count
}

func stRelayedAt(t *testing.T, relaySocket string, signed int64, counter uint64) stRelayed {
	t.Helper()
	d := stRelayed{t: t, payload: []byte("a datagram"),
		ends:  proxy.Ends{Relay: netip.MustParseAddrPort(relaySocket), Receiver: netip.MustParseAddrPort("198.51.100.10:9000")},
		count: proxy.Count{Counter: counter, Time: uint64(signed), Counted: true}}
	plain := stUDPDatagramWithProxy(t, "198.51.100.50:4000", "198.51.100.10:9000", nil)
	raw, err := proxy.SignedHeaderBytesFrom(plain, sigKeyA, d.payload, time.Unix(signed, 0), d.ends, counter)
	if err != nil {
		t.Fatal(err)
	}
	if d.h, _, err = proxy.ParseDatagramStrict(append(raw, d.payload...)); err != nil {
		t.Fatal(err)
	}
	return d
}

// passes reports whether the datagram's header passes its time check by
// the system's clock at c.
func (d stRelayed) passes(c stClocks) bool {
	d.t.Helper()
	counter, counted, err := proxy.VerifyFrom(d.h, [][]byte{sigKeyA}, d.payload, time.Unix(c.wall, 0), d.ends)
	switch {
	case errors.Is(err, proxy.ErrSignatureExpired):
		return false
	case err != nil || !counted || counter != d.count.Counter:
		d.t.Fatalf("the test's datagram: counter %d (%v), %v", counter, counted, err)
	}
	return true
}

// arrives is what a listener does with the datagram once its header has
// passed: a session of its relay socket begins, takes the counter in the
// socket's window or refuses the copy, and ends.
func (d stRelayed) arrives(ws *relayWindows, c stClocks) (taken bool) {
	w := ws.attach(d.ends.Relay, c.now())
	taken = w.take(d.count)
	ws.detach(w, c.now())
	return taken
}

// stOtherSocket is a session of another relay socket that begins and ends
// at c: every such call lets the windows remove what is over.
func stOtherSocket(ws *relayWindows, c stClocks) {
	other := netip.MustParseAddrPort("192.0.2.99:4999")
	ws.detach(ws.attach(other, c.now()), c.now())
}

const stSignedAt = 1_800_000_000 // when the tests' headers are signed (unix seconds)

// The system's clock is set back while a session is on. Its window used to
// go 60 s after the session ended by that clock, with the header it took
// still to pass its time check, or to pass it again: a copy was taken.
func TestRelayWindows_ClockSetBack(t *testing.T) {
	const relaySocket = "192.0.2.1:4000"
	peer := netip.MustParseAddrPort(relaySocket)
	d := stRelayedAt(t, relaySocket, stSignedAt, 5)
	for _, back := range []int64{31, 45, 100, 3600} {
		for _, others := range []bool{true, false} { // other sockets' sessions come and go meanwhile, or none does
			passed := 0
			// The copy comes try seconds after the session ended: every
			// second at which it can pass its time check, and some before
			// and after.
			for try := max(1, back-40); try <= back+40; try++ {
				var ws relayWindows
				c := stClocks{wall: stSignedAt, since: 500}
				w := ws.attach(peer, c.now())
				if !w.take(d.count) {
					t.Fatal("the datagram was not taken")
				}
				c.pass(1)
				c.set(-back)
				c.pass(4)
				ws.detach(w, c.now())
				for range try {
					c.pass(1)
					if others {
						stOtherSocket(&ws, c)
					}
				}
				if !d.passes(c) {
					continue
				}
				passed++
				if d.arrives(&ws, c) {
					t.Fatalf("the clock set back by %d s (other sessions meanwhile: %v): a copy that passes its time check %d s after its session ended was taken",
						back, others, try)
				}
			}
			if passed == 0 {
				t.Fatalf("the clock set back by %d s: the copy never passed its time check, the test shows nothing", back)
			}
		}
	}

	// The window does not stay for good: once the clock has passed the time
	// its newest header can pass at, it goes.
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	w := ws.attach(peer, c.now())
	w.take(d.count)
	c.set(-100)
	ws.detach(w, c.now())
	c.pass(100 + int64(proxy.SignatureWindow/time.Second))
	stOtherSocket(&ws, c)
	if ws.m[peer] != w {
		t.Fatal("the window went while the header it took passes its time check")
	}
	c.pass(1)
	if d.passes(c) {
		t.Fatal("the header still passes its time check: the test's times are wrong")
	}
	// (Its entry is behind those that came up meanwhile: relayWindowKeep
	// late at most.)
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	stOtherSocket(&ws, c)
	if _, ok := ws.m[peer]; ok {
		t.Fatal("the window stayed after the header it took stopped passing its time check")
	}
}

// The system's clock is set forward, and back again a little later (a
// time source that was wrong for a moment). While it was forward every
// window looked long unused and went, with headers it took a few seconds
// before: a copy was taken once the clock was right again. A window's 60 s
// are counted by the clock that cannot be set.
func TestRelayWindows_ClockSetForwardAndBack(t *testing.T) {
	d := stRelayedAt(t, "192.0.2.1:4000", stSignedAt, 5)
	for _, forward := range []int64{61, 120, 86400} {
		for stays := int64(1); stays <= 20; stays++ {
			var ws relayWindows
			c := stClocks{wall: stSignedAt, since: 500}
			if !d.arrives(&ws, c) { // its session ends at once
				t.Fatal("the datagram was not taken")
			}
			c.pass(2)
			c.set(forward)
			for range stays {
				c.pass(1)
				stOtherSocket(&ws, c)
				if d.passes(c) {
					t.Fatalf("set forward by %d s, the header passes its time check: the test's times are wrong", forward)
				}
			}
			c.set(-forward)
			c.pass(1)
			if !d.passes(c) {
				t.Fatalf("the clock right again %d s after the datagram: its header does not pass, the test shows nothing", c.wall-stSignedAt)
			}
			if d.arrives(&ws, c) {
				t.Fatalf("the clock set forward by %d s for %d s: a copy was taken once it was right again", forward, stays)
			}
		}
	}
}

// A window notes the newest time of the headers it takes, not of those it
// refuses, and begins anew without it.
func TestRelayWindows_NewestTime(t *testing.T) {
	var ws relayWindows
	peer := netip.MustParseAddrPort("192.0.2.1:4000")
	c := stClocks{wall: stSignedAt, since: 500}
	w := ws.attach(peer, c.now())
	for _, s := range []struct {
		counter, at uint64
		taken       bool
		latest      uint64
	}{
		{5, stSignedAt, true, stSignedAt},
		{6, stSignedAt - 3, true, stSignedAt},     // signed before, arrived after
		{6, stSignedAt + 20, false, stSignedAt},   // a counter taken before: its time is not noted
		{7, stSignedAt + 2, true, stSignedAt + 2}, //
		{1000, stSignedAt + 1, true, stSignedAt + 2},
		{2, stSignedAt + 25, false, stSignedAt + 2}, // older than the window
	} {
		if got := w.take(proxy.Count{Counter: s.counter, Time: s.at, Counted: true}); got != s.taken || w.latest != s.latest {
			t.Fatalf("counter %d signed at %d: taken %v, newest time %d; want %v, %d", s.counter, s.at, got, w.latest, s.taken, s.latest)
		}
	}
	ws.detach(w, c.now())
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	if again := ws.attach(peer, c.now()); again != w || again.latest != 0 || !again.take(proxy.Count{Counter: 5, Time: uint64(c.wall), Counted: true}) {
		t.Fatalf("a window begun anew: the same %v, newest time %d, want none, and its counters free again", again == w, again.latest)
	}
}

// A window the clock holds does not hold up the ones behind it, and has
// one entry in the list however often it comes up.
func TestRelayWindows_HeldByTheClock(t *testing.T) {
	var ws relayWindows
	a, b := netip.MustParseAddrPort("192.0.2.1:4000"), netip.MustParseAddrPort("192.0.2.1:4001")
	c := stClocks{wall: stSignedAt, since: 500}
	held := ws.attach(a, c.now())
	held.take(proxy.Count{Counter: 1, Time: stSignedAt, Counted: true})
	c.set(-3600) // an hour back: its header passes again in an hour
	ws.detach(held, c.now())
	// Another socket, whose relay signs by the clock as it is now.
	wb := ws.attach(b, c.now())
	wb.take(proxy.Count{Counter: 1, Time: uint64(c.wall), Counted: true})
	ws.detach(wb, c.now())

	c.pass(int64(relayWindowKeep/time.Second) + 1)
	stOtherSocket(&ws, c)
	if ws.m[a] != held {
		t.Fatal("the window of a header that passes again in an hour went")
	}
	if _, ok := ws.m[b]; ok {
		t.Fatal("a window behind one that the clock holds was not removed")
	}
	for i := range 1000 {
		c.pass(1)
		stOtherSocket(&ws, c)
		if i%100 == 0 { // a session of its own socket comes and goes
			ws.detach(ws.attach(a, c.now()), c.now())
		}
	}
	if ws.m[a] != held {
		t.Fatal("the window of a header that passes again went")
	}
	if n := len(ws.idle); n > 2 {
		t.Fatalf("%d entries in the list for two windows", n)
	}
	c.pass(3600)
	stOtherSocket(&ws, c)
	if _, ok := ws.m[a]; ok {
		t.Fatal("the window stayed after the clock passed its header's time")
	}
}

// relayNow reads both clocks: the system's, and the time since the process
// began, which is not the system's clock under another name.
func TestRelayNow(t *testing.T) {
	before := time.Now()
	now := relayNow()
	after := time.Now()
	if now.wall < before.UnixNano() || now.wall > after.UnixNano() {
		t.Errorf("the system's clock read %d, want between %d and %d", now.wall, before.UnixNano(), after.UnixNano())
	}
	if now.since < int64(proxy.Elapsed(before)) || now.since > int64(proxy.Elapsed(after)) {
		t.Errorf("the time since the process began read %v, want between %v and %v", time.Duration(now.since), proxy.Elapsed(before), proxy.Elapsed(after))
	}
}

// The time a relay signed its header at reaches its socket's window, on
// both paths: it is what holds the window when the clock is set back.
func TestRelayWindows_SignedTimeReachesTheWindow(t *testing.T) {
	stUDPEngines(t, udpTestRelayWindows_SignedTimeReachesTheWindow)
}

func udpTestRelayWindows_SignedTimeReachesTheWindow(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addr := stFreeUDPAddr(t)
	e := stStart(t, &config.Config{
		Listeners: []config.Listener{{Name: "signed-time", Bind: addr, Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"}},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}, nil)
	relaySock, ends := stRelaySocket(t, addr)
	// A relay whose clock runs three seconds ahead: its time is not the
	// time of arrival.
	signed := time.Now().Add(3 * time.Second)
	stSend(t, relaySock, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.90:4000", addr, []byte("first"), ends, 1000, signed))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "first" {
		t.Fatalf("the relay's datagram: backend got %q (ok=%v)", b, ok)
	}
	if latest, ok := stWindowNewestTime(e, ends.Relay); !ok || latest != uint64(signed.Unix()) {
		t.Fatalf("the window of the relay socket: newest time %d (found %v), want %d, when its header was signed", latest, ok, signed.Unix())
	}
	// An older header taken after it leaves the newest time.
	stSend(t, relaySock, signedUDPDatagramV2At(t, sigKeyA, "198.51.100.90:4000", addr, []byte("second"), ends, 1001, signed.Add(-2*time.Second)))
	if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != "second" {
		t.Fatalf("the relay's second datagram: backend got %q (ok=%v)", b, ok)
	}
	if latest, _ := stWindowNewestTime(e, ends.Relay); latest != uint64(signed.Unix()) {
		t.Fatalf("after an older header: newest time %d, want %d", latest, signed.Unix())
	}
}

// stWindowNewestTime returns the newest signed time in the window of the
// relay socket at peer, on whichever path serves e's udp listeners.
func stWindowNewestTime(e *Engine, peer netip.AddrPort) (latest uint64, ok bool) {
	if u := e.udpFast; u != nil && u.relay != nil {
		var mu sync.Mutex
		u.relay.Each(func(s *relay.UDPSession) { // on the session's loop
			if d := s.Data.(*udpFastSess); d.win != nil && d.win.peer == peer {
				mu.Lock()
				latest, ok = d.win.latest, true
				mu.Unlock()
			}
		})
		return latest, ok
	}
	for _, s := range e.udpSocks {
		s.mu.Lock()
		if w := s.windows.m[peer]; w != nil {
			latest, ok = w.latest, true
		}
		s.mu.Unlock()
	}
	return latest, ok
}
