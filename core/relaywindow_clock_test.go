package core

// The windows and the clocks. A window is removed, or begun anew, once its
// sessions have been over for relayWindowKeep, and a copy of a header it
// took is refused by the header's time check from then on. That check
// goes by the system's clock, which can be set: back, and a header passes
// for longer or again; forward and back again, and what looked long ago is
// not. A window is kept while a header it took can pass.

import (
	"errors"
	"math/rand/v2"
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

// The system's clock is set back after a window has gone. The headers it
// took pass their time check again, and nothing was left of their
// counters: a copy was taken. The newest time of a window's headers
// outlives it (relayWindows.floors): a window of its relay's address made
// from then on takes no header that is not newer.
func TestRelayWindows_ClockSetBackAfterTheWindowWent(t *testing.T) {
	const relaySocket = "192.0.2.1:4000"
	peer := netip.MustParseAddrPort(relaySocket)
	d := stRelayedAt(t, relaySocket, stSignedAt, 5)
	keep := int64(relayWindowKeep / time.Second)
	for _, anew := range []bool{false, true} { // the window was removed, or begun anew by its socket's next datagram
		for _, back := range []int64{31, 61, 91, 3600} {
			var ws relayWindows
			c := stClocks{wall: stSignedAt, since: 500}
			if !d.arrives(&ws, c) {
				t.Fatal("the datagram was not taken")
			}
			c.pass(keep + 1)
			if anew {
				if next := stRelayedAt(t, relaySocket, c.wall, 6); !next.passes(c) || !next.arrives(&ws, c) {
					t.Fatal("the socket's next datagram, once its window is over, was not taken")
				}
			} else {
				stOtherSocket(&ws, c)
				if _, ok := ws.m[peer]; ok {
					t.Fatal("the window is still there: the test shows nothing")
				}
			}
			c.set(-back)
			passed := 0
			for range back + 40 {
				if d.passes(c) {
					passed++
					if d.arrives(&ws, c) {
						t.Fatalf("the clock set back by %d s after the window had gone (begun anew: %v): a copy that passes its time check was taken", back, anew)
					}
				}
				c.pass(1)
			}
			if passed == 0 {
				t.Fatalf("the clock set back by %d s: the copy never passed its time check, the test shows nothing", back)
			}
			// The clock is right again: what the relay signs now is taken.
			c.set(back)
			if fresh := stRelayedAt(t, relaySocket, c.wall, 7); !fresh.passes(c) || !fresh.arrives(&ws, c) {
				t.Fatalf("the clock right again after %d s back: the relay's next datagram was not taken", back)
			}
		}
	}

	// Two windows of one relay go, the one with the newer header first (the
	// other socket's session went on for longer): the relay's floor stays
	// at the newer time, and a copy of that header is refused.
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	longer := netip.MustParseAddrPort("192.0.2.1:4001")
	older := stRelayedAt(t, longer.String(), c.wall, 5)
	wl := ws.attach(longer, c.now())
	if !older.passes(c) || !wl.take(older.count) {
		t.Fatal("the datagram of the socket whose session goes on was not taken")
	}
	c.pass(20)
	newer := stRelayedAt(t, relaySocket, c.wall, 5)
	if !newer.passes(c) || !newer.arrives(&ws, c) {
		t.Fatal("the other socket's datagram, 20 s later, was not taken")
	}
	c.pass(1)
	ws.detach(wl, c.now())
	c.pass(keep + 1)
	stOtherSocket(&ws, c)
	if len(ws.m) != 1 {
		t.Fatalf("%d windows left, want the other socket's alone: the test shows nothing", len(ws.m))
	}
	if got := ws.floors.Own(peer.Addr()); got != newer.count.Time {
		t.Fatalf("the relay's floor is %d, want %d, the newest time of the headers of its windows that went", got, newer.count.Time)
	}
	c.set(-45)
	if !newer.passes(c) {
		t.Fatal("the clock set back by 45 s: the copy does not pass its time check, the test shows nothing")
	}
	if newer.arrives(&ws, c) {
		t.Fatal("two windows gone, the one with the newer header first: a copy of that header was taken")
	}
}

// stWindowsRun plays steps events on a few relay sockets: datagrams that
// their relays sign by clocks that follow the receiver's, each up to 25 s
// off its own way, sessions that end, time that passes, and the system's
// clock set, forward only or both ways. After every event each header
// taken so far is sent again: a copy that passes its time check must be
// refused. While the clock is only set forward, a relay's own datagram
// that passes its time check must be taken.
func stWindowsRun(t *testing.T, rng *rand.Rand, steps int, sets []int64) {
	t.Helper()
	sockets := []string{"192.0.2.1:4000", "192.0.2.1:4001", "192.0.2.2:4000", "192.0.2.3:4000", "192.0.2.4:4000"}
	ahead := map[string]int64{sockets[0]: 25, sockets[1]: 24, sockets[2]: -25, sockets[3]: 0, sockets[4]: 10}
	backward := false
	for _, by := range sets {
		backward = backward || by < 0
	}
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	next := map[string]uint64{}     // each socket's last counter
	on := map[string]*relayWindow{} // the session that is on, per socket
	var taken []stRelayed
	for step := range steps {
		what := "time passes"
		switch r := rng.IntN(100); {
		case r < 35:
			what = "a datagram"
			s := sockets[rng.IntN(len(sockets))]
			next[s]++
			d := stRelayedAt(t, s, c.wall+ahead[s]+int64(rng.IntN(5))-2, next[s])
			if !d.passes(c) {
				t.Fatalf("step %d: a datagram signed within 27 s of the clock fails its time check", step)
			}
			w := on[s]
			if w == nil {
				w = ws.attach(d.ends.Relay, c.now())
				on[s] = w
			}
			switch {
			case w.take(d.count):
				taken = append(taken, d)
			case !backward:
				t.Fatalf("step %d: the clock was never set back, and a relay's own datagram (socket %s, counter %d) was refused", step, s, next[s])
			}
		case r < 50:
			what = "a session ends"
			s := sockets[rng.IntN(len(sockets))]
			if w := on[s]; w != nil {
				ws.detach(w, c.now())
				delete(on, s)
			}
		case r < 62 && len(sets) > 0:
			what = "the clock is set"
			c.set(sets[rng.IntN(len(sets))])
		default:
			c.pass(int64(rng.IntN(45)))
		}
		for _, d := range taken {
			if age := c.wall - int64(d.count.Time); age > 40 || age < -40 || !d.passes(c) {
				continue
			}
			again := false
			if w := on[d.ends.Relay.String()]; w != nil {
				again = w.take(d.count)
			} else {
				again = d.arrives(&ws, c)
			}
			if again {
				t.Fatalf("step %d (%s): the header of socket %s with counter %d, signed %d s ago by the clock as it is now, was taken a second time",
					step, what, d.ends.Relay, d.count.Counter, c.wall-int64(d.count.Time))
			}
		}
	}
}

// Whatever the system's clock does, no header is taken twice.
func TestRelayWindows_NoHeaderTwiceWhateverTheClockDoes(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 1121))
	for range 30 {
		stWindowsRun(t, rng, 400, []int64{-7200, -3600, -600, -120, -61, -31, -5, 5, 31, 61, 120, 600, 3600})
	}
}

// While the system's clock is not set back, the floor is below every
// header that passes its time check: a relay's own datagrams are all
// taken, on sockets old and new, also with clocks five seconds apart and
// a clock that is set forward.
func TestRelayWindows_FloorRefusesNothingWhileTheClockRunsOn(t *testing.T) {
	rng := rand.New(rand.NewPCG(1121, 2026))
	for range 15 {
		stWindowsRun(t, rng, 400, nil)
		stWindowsRun(t, rng, 400, []int64{5, 31, 61, 120, 600, 3600})
	}

	// Relays whose clocks run 29 s ahead and 29 s behind, each window gone
	// before the next datagram: each relay's floor follows its own clock.
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	relays := []struct {
		socket string
		ahead  int64
	}{{"192.0.2.1:4000", 29}, {"192.0.2.2:4000", -29}, {"192.0.2.3:4000", 0}}
	counter := uint64(0)
	for round := range 50 {
		signed := c.wall
		for _, s := range relays {
			counter++
			if d := stRelayedAt(t, s.socket, c.wall+s.ahead, counter); !d.passes(c) || !d.arrives(&ws, c) {
				t.Fatalf("round %d: the datagram of a relay whose clock is %d s off was refused (its floor %d, signed at %d)",
					round, s.ahead, ws.floorOf(d.ends.Relay), c.wall+s.ahead)
			}
		}
		c.pass(int64(relayWindowKeep/time.Second) + 1)
		stOtherSocket(&ws, c)
		if len(ws.m) > 1 {
			t.Fatalf("round %d: %d windows left, want the other socket's alone: the test shows nothing", round, len(ws.m))
		}
		for _, s := range relays {
			if got, want := ws.floors.Own(netip.MustParseAddrPort(s.socket).Addr()), uint64(signed+s.ahead); got != want {
				t.Fatalf("round %d: the floor of the relay whose clock is %d s off is %d, want %d, the time of its own header", round, s.ahead, got, want)
			}
		}
	}
	if ws.floors.Shared() != 0 || ws.floors.Len() != len(relays) {
		t.Fatalf("%d floors and a shared one of %d, want one each for the %d relays and none shared", ws.floors.Len(), ws.floors.Shared(), len(relays))
	}
}

// What the floor costs: when the system's clock is set back by more than
// 30 s and a relay's clock goes back with it, that relay's datagrams on a
// window made since are refused until its clock has passed its floor. A
// window of its that was there before any other went goes on, and so does
// another relay: its floor is its own.
func TestRelayWindows_FloorAfterTheClocksWereSetBack(t *testing.T) {
	var ws relayWindows
	a, b := "192.0.2.1:4000", "192.0.2.1:4001"
	c := stClocks{wall: stSignedAt, since: 500}
	// Socket a's session stays on; socket b's window goes.
	wa := ws.attach(netip.MustParseAddrPort(a), c.now())
	if !wa.take(stRelayedAt(t, a, c.wall, 1).count) {
		t.Fatal("socket a's datagram was not taken")
	}
	if !stRelayedAt(t, b, c.wall, 1).arrives(&ws, c) {
		t.Fatal("socket b's datagram was not taken")
	}
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	stOtherSocket(&ws, c)
	relayFloor := func() uint64 { return ws.floorOf(netip.MustParseAddrPort(b)) }
	if relayFloor() != stSignedAt || ws.floors.Shared() != 0 {
		t.Fatalf("the relay's floor is %d (shared: %d), want %d, the time of the header socket b's window took, and none shared", relayFloor(), ws.floors.Shared(), stSignedAt)
	}
	// The clocks are set back an hour: the receiver's and both relays'.
	c.set(-3600)
	if d := stRelayedAt(t, a, c.wall, 2); !d.passes(c) || !wa.take(d.count) {
		t.Fatal("after the clocks were set back: the datagram of a socket whose window was there before was refused")
	}
	if d := stRelayedAt(t, b, c.wall, 2); !d.passes(c) || d.arrives(&ws, c) {
		t.Fatal("after the clocks were set back: a datagram no newer than its relay's floor was taken on a window made since")
	}
	if d := stRelayedAt(t, "192.0.2.9:4000", c.wall, 1); !d.passes(c) || !d.arrives(&ws, c) {
		t.Fatal("after the clocks were set back: a relay none of whose windows had gone was refused for another relay's floor")
	}
	// Once its clock has passed the floor, socket b is taken again.
	c.pass(3600 - int64(relayWindowKeep/time.Second) - 1)
	if d := stRelayedAt(t, b, c.wall, 3); c.wall != stSignedAt || !d.passes(c) || d.arrives(&ws, c) {
		t.Fatalf("with the clock at the floor (%d, floor %d): a datagram signed at the floor was taken", c.wall, relayFloor())
	}
	c.pass(1)
	if d := stRelayedAt(t, b, c.wall, 4); !d.passes(c) || !d.arrives(&ws, c) {
		t.Fatal("the clocks one second past the floor: the relay's datagram was refused")
	}
}

// One relay's floor is nothing to another's. nvelox's clock runs an hour
// ahead for two minutes (a time source that is wrong), and a relay that
// follows the same wrong clock is taken meanwhile; its window goes. Once
// the clock is right again, a relay whose clock was right all along is
// taken on every new socket, as if nothing had been. The relay that
// followed the wrong clock is refused until its clock has passed the time
// it had signed by then.
func TestRelayWindows_OneRelaysFloorIsNotAnothers(t *testing.T) {
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500} // the true time
	c.set(3600)                                 // nvelox's clock jumps an hour ahead
	follower := stRelayedAt(t, "192.0.2.66:4000", c.wall, 1)
	if !follower.passes(c) || !follower.arrives(&ws, c) {
		t.Fatal("the header signed by the wrong clock was not taken")
	}
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	stOtherSocket(&ws, c) // its window goes
	c.pass(59)
	c.set(-3600) // right again, two minutes after it went wrong
	if ws.floorOf(follower.ends.Relay) != follower.count.Time {
		t.Fatalf("the floor of the relay that followed the wrong clock is %d, want %d: the test shows nothing", ws.floorOf(follower.ends.Relay), follower.count.Time)
	}
	inStep := netip.MustParseAddr("192.0.2.1")
	for s := range 2 * 3600 / 30 {
		// A new socket of a relay in step with the true time.
		d := stRelayedAt(t, netip.AddrPortFrom(inStep, uint16(10000+s)).String(), c.wall, 7)
		if !d.passes(c) || !d.arrives(&ws, c) {
			t.Fatalf("%d s after the clock was right again: a relay whose clock never moved was refused on a new socket (its floor %d, the other relay's %d)",
				s*30, ws.floorOf(d.ends.Relay), ws.floorOf(follower.ends.Relay))
		}
		// The relay that followed: refused until its clock has passed its floor.
		again := stRelayedAt(t, netip.AddrPortFrom(follower.ends.Relay.Addr(), uint16(20000+s)).String(), c.wall, 7)
		if want := c.wall > int64(follower.count.Time); !again.passes(c) || again.arrives(&ws, c) != want {
			t.Fatalf("%d s after the clock was right again: the relay that followed the wrong clock, on a new socket: taken %v, want %v (signed at %d, its floor %d)",
				s*30, !want, want, c.wall, ws.floorOf(again.ends.Relay))
		}
		c.pass(30)
	}
	if ws.floors.Shared() != 0 {
		t.Fatalf("a shared floor of %d, with two relay addresses", ws.floors.Shared())
	}
}

// A relay's address is one, whichever form it comes in: a window that went
// under the IPv4-mapped form leaves its floor for the plain one too.
func TestRelayWindows_FloorOfAMappedAddress(t *testing.T) {
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:4000")
	w := ws.attach(mapped, c.now())
	if !w.take(proxy.Count{Counter: 1, Time: stSignedAt, Counted: true}) {
		t.Fatal("the datagram was not taken")
	}
	ws.detach(w, c.now())
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	stOtherSocket(&ws, c)
	if _, ok := ws.m[mapped]; ok {
		t.Fatal("the window is still there: the test shows nothing")
	}
	for _, peer := range []string{"192.0.2.1:4001", "[::ffff:192.0.2.1]:4002"} {
		if got := ws.floorOf(netip.MustParseAddrPort(peer)); got != stSignedAt {
			t.Errorf("the floor of %s is %d, want %d, the time its relay's window that went had taken", peer, got, stSignedAt)
		}
	}
	if got := ws.floorOf(netip.MustParseAddrPort("192.0.2.2:4000")); got != 0 {
		t.Errorf("the floor of another relay is %d, want none", got)
	}
}

// The table keeps a floor of its own for proxy.FloorsMax relay addresses.
// The windows of addresses past that leave their time in a floor that
// holds for every address: nothing is forgotten, and the table does not
// grow with the addresses a holder of the key can send from.
func TestRelayWindows_FloorsAreBounded(t *testing.T) {
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	addr := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 4000)
	}
	const past = 5
	for i := range proxy.FloorsMax + past {
		// The addresses past the bound sign a second later: theirs is the
		// newest time.
		at := uint64(c.wall)
		if i >= proxy.FloorsMax {
			at++
		}
		w := ws.attach(addr(i), c.now())
		if !w.take(proxy.Count{Counter: 1, Time: at, Counted: true}) {
			t.Fatalf("address %d: its datagram was not taken", i)
		}
		ws.detach(w, c.now())
	}
	c.pass(int64(relayWindowKeep/time.Second) + 1)
	for range (proxy.FloorsMax+past)/relayWindowExpireMax + 2 {
		stOtherSocket(&ws, c)
	}
	if len(ws.m) != 1 {
		t.Fatalf("%d windows left, want the other socket's alone: the test shows nothing", len(ws.m))
	}
	if ws.floors.Len() != proxy.FloorsMax {
		t.Fatalf("%d floors, want %d", ws.floors.Len(), proxy.FloorsMax)
	}
	if ws.floors.Shared() != stSignedAt+1 {
		t.Fatalf("the shared floor is %d, want %d, the newest time of the windows past the bound", ws.floors.Shared(), stSignedAt+1)
	}
	// A copy from an address past the bound, and one from an address within
	// it, once the clock is set back: both refused.
	c.set(-(int64(relayWindowKeep/time.Second) + 1))
	for _, i := range []int{proxy.FloorsMax + past - 1, 0} {
		at := uint64(stSignedAt)
		if i >= proxy.FloorsMax {
			at++
		}
		w := ws.attach(addr(i), c.now())
		if w.take(proxy.Count{Counter: 1, Time: at, Counted: true}) {
			t.Fatalf("address %d: a copy of the header its window that went had taken was taken", i)
		}
		ws.detach(w, c.now())
	}
}

// A window that carries no floor (no window of its relay's address had
// gone when it was made) goes on when the clocks are set back: its
// socket's datagrams are taken by their counters, also after a pause of
// more than relayWindowKeep, with other sessions meanwhile or without. (A
// window that went in the pause would leave its header's time as the floor
// of the next, which the relay's set-back clock is not past.) A window
// that does carry a floor:
// TestRelayWindows_ALiveSessionAfterTheClocksWereSetBack.
func TestRelayWindows_SocketsGoOnAfterTheClocksWereSetBack(t *testing.T) {
	const relaySocket = "192.0.2.1:4000"
	for _, others := range []bool{false, true} {
		var ws relayWindows
		c := stClocks{wall: stSignedAt, since: 500}
		if !stRelayedAt(t, relaySocket, c.wall, 1).arrives(&ws, c) {
			t.Fatal("the datagram was not taken")
		}
		c.pass(1)
		c.set(-3600) // both clocks, the receiver's and the relay's
		for range int64(relayWindowKeep/time.Second) + 30 {
			c.pass(1)
			if others {
				stOtherSocket(&ws, c)
			}
		}
		if d := stRelayedAt(t, relaySocket, c.wall, 2); !d.passes(c) || !d.arrives(&ws, c) {
			t.Fatalf("the clocks set back an hour (other sessions meanwhile: %v): after a pause of 90 s, the next datagram of a socket whose window was there was refused (floor %d)",
				others, ws.floorOf(d.ends.Relay))
		}
	}
}

// What the floors cost. After the clocks of nvelox and of a relay are set
// back, that relay's datagrams are refused wherever a window carries a
// floor the clock is not yet past: on its new sockets, and in a session
// that goes on, when that session's window was made after another window
// of the relay's address had gone (on a relay that has run for a while,
// most were). What such a window refuses may be a copy of a header taken
// in the time the clock went back over: the two cannot be told apart. The
// session's datagrams pass again once the clock has passed the floor.
func TestRelayWindows_ALiveSessionAfterTheClocksWereSetBack(t *testing.T) {
	const gone, live = "192.0.2.1:4000", "192.0.2.1:4001"
	var ws relayWindows
	c := stClocks{wall: stSignedAt, since: 500}
	// A window of the relay's address takes a header and goes: the
	// header's time stays as the floor of the address.
	if !stRelayedAt(t, gone, c.wall, 1).arrives(&ws, c) {
		t.Fatal("the datagram was not taken")
	}
	c.pass(int64((relayWindowKeep+proxy.SignatureWindow)/time.Second) + 1)
	stOtherSocket(&ws, c)
	peer := netip.MustParseAddrPort(live)
	floor := ws.floorOf(peer)
	if floor != stSignedAt {
		t.Fatalf("the floor of the relay's address is %d, want %d, the time of the header its window that went had taken", floor, stSignedAt)
	}
	// Five minutes later another socket of that relay begins a session,
	// which goes on: its window carries the floor.
	c.pass(300)
	w := ws.attach(peer, c.now())
	counter := uint64(10)
	next := func() bool {
		counter++
		return w.take(stRelayedAt(t, live, c.wall, counter).count)
	}
	if !next() {
		t.Fatal("the clocks running on: a datagram of the session was refused")
	}
	// Both clocks, the receiver's and the relay's, are set back an hour:
	// to before the floor.
	c.pass(1)
	c.set(-3600)
	if next() {
		t.Fatal("the clocks set back an hour: a datagram of the running session, signed before the floor of its relay's address, was taken; a copy from the time the clock went back over would be taken too")
	}
	c.wall = int64(floor)
	if next() {
		t.Fatal("the clock at the floor: a datagram of the session was taken; a header of that very second was taken by the window that went")
	}
	c.wall = int64(floor) + 1
	if !next() {
		t.Fatal("the clock past the floor: a datagram of the running session was refused")
	}
	ws.detach(w, c.now())
}

// A clock set forward and back again takes no window with it
// (TestRelayWindows_ClockSetForwardAndBack), so it leaves no floor behind
// either: once the clock is right again, a relay whose clock runs 25 s
// behind is taken on a new socket.
func TestRelayWindows_NoFloorFromAClockSetForwardAndBack(t *testing.T) {
	for _, forward := range []int64{61, 120, 86400} {
		for stays := int64(1); stays <= 20; stays++ {
			var ws relayWindows
			c := stClocks{wall: stSignedAt, since: 500}
			if !stRelayedAt(t, "192.0.2.1:4000", c.wall, 5).arrives(&ws, c) {
				t.Fatal("the datagram was not taken")
			}
			c.pass(2)
			c.set(forward)
			for range stays {
				c.pass(1)
				stOtherSocket(&ws, c)
			}
			c.set(-forward)
			c.pass(1)
			if d := stRelayedAt(t, "192.0.2.2:4000", c.wall-25, 1); !d.passes(c) || !d.arrives(&ws, c) {
				t.Fatalf("the clock set forward by %d s for %d s and back: a relay whose clock runs 25 s behind was refused on a new socket (floor %d, signed at %d)",
					forward, stays, ws.floorOf(d.ends.Relay), c.wall-25)
			}
			if ws.floors.Len() != 0 || ws.floors.Shared() != 0 {
				t.Fatalf("the clock set forward by %d s for %d s and back: floors were left behind: %d of their own, shared %d", forward, stays, ws.floors.Len(), ws.floors.Shared())
			}
		}
	}
}

// BenchmarkRelayWindowTake: what a relay socket's window does with every
// datagram's counter, with the header's time (the floor and the newest
// time) and, as before, the counter alone.
func BenchmarkRelayWindowTake(b *testing.B) {
	b.Run("with-time", func(b *testing.B) {
		var ws relayWindows
		w := ws.attach(netip.MustParseAddrPort("192.0.2.1:4000"), relayNow())
		at := uint64(time.Now().Unix())
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !w.take(proxy.Count{Counter: uint64(i) + 1, Time: at, Counted: true}) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("before", func(b *testing.B) {
		var w proxy.ReplayWindow
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !w.Take(uint64(i) + 1) {
				b.Fatal("refused")
			}
		}
	})
}
