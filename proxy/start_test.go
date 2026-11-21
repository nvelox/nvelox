package proxy

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

// A receiver keeps the counters it took in memory: one that has just begun
// holds none, and a copy of a datagram taken by the process before it,
// signed shortly before, would pass once. For StartGuard after its start it
// refuses a datagram's version 2 header signed more than its clock skew
// before that start. The clocks are given here: the system's, which can be
// set, and the time since the process began, which cannot.
func TestTrust_StartGuard(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	payload := []byte("a datagram")
	// The receiver began half way through a second, 100 s into its process.
	began := time.Unix(1_800_000_000, 500_000_000)
	start := Start{Wall: began, Since: 100 * time.Second}
	ms := time.Millisecond
	stream := func(at time.Time) *proxyproto.Header {
		sh := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443})
		if err := SignHeaderFrom(sh, key, at, testEnds); err != nil {
			t.Fatal(err)
		}
		raw, _ := sh.Format()
		h, err := ReadStreamHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	v1 := func(at time.Time) *proxyproto.Header {
		hdr := formatV2(proxyproto.PROXY, proxyproto.UDPv4, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 53})
		signed, err := SignedHeaderBytes(hdr, key, payload, at)
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := ParseDatagramStrict(append(signed, payload...))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	for name, c := range map[string]struct {
		skew   time.Duration // -1: as NewTrust sets it
		signed time.Duration // when the header was signed, from the receiver's start
		now    time.Duration // the system's clock at the datagram, from the receiver's start
		since  time.Duration // by the clock that cannot be set, from the receiver's start
		want   error
	}{
		"signed after the start":                        {-1, time.Second, 2 * time.Second, 2 * time.Second, nil},
		"signed in the start's second, after the start": {-1, 200 * ms, 2 * time.Second, 2 * time.Second, nil},
		// Its time is the start of its second, half a second before the
		// start: within the skew.
		"signed less than the skew before the start": {-1, -400 * ms, 2 * time.Second, 2 * time.Second, nil},
		"signed more than the skew before the start": {-1, -1400 * ms, 2 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		"signed 5 s before the start":                {-1, -5 * time.Second, 2 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		"signed 29 s before, at the start itself":    {-1, -29 * time.Second, 0, 0, ErrSignedBeforeStart},

		"a skew of 10 s, signed 5 s before":  {10 * time.Second, -5 * time.Second, 2 * time.Second, 2 * time.Second, nil},
		"a skew of 10 s, signed 11 s before": {10 * time.Second, -11 * time.Second, 2 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		// No skew: a header signed after the start whose second began
		// before it is refused too.
		"no skew, signed in the start's second":   {0, 200 * ms, 2 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		"no skew, signed in the second after it":  {0, 600 * ms, 2 * time.Second, 2 * time.Second, nil},
		"the largest skew, signed 29 s before it": {MaxClockSkew, -29 * time.Second, 0, 0, nil},
		// Exactly the skew before the start (the start of its second, half
		// a second before): taken. More than the skew is refused.
		"a skew of half a second, signed in the start's second": {500 * ms, 200 * ms, 2 * time.Second, 2 * time.Second, nil},

		// The guard ends by the clock that cannot be set. (For a header
		// signed before the start to pass its time check that late, the
		// system's clock was set back.)
		"the last moment of the guard": {-1, -5 * time.Second, 2 * time.Second, StartGuard - 1, ErrSignedBeforeStart},
		"the guard is over":            {-1, -5 * time.Second, 2 * time.Second, StartGuard, nil},
		// The system's clock set back while the guard lasts: the start it
		// goes by is the one read then.
		"the clock set back by 30 s, signed by the clock as it is now": {-1, -20 * time.Second, -20 * time.Second, 10 * time.Second, ErrSignedBeforeStart},
		// What the time check refuses, it refuses first.
		"signed 40 s before": {-1, -40 * time.Second, 2 * time.Second, 2 * time.Second, ErrSignatureExpired},
	} {
		tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
		tr.SetStart(start)
		if c.skew >= 0 {
			tr.SetClockSkew(c.skew)
		}
		at := began.Add(c.signed)
		got, err := tr.verifyAt(relayed(t, key, payload, at, testEnds, 7), payload, true, testEnds, began.Add(c.now), start.Since+c.since)
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
			continue
		}
		if want := (Count{Counter: 7, Time: uint64(at.Unix()), Counted: true}); err == nil && got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
		if err != nil && got != (Count{}) {
			t.Errorf("%s: refused, with %+v", name, got)
		}
	}

	// What has no window to have lost is not looked at: a connection's
	// header, bound to its connection, and a version 1 header, which has
	// no counter.
	tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
	tr.SetStart(start)
	old, now := began.Add(-5*time.Second), began.Add(2*time.Second)
	if _, err := tr.verifyAt(relayed(t, key, payload, old, testEnds, 7), payload, true, testEnds, now, start.Since+2*time.Second); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("a datagram signed 5 s before the start: %v, want ErrSignedBeforeStart", err)
	}
	if c, err := tr.verifyAt(stream(old), nil, false, testEnds, now, start.Since+2*time.Second); err != nil || !c.Counted {
		t.Errorf("a connection's header signed 5 s before the start: %+v, %v; want it taken", c, err)
	}
	if c, err := tr.verifyAt(v1(old), payload, true, testEnds, now, start.Since+2*time.Second); err != nil || c != (Count{}) {
		t.Errorf("a version 1 header signed 5 s before the start: %+v, %v; want it taken, uncounted", c, err)
	}
	// A header that is not a relay's is refused for its signature,
	// whatever its time: only a relay's own counts as signed before the
	// start.
	forged := relayed(t, bytes.Repeat([]byte("x"), 32), payload, old, testEnds, 7)
	if _, err := tr.verifyAt(forged, payload, true, testEnds, now, start.Since+2*time.Second); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("a header signed 5 s before the start with a key that is not the relays': %v, want ErrSignatureInvalid", err)
	}
	// The zero Start is long ago.
	tr.SetStart(Start{})
	if _, err := tr.verifyAt(relayed(t, key, payload, old, testEnds, 7), payload, true, testEnds, now, 2*time.Second); err != nil {
		t.Errorf("after the zero Start: %v, want it taken", err)
	}
}

// A Trust begins when it is made, with the default skew; its start and its
// skew are set apart, and neither undoes the other.
func TestTrust_StartAndSkew(t *testing.T) {
	if StartGuard < 2*SignatureWindow {
		t.Fatalf("the guard lasts %v: a header signed before the start can pass its time check for %v after it when the relay's clock runs ahead", StartGuard, 2*SignatureWindow)
	}
	if DefaultClockSkew < time.Second {
		t.Fatalf("the default skew is %v: a header's time is in whole seconds, so a relay in step with the receiver would lose datagrams", DefaultClockSkew)
	}
	if MaxClockSkew != SignatureWindow {
		t.Fatalf("the largest skew is %v, want %v, past which a header fails its time check", MaxClockSkew, SignatureWindow)
	}
	before := time.Now()
	tr := NewTrust([]string{"0.0.0.0/0"}, nil)
	after := time.Now()
	s := tr.Start()
	if s.Wall.Before(before.Round(0)) || s.Wall.After(after.Round(0)) {
		t.Errorf("a new Trust began at %v, want between %v and %v", s.Wall, before, after)
	}
	if s.Since < Elapsed(before) || s.Since > Elapsed(after) {
		t.Errorf("a new Trust began %v into the process, want between %v and %v", s.Since, Elapsed(before), Elapsed(after))
	}
	if got := tr.ClockSkew(); got != DefaultClockSkew {
		t.Errorf("a new Trust's skew is %v, want %v", got, DefaultClockSkew)
	}
	tr.SetClockSkew(7 * time.Second)
	if tr.Start() != s || tr.ClockSkew() != 7*time.Second {
		t.Errorf("after SetClockSkew: start %+v (was %+v), skew %v", tr.Start(), s, tr.ClockSkew())
	}
	earlier := Start{Wall: s.Wall.Add(-time.Hour), Since: s.Since - time.Hour}
	tr.SetStart(earlier)
	if tr.Start() != earlier || tr.ClockSkew() != 7*time.Second {
		t.Errorf("after SetStart: start %+v, want %+v; skew %v, want 7s", tr.Start(), earlier, tr.ClockSkew())
	}
	var none *Trust
	if none.Start() != (Start{}) || none.ClockSkew() != DefaultClockSkew {
		t.Errorf("no Trust: start %+v, skew %v", none.Start(), none.ClockSkew())
	}
	if d := Elapsed(time.Now()); d < 0 || d > time.Hour {
		t.Errorf("the process has run for %v", d)
	}
}

// VerifyFrom reads both clocks itself: a receiver that begins now refuses a
// datagram signed five seconds ago, which one that began two minutes ago
// takes, and takes one signed now.
func TestTrust_StartGuardByTheClocks(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	payload := []byte("a datagram")
	old := relayed(t, key, payload, time.Now().Add(-5*time.Second), testEnds, 7)
	tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
	if _, err := tr.VerifyFrom(old, payload, true, testEnds); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("a datagram signed 5 s before the receiver began: %v, want ErrSignedBeforeStart", err)
	}
	if c, err := tr.VerifyFrom(relayed(t, key, payload, time.Now(), testEnds, 8), payload, true, testEnds); err != nil || c.Counter != 8 {
		t.Fatalf("a datagram signed after the receiver began: %+v, %v", c, err)
	}
	s := tr.Start()
	tr.SetStart(Start{Wall: s.Wall.Add(-2 * time.Minute), Since: s.Since - 2*time.Minute})
	if c, err := tr.VerifyFrom(old, payload, true, testEnds); err != nil || c.Counter != 7 {
		t.Fatalf("the same datagram, the receiver two minutes old: %+v, %v; want it taken", c, err)
	}
}
