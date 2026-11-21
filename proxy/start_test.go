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
// holds none, and a copy of a datagram taken by the process before it
// would pass once wherever its time check lets it: shortly after the
// start, and again whenever the receiver's clock is set back to it. For as
// long as it runs, a receiver refuses a datagram's version 2 header signed
// more than its clock skew before its start. The system's clock is given
// here.
func TestTrust_StartGuard(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	payload := []byte("a datagram")
	// The receiver began half way through a second.
	began := time.Unix(1_800_000_000, 500_000_000)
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
		want   error
	}{
		"signed after the start":                        {-1, time.Second, 2 * time.Second, nil},
		"signed in the start's second, after the start": {-1, 200 * ms, 2 * time.Second, nil},
		// Its time is the start of its second, half a second before the
		// start: within the skew.
		"signed less than the skew before the start": {-1, -400 * ms, 2 * time.Second, nil},
		"signed more than the skew before the start": {-1, -1400 * ms, 2 * time.Second, ErrSignedBeforeStart},
		"signed 5 s before the start":                {-1, -5 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		"signed 29 s before, at the start itself":    {-1, -29 * time.Second, 0, ErrSignedBeforeStart},

		"a skew of 10 s, signed 5 s before":  {10 * time.Second, -5 * time.Second, 2 * time.Second, nil},
		"a skew of 10 s, signed 11 s before": {10 * time.Second, -11 * time.Second, 2 * time.Second, ErrSignedBeforeStart},
		// No skew: a header signed after the start whose second began
		// before it is refused too.
		"no skew, signed in the start's second":   {0, 200 * ms, 2 * time.Second, ErrSignedBeforeStart},
		"no skew, signed in the second after it":  {0, 600 * ms, 2 * time.Second, nil},
		"the largest skew, signed 29 s before it": {MaxClockSkew, -29 * time.Second, 0, nil},
		// Exactly the skew before the start (the start of its second, half
		// a second before): taken. More than the skew is refused.
		"a skew of half a second, signed in the start's second": {500 * ms, 200 * ms, 2 * time.Second, nil},

		// The start stays the oldest time taken, however long the receiver
		// has run. Once its clock has passed the start by SignatureWindow,
		// a header signed before the start fails its time check. It passes
		// that check again only when the clock is set back, a minute after
		// the start or a year: it is refused then as in the first seconds.
		"20 s after the start, signed 5 s before it":                       {-1, -5 * time.Second, 20 * time.Second, ErrSignedBeforeStart},
		"the clock set back to 20 s before the start, signed by it":        {-1, -20 * time.Second, -20 * time.Second, ErrSignedBeforeStart},
		"the clock set back to 25 s before the start, signed 5 s before":   {-1, -5 * time.Second, -25 * time.Second, ErrSignedBeforeStart},
		"the clock set back to 2 min before the start, signed by it":       {-1, -2 * time.Minute, -2 * time.Minute, ErrSignedBeforeStart},
		"the clock set back to an hour before the start, signed by it":     {-1, -time.Hour, -time.Hour, ErrSignedBeforeStart},
		"the clock set back to an hour before the start, signed 20 s back": {-1, -time.Hour - 20*time.Second, -time.Hour, ErrSignedBeforeStart},
		"the clock set back to a year before the start, signed by it":      {-1, -365 * 24 * time.Hour, -365 * 24 * time.Hour, ErrSignedBeforeStart},
		"the largest skew, the clock set back to 2 min before the start":   {MaxClockSkew, -2 * time.Minute, -2 * time.Minute, ErrSignedBeforeStart},
		// A relay whose clock runs ahead of the one that was set back, past
		// the start: its header is signed after the start.
		"the clock set back to 10 s before the start, signed after the start": {-1, time.Second, -10 * time.Second, nil},
		// The clock runs on: nothing signed by it is refused.
		"an hour after the start, signed by the clock": {-1, time.Hour, time.Hour, nil},
		"a year after the start, signed 20 s back":     {-1, 365*24*time.Hour - 20*time.Second, 365 * 24 * time.Hour, nil},
		// What the time check refuses, it refuses first.
		"signed 40 s before": {-1, -40 * time.Second, 2 * time.Second, ErrSignatureExpired},
		"the clock set back to an hour before the start, signed at the start": {-1, 0, -time.Hour, ErrSignatureExpired},
	} {
		tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
		tr.SetStart(began)
		if c.skew >= 0 {
			tr.SetClockSkew(c.skew)
		}
		at := began.Add(c.signed)
		got, err := tr.VerifyFromAt(relayed(t, key, payload, at, testEnds, 7), payload, true, testEnds, began.Add(c.now))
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
	tr.SetStart(began)
	old, now := began.Add(-5*time.Second), began.Add(2*time.Second)
	if _, err := tr.VerifyFromAt(relayed(t, key, payload, old, testEnds, 7), payload, true, testEnds, now); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("a datagram signed 5 s before the start: %v, want ErrSignedBeforeStart", err)
	}
	if c, err := tr.VerifyFromAt(stream(old), nil, false, testEnds, now); err != nil || !c.Counted {
		t.Errorf("a connection's header signed 5 s before the start: %+v, %v; want it taken", c, err)
	}
	if c, err := tr.VerifyFromAt(v1(old), payload, true, testEnds, now); err != nil || c != (Count{}) {
		t.Errorf("a version 1 header signed 5 s before the start: %+v, %v; want it taken, uncounted", c, err)
	}
	// A header that is not a relay's is refused for its signature,
	// whatever its time: only a relay's own counts as signed before the
	// start.
	forged := relayed(t, bytes.Repeat([]byte("x"), 32), payload, old, testEnds, 7)
	if _, err := tr.VerifyFromAt(forged, payload, true, testEnds, now); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("a header signed 5 s before the start with a key that is not the relays': %v, want ErrSignatureInvalid", err)
	}
	// The zero start is long ago.
	tr.SetStart(time.Time{})
	if _, err := tr.VerifyFromAt(relayed(t, key, payload, old, testEnds, 7), payload, true, testEnds, now); err != nil {
		t.Errorf("after the zero start: %v, want it taken", err)
	}
}

// A Trust begins when it is made, with the default skew; its start and its
// skew are set apart, and neither undoes the other.
func TestTrust_StartAndSkew(t *testing.T) {
	if DefaultClockSkew < time.Second {
		t.Fatalf("the default skew is %v: a header's time is in whole seconds, so a relay in step with the receiver would lose datagrams", DefaultClockSkew)
	}
	if MaxClockSkew != SignatureWindow {
		t.Fatalf("the largest skew is %v, want %v, past which a header fails its time check", MaxClockSkew, SignatureWindow)
	}
	before := time.Now().Round(0)
	tr := NewTrust([]string{"0.0.0.0/0"}, nil)
	after := time.Now().Round(0)
	s := tr.Start()
	if s.Before(before) || s.After(after) {
		t.Errorf("a new Trust began at %v, want between %v and %v", s, before, after)
	}
	if got := tr.ClockSkew(); got != DefaultClockSkew {
		t.Errorf("a new Trust's skew is %v, want %v", got, DefaultClockSkew)
	}
	tr.SetClockSkew(7 * time.Second)
	if !tr.Start().Equal(s) || tr.ClockSkew() != 7*time.Second {
		t.Errorf("after SetClockSkew: start %v (was %v), skew %v", tr.Start(), s, tr.ClockSkew())
	}
	earlier := s.Add(-time.Hour)
	tr.SetStart(earlier)
	if !tr.Start().Equal(earlier) || tr.ClockSkew() != 7*time.Second {
		t.Errorf("after SetStart: start %v, want %v; skew %v, want 7s", tr.Start(), earlier, tr.ClockSkew())
	}
	var none *Trust
	if !none.Start().IsZero() || none.ClockSkew() != DefaultClockSkew {
		t.Errorf("no Trust: start %v, skew %v", none.Start(), none.ClockSkew())
	}
	if d := Elapsed(time.Now()); d < 0 || d > time.Hour {
		t.Errorf("the process has run for %v", d)
	}
}

// VerifyFrom reads the clock itself: a receiver that begins now refuses a
// datagram signed five seconds ago, which one that began two minutes ago
// takes, and takes one signed now. One whose clock reads before its start
// (it was set back since) refuses what a relay signs by that clock, and
// takes what is signed past the start.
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
	began := tr.Start()
	tr.SetStart(began.Add(-2 * time.Minute))
	if c, err := tr.VerifyFrom(old, payload, true, testEnds); err != nil || c.Counter != 7 {
		t.Fatalf("the same datagram, the receiver two minutes old: %+v, %v; want it taken", c, err)
	}

	// The clock reads twenty seconds before the start.
	start := time.Now().Add(20 * time.Second)
	tr.SetStart(start)
	if _, err := tr.VerifyFrom(relayed(t, key, payload, time.Now(), testEnds, 9), payload, true, testEnds); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("the clock reads 20 s before the start, a datagram signed by it: %v, want ErrSignedBeforeStart", err)
	}
	if _, err := tr.VerifyFrom(relayed(t, key, payload, start.Add(-10*time.Second), testEnds, 10), payload, true, testEnds); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("the clock reads 20 s before the start, a datagram signed 10 s before it: %v, want ErrSignedBeforeStart", err)
	}
	if c, err := tr.VerifyFrom(relayed(t, key, payload, start.Add(2*time.Second), testEnds, 11), payload, true, testEnds); err != nil || c.Counter != 11 {
		t.Fatalf("the clock reads 20 s before the start, a datagram signed past the start: %+v, %v; want it taken", c, err)
	}
}
