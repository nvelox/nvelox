package proxy

import (
	"bytes"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

// What a receiver notes for each of its keys, to outlive it
// (server.state_dir): the newest signed time of the datagram headers it
// took with the key, and from the receiver before it the time at or
// before which it takes none. The system's clock is given here.
func TestTrust_Notes(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte("a"), 32), bytes.Repeat([]byte("b"), 32)
	payload := []byte("a datagram")
	began := time.Unix(1_800_000_000, 0)
	if KeyIDOf(keyA) == KeyIDOf(keyB) || KeyIDOf(keyA) != KeyIDOf(bytes.Repeat([]byte("a"), 32)) {
		t.Fatal("a key's ID is not its own, or not the same each time")
	}
	if id := KeyIDOf(keyA); bytes.Contains(keyA, id[:4]) {
		t.Fatal("a key's ID holds part of the key")
	}

	// The receiver before this one noted, for key A, a time 40 s past this
	// one's start: this receiver's clock was set back before it began, or
	// a relay's ran ahead. For key B it noted nothing.
	const noted = 1_800_000_040
	newest := map[KeyID]*atomic.Uint64{KeyIDOf(keyA): new(atomic.Uint64), KeyIDOf(keyB): new(atomic.Uint64)}
	asked := 0
	tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{keyA, keyB})
	tr.SetStart(began)
	tr.SetNotes(func(id KeyID) KeyNote {
		asked++
		n := KeyNote{Newest: newest[id]}
		if id == KeyIDOf(keyA) {
			n.Floor = noted
		}
		return n
	})
	if asked != 2 {
		t.Fatalf("the notes were asked for %d keys, want the receiver's two", asked)
	}
	at := func(s int64) time.Time { return time.Unix(s, 0) }
	for name, c := range map[string]struct {
		key    []byte
		signed int64 // unix seconds
		want   error
	}{
		"key A, signed after the start and before the noted time": {keyA, noted - 20, ErrSignedBeforeStart},
		"key A, signed at the noted time":                         {keyA, noted, ErrSignedBeforeStart},
		"key A, signed a second past the noted time":              {keyA, noted + 1, nil},
		"key B, which has no note, signed before the noted time":  {keyB, noted - 20, nil},
		"key B, signed before the start":                          {keyB, began.Unix() - 5, ErrSignedBeforeStart},
	} {
		// The clock reads what the header was signed at: it passes its
		// time check.
		got, err := tr.VerifyFromAt(relayed(t, c.key, payload, at(c.signed), testEnds, 7), payload, true, testEnds, at(c.signed))
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err == nil && got.Time != uint64(c.signed) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// What it took is noted, for the key it was signed with; what it
	// refused is not.
	if a, b := newest[KeyIDOf(keyA)].Load(), newest[KeyIDOf(keyB)].Load(); a != noted+1 || b != noted-20 {
		t.Errorf("the newest times noted: key A %d, key B %d; want %d and %d, those of the headers taken", a, b, int64(noted+1), int64(noted-20))
	}
	// An older header leaves the note as it is.
	if _, err := tr.VerifyFromAt(relayed(t, keyB, payload, at(noted-25), testEnds, 8), payload, true, testEnds, at(noted-25)); err != nil {
		t.Fatal(err)
	}
	if b := newest[KeyIDOf(keyB)].Load(); b != noted-20 {
		t.Errorf("after an older header: key B's note is %d, want %d still", b, int64(noted-20))
	}

	// A connection's header, and a version 1 header, are not for the
	// note: neither has a window to have lost.
	before := newest[KeyIDOf(keyB)].Load()
	sh := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443})
	if err := SignHeaderFrom(sh, keyB, at(noted+30), testEnds); err != nil {
		t.Fatal(err)
	}
	raw, _ := sh.Format()
	stream, err := ReadStreamHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.VerifyFromAt(stream, nil, false, testEnds, at(noted+30)); err != nil {
		t.Fatalf("a connection's header: %v", err)
	}
	hdr := formatV2(proxyproto.PROXY, proxyproto.UDPv4, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 53})
	signed, err := SignedHeaderBytes(hdr, keyB, payload, at(noted+30))
	if err != nil {
		t.Fatal(err)
	}
	v1, _, err := ParseDatagramStrict(append(signed, payload...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.VerifyFromAt(v1, payload, true, testEnds, at(noted+30)); err != nil {
		t.Fatalf("a version 1 header: %v", err)
	}
	if got := newest[KeyIDOf(keyB)].Load(); got != before {
		t.Errorf("a connection's header and a version 1 header raised key B's note from %d to %d", before, got)
	}

	// The keys set again (a reload): the notes stay with their keys, also
	// in another order, and a key that comes new is asked for.
	keyC := bytes.Repeat([]byte("c"), 32)
	newest[KeyIDOf(keyC)] = new(atomic.Uint64)
	asked = 0
	tr.SetKeys([][]byte{keyC, keyA})
	if asked != 2 {
		t.Fatalf("after the keys were set: the notes were asked for %d keys, want 2", asked)
	}
	if _, err := tr.VerifyFromAt(relayed(t, keyA, payload, at(noted), testEnds, 9), payload, true, testEnds, at(noted)); !errors.Is(err, ErrSignedBeforeStart) {
		t.Errorf("after the keys were set, key A, signed at the noted time: %v, want ErrSignedBeforeStart", err)
	}
	if _, err := tr.VerifyFromAt(relayed(t, keyC, payload, at(noted), testEnds, 9), payload, true, testEnds, at(noted)); err != nil {
		t.Errorf("after the keys were set, key C, which has no note: %v", err)
	}
	if c := newest[KeyIDOf(keyC)].Load(); c != noted {
		t.Errorf("key C's note is %d, want %d", c, int64(noted))
	}
	// The start and the skew set again: the notes stay.
	tr.SetStart(began.Add(time.Second))
	tr.SetClockSkew(2 * time.Second)
	if _, err := tr.VerifyFromAt(relayed(t, keyA, payload, at(noted), testEnds, 9), payload, true, testEnds, at(noted)); !errors.Is(err, ErrSignedBeforeStart) {
		t.Errorf("after the start and the skew were set, key A, signed at the noted time: %v, want ErrSignedBeforeStart", err)
	}

	// Without notes nothing is noted, and the start alone decides.
	plain := NewTrust([]string{"0.0.0.0/0"}, [][]byte{keyA})
	plain.SetStart(began)
	if _, err := plain.VerifyFromAt(relayed(t, keyA, payload, at(noted-20), testEnds, 7), payload, true, testEnds, at(noted-20)); err != nil {
		t.Errorf("a receiver without notes, a header signed after its start: %v", err)
	}
}

// A note that is before the start decides nothing: the start does.
func TestTrust_NoteBeforeTheStart(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	payload := []byte("a datagram")
	began := time.Unix(1_800_000_000, 0)
	tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
	tr.SetStart(began)
	n := new(atomic.Uint64)
	tr.SetNotes(func(KeyID) KeyNote { return KeyNote{Newest: n, Floor: uint64(began.Unix()) - 100} })
	for signed, want := range map[int64]error{began.Unix() - 2: ErrSignedBeforeStart, began.Unix() - 1: nil, began.Unix() + 5: nil} {
		at := time.Unix(signed, 0)
		if _, err := tr.VerifyFromAt(relayed(t, key, payload, at, testEnds, 7), payload, true, testEnds, at); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Errorf("a note 100 s before the start, a header signed %d s from the start: %v, want %v", signed-began.Unix(), err, want)
		}
	}
}

// A note that is to hold however the receiver ends, killed too, is kept
// ahead of what is taken: a datagram signed past what the note holds by
// now is not taken before the note reaches it. Past is told of it, and
// says whether it is taken all the same.
func TestTrust_SignedPastTheNote(t *testing.T) {
	key, other := bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("o"), 32)
	payload := []byte("a datagram")
	began := time.Unix(1_800_000_000, 0)
	const noted = 1_800_000_010
	var newest, held atomic.Uint64
	held.Store(noted)
	var told []uint64
	take := false
	tr := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
	tr.SetStart(began)
	tr.SetNotes(func(KeyID) KeyNote {
		return KeyNote{Newest: &newest, Noted: &held, Past: func(signed uint64) bool {
			told = append(told, signed)
			return take
		}}
	})
	verify := func(signedWith []byte, signed int64, counter uint64) error {
		at := time.Unix(signed, 0)
		_, err := tr.VerifyFromAt(relayed(t, signedWith, payload, at, testEnds, counter), payload, true, testEnds, at)
		return err
	}
	// Up to the time the note holds: taken, and nobody is asked.
	for i, signed := range []int64{noted - 5, noted} {
		if err := verify(key, signed, uint64(1+i)); err != nil {
			t.Fatalf("a datagram signed %d s before the time the note holds: %v", noted-signed, err)
		}
		if newest.Load() != uint64(signed) {
			t.Fatalf("taken, a datagram signed at %d: the newest time taken is %d", signed, newest.Load())
		}
	}
	if len(told) != 0 {
		t.Fatalf("no datagram was signed past the note, and Past was told of %v", told)
	}
	// A second past it: refused, Past is told its time, and it does not
	// count as taken.
	if err := verify(key, noted+1, 3); !errors.Is(err, ErrSignedPastNote) {
		t.Fatalf("a datagram signed a second past the time the note holds: %v, want ErrSignedPastNote", err)
	}
	if len(told) != 1 || told[0] != noted+1 || newest.Load() != noted {
		t.Fatalf("after it Past was told of %v and the newest time taken is %d; want [%d] and %d still", told, newest.Load(), int64(noted+1), int64(noted))
	}
	// Only a datagram a relay signed has the note extended: one signed
	// with another key does not, nor one signed before the start.
	if err := verify(other, noted+2, 3); err == nil || errors.Is(err, ErrSignedPastNote) {
		t.Fatalf("signed with a key the receiver has not, past the note: %v, want its signature refused", err)
	}
	if err := verify(key, began.Unix()-10, 3); !errors.Is(err, ErrSignedBeforeStart) {
		t.Fatalf("signed before the start: %v, want ErrSignedBeforeStart", err)
	}
	if len(told) != 1 {
		t.Fatalf("a datagram with a signature that does not hold, and one signed before the start: Past was told of %v, want of neither", told[1:])
	}
	// The note reaches the time: the same datagram, which was not taken,
	// passes.
	held.Store(noted + 6)
	if err := verify(key, noted+1, 3); err != nil {
		t.Fatalf("the datagram again, once the note holds its time: %v", err)
	}
	if len(told) != 1 || newest.Load() != noted+1 {
		t.Fatalf("after it Past was told of %v and the newest time taken is %d; want nothing more and %d", told, newest.Load(), int64(noted+1))
	}
	// While the note cannot be written, Past says so: a datagram signed
	// past it is taken all the same, and counts as taken.
	take = true
	if err := verify(key, noted+20, 4); err != nil {
		t.Fatalf("a datagram signed past the note, while Past says to take it: %v", err)
	}
	if len(told) != 2 || told[1] != noted+20 || newest.Load() != noted+20 {
		t.Fatalf("after it Past was told of %v and the newest time taken is %d; want [%d %d] and %d", told, newest.Load(), int64(noted+1), int64(noted+20), int64(noted+20))
	}

	// A connection's header, and a version 1 header, wait for no note.
	sh := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443})
	late := time.Unix(noted+60, 0)
	if err := SignHeaderFrom(sh, key, late, testEnds); err != nil {
		t.Fatal(err)
	}
	raw, _ := sh.Format()
	stream, err := ReadStreamHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.VerifyFromAt(stream, nil, false, testEnds, late); err != nil {
		t.Fatalf("a connection's header signed past the note: %v", err)
	}
	hdr := formatV2(proxyproto.PROXY, proxyproto.UDPv4, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 53})
	signed, err := SignedHeaderBytes(hdr, key, payload, late)
	if err != nil {
		t.Fatal(err)
	}
	v1, _, err := ParseDatagramStrict(append(signed, payload...))
	if err != nil {
		t.Fatal(err)
	}
	take = false
	if _, err := tr.VerifyFromAt(v1, payload, true, testEnds, late); err != nil {
		t.Fatalf("a version 1 header signed past the note: %v", err)
	}
	if len(told) != 2 || newest.Load() != noted+20 {
		t.Fatalf("a connection's header and a version 1 header: Past was told of %v and the newest time taken is %d; want neither told nor noted", told[2:], newest.Load())
	}

	// A note nobody can extend: what is signed past it is refused.
	alone := NewTrust([]string{"0.0.0.0/0"}, [][]byte{key})
	alone.SetStart(began)
	var n2, h2 atomic.Uint64
	h2.Store(noted)
	alone.SetNotes(func(KeyID) KeyNote { return KeyNote{Newest: &n2, Noted: &h2} })
	at := time.Unix(noted+1, 0)
	if _, err := alone.VerifyFromAt(relayed(t, key, payload, at, testEnds, 9), payload, true, testEnds, at); !errors.Is(err, ErrSignedPastNote) {
		t.Fatalf("a note without Past, a datagram signed past it: %v, want ErrSignedPastNote", err)
	}
	// And a note that holds no time to wait for: every datagram the start
	// lets through is taken.
	alone.SetNotes(func(KeyID) KeyNote { return KeyNote{Newest: &n2} })
	if _, err := alone.VerifyFromAt(relayed(t, key, payload, at, testEnds, 9), payload, true, testEnds, at); err != nil || n2.Load() != noted+1 {
		t.Fatalf("a note without Noted: %v, the newest time taken %d; want it taken", err, n2.Load())
	}
}
