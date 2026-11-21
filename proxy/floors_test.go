package proxy

import (
	"net/netip"
	"testing"
)

// What the windows of a table leave behind: a floor for each relay
// address, which never goes down; FloorsMax addresses have one of their
// own, the ones past that share one, which then holds for every address.
func TestFloors(t *testing.T) {
	var f Floors
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if f.Of(a) != 0 || f.Len() != 0 || f.Shared() != 0 {
		t.Fatalf("an empty Floors: %d for an address, %d addresses, shared %d", f.Of(a), f.Len(), f.Shared())
	}
	f.Leave(a, 0)
	if f.Len() != 0 {
		t.Fatal("a window that took no header left a floor")
	}
	f.Leave(a, 100)
	f.Leave(a, 90)
	if got := f.Of(a); got != 100 {
		t.Errorf("after windows whose newest headers were of 100 and then 90: the floor is %d, want 100 (a floor never goes down)", got)
	}
	f.Leave(a, 110)
	if got := f.Of(a); got != 110 {
		t.Errorf("after a window whose newest header was of 110: the floor is %d", got)
	}
	if got := f.Of(b); got != 0 {
		t.Errorf("another relay's address has a floor of %d: one relay's floor is not another's", got)
	}
	// The same address, as IPv4 and as IPv4 in IPv6.
	mapped := netip.AddrFrom16(a.As16())
	if got := f.Of(mapped); got != 110 {
		t.Errorf("the floor of %v is %d, want that of %v, 110", mapped, got, a)
	}
	f.Leave(mapped, 120)
	if f.Len() != 1 || f.Own(a) != 120 {
		t.Errorf("after a window of %v: %d addresses, %v has %d; want one address with 120", mapped, f.Len(), a, f.Own(a))
	}

	// FloorsMax addresses have a floor of their own.
	var full Floors
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	for i := range FloorsMax {
		full.Leave(addr(i), 50)
	}
	if full.Len() != FloorsMax || full.Shared() != 0 {
		t.Fatalf("%d addresses with a floor and a shared one of %d, want %d and none", full.Len(), full.Shared(), FloorsMax)
	}
	// One more address: its time goes into the shared floor, and nothing
	// is forgotten.
	late := addr(FloorsMax)
	full.Leave(late, 70)
	if full.Len() != FloorsMax {
		t.Fatalf("%d addresses with a floor of their own, want %d: the table is bounded", full.Len(), FloorsMax)
	}
	if full.Shared() != 70 || full.Of(late) != 70 {
		t.Errorf("past the bound: the shared floor is %d and the address's %d, want 70 for both", full.Shared(), full.Of(late))
	}
	full.Leave(late, 60)
	if full.Shared() != 70 {
		t.Errorf("the shared floor went down to %d", full.Shared())
	}
	// The shared floor holds for every address, also the first ones; an
	// address that has a floor of its own still raises that one.
	if got := full.Of(addr(0)); got != 70 {
		t.Errorf("an address with a floor of 50 of its own, the shared one at 70: %d, want 70", got)
	}
	full.Leave(addr(0), 80)
	if full.Own(addr(0)) != 80 || full.Shared() != 70 || full.Of(addr(0)) != 80 {
		t.Errorf("an address that had a floor of its own: own %d, shared %d, floor %d; want 80, 70, 80", full.Own(addr(0)), full.Shared(), full.Of(addr(0)))
	}
}
