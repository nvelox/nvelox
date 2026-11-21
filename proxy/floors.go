package proxy

import "net/netip"

// FloorsMax bounds the relay addresses a Floors keeps a floor of its own
// for; the ones past it share one.
const FloorsMax = 4096

// Floors is what the replay windows of one table leave behind when they
// go: for a relay's address, the newest signed time (unix seconds) of the
// headers taken by its windows that have gone, or begun anew. Their
// counters are forgotten, so a window of that address made from then on
// takes no header that is not newer: a header is bound to its relay's
// address, so a copy can only come as from there.
//
// A window goes only when the system's clock is more than SignatureWindow
// past its newest header, so while that clock runs on, a floor is below
// every header that passes its time check and refuses nothing. It refuses
// when the clock has been set back to a time the relay's windows that went
// had headers of: a copy of one of those, and with it what that relay
// signs by a clock set back as far, until its clock is past the floor.
//
// One relay's floor is nothing to another's, for FloorsMax relay
// addresses: a relay whose clock was never set is not refused for one
// whose clock was. The addresses past FloorsMax share one floor, which
// then holds for every address of the table.
//
// A Floors is not safe for concurrent use. The zero value is empty.
type Floors struct {
	of     map[netip.Addr]uint64
	shared uint64
}

// Of returns the floor of the relay address a: its own, or the shared one
// where that is higher. 0: none.
func (f *Floors) Of(a netip.Addr) uint64 { return max(f.of[a.Unmap()], f.shared) }

// Leave notes that a window of the relay address a, whose newest header
// was signed at latest, forgets its counters: latest goes into the floor
// of a, or into the shared one when FloorsMax addresses have a floor of
// their own already. A floor never goes down. A window that took no
// header (latest 0) leaves nothing.
func (f *Floors) Leave(a netip.Addr, latest uint64) {
	if latest == 0 {
		return
	}
	a = a.Unmap()
	own, known := f.of[a]
	switch {
	case known || len(f.of) < FloorsMax:
		if latest > own {
			if f.of == nil {
				f.of = make(map[netip.Addr]uint64)
			}
			f.of[a] = latest
		}
	case latest > f.shared:
		f.shared = latest
	}
}

// Own returns the floor the relay address a has of its own (0: none),
// Len how many addresses have one, and Shared the floor of the others.
func (f *Floors) Own(a netip.Addr) uint64 { return f.of[a.Unmap()] }
func (f *Floors) Len() int                { return len(f.of) }
func (f *Floors) Shared() uint64          { return f.shared }
