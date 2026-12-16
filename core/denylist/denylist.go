// Package denylist provides a process-wide, TTL-aware dynamic IP/CIDR
// denylist that is mutated at runtime (via the admin API) and consulted when
// a request, an L4 connection or a UDP session starts; OnAdd lets the proxy
// also close what a newly blocked client already has open.
//
// It is deliberately separate from the static per-listener ip_denylist
// (config-driven, compiled at boot). This one is for DYNAMIC, EXPIRING blocks
// pushed by an external controller — e.g. an abuse detector reading the
// access log — without a config reload or process restart. Because the Default
// instance is process-global, blocks apply to every listener/site and survive
// SIGHUP config reloads (which rebuild HTTPServers but not this set).
//
// Single-host blocks (the common case) are stored in an exact-match map for
// O(1) lookup; CIDR ranges fall back to a linear scan (expected small).
package denylist

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Default is the process-wide dynamic denylist. The admin API mutates it and
// every HTTPServer consults it; a single instance means a block applies to all
// sites and survives config reloads.
var Default = New()

// MinPrefixV4 and MinPrefixV6 are the widest ranges Add accepts. A /8 is the
// largest IPv4 block ever delegated to a single organisation, and no single
// IPv6 allocation is wider than a /16 (the RIRs hold /12s and hand out /19 to
// /32 to providers). A wider range — 0.0.0.0/0, ::/0, or ::ffff:0:0/96, which
// is all of IPv4 in mapped form — spans unrelated networks and can only be a
// mistake or an attempt to black-hole most clients, so it is refused.
const (
	MinPrefixV4 = 8
	MinPrefixV6 = 16
)

// checkWidth refuses a range wider than MinPrefixV4 / MinPrefixV6. An
// IPv4-mapped IPv6 range (::ffff:a.b.c.d/96 and longer) is measured as the
// IPv4 range it matches: net.IPNet.Contains compares IPv4 clients against it.
func checkWidth(n *net.IPNet) error {
	ones, bits := n.Mask.Size()
	if n.IP.To4() != nil {
		if bits == 8*net.IPv6len {
			ones -= 96
		}
		if ones < MinPrefixV4 {
			return fmt.Errorf("%s covers more than an IPv4 /%d: refusing to block it", n, MinPrefixV4)
		}
		return nil
	}
	if ones < MinPrefixV6 {
		return fmt.Errorf("%s covers more than an IPv6 /%d: refusing to block it", n, MinPrefixV6)
	}
	return nil
}

// MaxEntries is the default cap on total stored entries (exact + ranges) to
// prevent unbounded memory growth. Expired entries are swept automatically
// before rejecting new additions.
const MaxEntries = 100000

// ErrDenylistFull is returned by Add when the denylist has reached its max
// entry cap even after sweeping expired entries.
var ErrDenylistFull = errors.New("denylist is at maximum capacity")

func ipToAddr(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

type entry struct {
	cidr      string     // canonical key (normalized bare IP or CIDR network)
	ipnet     *net.IPNet // set for range entries; nil for exact single-IP entries
	expiresAt time.Time  // zero = never expires
}

// Dynamic is a thread-safe, TTL-aware IP/CIDR denylist.
type Dynamic struct {
	mu         sync.RWMutex
	exact      map[netip.Addr]entry // key: unmapped netip.Addr (zero-alloc lookup)
	ranges     map[string]entry     // key: canonical CIDR (net.IPNet.String()) for multi-host blocks
	maxEntries int                  // 0 defaults to MaxEntries

	subMu   sync.Mutex
	subs    map[int]func() // OnAdd callbacks
	nextSub int

	// size is len(exact)+len(ranges), kept under mu, so that Empty can
	// answer without the lock.
	size atomic.Int64
}

func (d *Dynamic) maxCap() int {
	if d.maxEntries > 0 {
		return d.maxEntries
	}
	return MaxEntries
}

// SetMaxEntries overrides the maximum entry cap (<=0 restores MaxEntries).
func (d *Dynamic) SetMaxEntries(max int) {
	d.mu.Lock()
	d.maxEntries = max
	d.mu.Unlock()
}

// syncSize records the entry count; d.mu held for writing.
func (d *Dynamic) syncSize() { d.size.Store(int64(len(d.exact) + len(d.ranges))) }

// Empty reports whether the list holds no entry (expired ones included):
// when it does, Blocked is false for every address.
func (d *Dynamic) Empty() bool { return d.size.Load() == 0 }

// Entry is the public view of a denylist row (List / admin API).
type Entry struct {
	CIDR      string     `json:"cidr"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// New returns an empty Dynamic denylist.
func New() *Dynamic {
	return &Dynamic{
		exact:      make(map[netip.Addr]entry),
		ranges:     make(map[string]entry),
		maxEntries: MaxEntries,
	}
}

func expPtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	tt := t
	return &tt
}

// Add inserts a single IP ("1.2.3.4", "2001:db8::1") or CIDR ("1.2.3.0/24")
// into the denylist with an optional TTL (ttl<=0 means never expire). Adding
// an existing key replaces it (refreshes the TTL). Returns the normalized
// entry, or an error if the input is not a valid IP/CIDR or is a range wider
// than MinPrefixV4 / MinPrefixV6. The OnAdd callbacks run after the entry is
// in place.
func (d *Dynamic) Add(ipOrCIDR string, ttl time.Duration) (Entry, error) {
	ent, err := d.add(ipOrCIDR, ttl)
	if err == nil {
		d.notifyAdd()
	}
	return ent, err
}

func (d *Dynamic) ensureCapacityLocked(now time.Time) error {
	capLimit := d.maxCap()
	if len(d.exact)+len(d.ranges) < capLimit {
		return nil
	}
	d.sweepLocked(now)
	if len(d.exact)+len(d.ranges) >= capLimit {
		return ErrDenylistFull
	}
	return nil
}

func (d *Dynamic) add(ipOrCIDR string, ttl time.Duration) (Entry, error) {
	ipOrCIDR = strings.TrimSpace(ipOrCIDR)
	if ipOrCIDR == "" {
		return Entry{}, fmt.Errorf("empty ip/cidr")
	}
	now := time.Now()
	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}

	if ip, ipnet, err := net.ParseCIDR(ipOrCIDR); err == nil {
		if err := checkWidth(ipnet); err != nil {
			return Entry{}, err
		}
		ones, bits := ipnet.Mask.Size()
		d.mu.Lock()
		defer d.mu.Unlock()
		defer d.syncSize()
		if ones == bits { // /32 or /128 → single host
			addr, ok := ipToAddr(ip)
			if !ok {
				return Entry{}, fmt.Errorf("invalid ip/cidr: %q", ipOrCIDR)
			}
			if _, exists := d.exact[addr]; !exists {
				if err := d.ensureCapacityLocked(now); err != nil {
					return Entry{}, err
				}
			}
			key := ip.String()
			d.exact[addr] = entry{cidr: key, expiresAt: exp}
			return Entry{CIDR: key, ExpiresAt: expPtr(exp)}, nil
		}
		key := ipnet.String()
		if _, exists := d.ranges[key]; !exists {
			if err := d.ensureCapacityLocked(now); err != nil {
				return Entry{}, err
			}
		}
		d.ranges[key] = entry{cidr: key, ipnet: ipnet, expiresAt: exp}
		return Entry{CIDR: key, ExpiresAt: expPtr(exp)}, nil
	}

	if ip := net.ParseIP(ipOrCIDR); ip != nil {
		addr, ok := ipToAddr(ip)
		if !ok {
			return Entry{}, fmt.Errorf("invalid ip/cidr: %q", ipOrCIDR)
		}
		key := ip.String()
		d.mu.Lock()
		defer d.mu.Unlock()
		defer d.syncSize()
		if _, exists := d.exact[addr]; !exists {
			if err := d.ensureCapacityLocked(now); err != nil {
				return Entry{}, err
			}
		}
		d.exact[addr] = entry{cidr: key, expiresAt: exp}
		return Entry{CIDR: key, ExpiresAt: expPtr(exp)}, nil
	}

	return Entry{}, fmt.Errorf("invalid ip/cidr: %q", ipOrCIDR)
}

// OnAdd registers fn to run after every successful Add, on the caller's
// goroutine, once Blocked already reports the new entry: a proxy uses it to
// close the open connections of a client that has just been blocked (the
// list is otherwise consulted only when a request or connection starts).
// fn must not block. The returned function unregisters fn.
func (d *Dynamic) OnAdd(fn func()) (remove func()) {
	d.subMu.Lock()
	defer d.subMu.Unlock()
	if d.subs == nil {
		d.subs = make(map[int]func())
	}
	id := d.nextSub
	d.nextSub++
	d.subs[id] = fn
	return func() {
		d.subMu.Lock()
		delete(d.subs, id)
		d.subMu.Unlock()
	}
}

func (d *Dynamic) notifyAdd() {
	d.subMu.Lock()
	fns := make([]func(), 0, len(d.subs))
	for _, fn := range d.subs {
		fns = append(fns, fn)
	}
	d.subMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// Blocked reports whether ip is currently denied (present and not expired).
// Hot path: zero-allocation exact-match netip.Addr lookup first, then CIDR scan.
func (d *Dynamic) Blocked(ip net.IP) bool {
	addr, ok := ipToAddr(ip)
	if !ok {
		return false
	}
	now := time.Now()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e, ok := d.exact[addr]; ok {
		if e.expiresAt.IsZero() || now.Before(e.expiresAt) {
			return true
		}
	}
	for _, e := range d.ranges {
		if e.ipnet != nil && e.ipnet.Contains(ip) {
			if e.expiresAt.IsZero() || now.Before(e.expiresAt) {
				return true
			}
		}
	}
	return false
}

// Remove deletes an IP/CIDR from the denylist. Returns true if it was present.
func (d *Dynamic) Remove(ipOrCIDR string) bool {
	ipOrCIDR = strings.TrimSpace(ipOrCIDR)
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.syncSize()
	if ip, ipnet, err := net.ParseCIDR(ipOrCIDR); err == nil {
		ones, bits := ipnet.Mask.Size()
		if ones == bits {
			if addr, ok := ipToAddr(ip); ok {
				if _, exists := d.exact[addr]; exists {
					delete(d.exact, addr)
					return true
				}
			}
			return false
		}
		key := ipnet.String()
		if _, ok := d.ranges[key]; ok {
			delete(d.ranges, key)
			return true
		}
		return false
	}
	if ip := net.ParseIP(ipOrCIDR); ip != nil {
		if addr, ok := ipToAddr(ip); ok {
			if _, exists := d.exact[addr]; exists {
				delete(d.exact, addr)
				return true
			}
		}
	}
	return false
}

// List returns the currently-active (non-expired) entries, sorted by CIDR.
func (d *Dynamic) List() []Entry {
	now := time.Now()
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Entry, 0, len(d.exact)+len(d.ranges))
	add := func(e entry) {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			return // expired
		}
		out = append(out, Entry{CIDR: e.cidr, ExpiresAt: expPtr(e.expiresAt)})
	}
	for _, e := range d.exact {
		add(e)
	}
	for _, e := range d.ranges {
		add(e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}

// Count returns the number of stored entries (including not-yet-swept expired).
func (d *Dynamic) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.exact) + len(d.ranges)
}

// Sweep removes expired entries and returns how many were removed.
func (d *Dynamic) Sweep() int {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.syncSize()
	return d.sweepLocked(now)
}

func (d *Dynamic) sweepLocked(now time.Time) int {
	removed := 0
	for k, e := range d.exact {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			delete(d.exact, k)
			removed++
		}
	}
	for k, e := range d.ranges {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			delete(d.ranges, k)
			removed++
		}
	}
	return removed
}

// StartSweeper launches a background goroutine that evicts expired entries on
// the given interval (default 1m). Intended to be called once per process for
// the Default instance; runs for the process lifetime.
func (d *Dynamic) StartSweeper(interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			d.Sweep()
		}
	}()
}
