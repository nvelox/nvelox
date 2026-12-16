package lb

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// maxPrecomputedSWRR is the maximum GCD-reduced total weight for which
// RoundRobin precomputes a lock-free SWRR schedule slice in its atomic
// snapshot. Larger total weights fall back to mutex-protected online SWRR.
const maxPrecomputedSWRR = 4096

func normWeight(w int) int {
	if w <= 0 {
		return 1
	}
	return w
}

func specsFromStrings(servers []string) []ServerSpec {
	specs := make([]ServerSpec, len(servers))
	for i, s := range servers {
		specs[i] = ServerSpec{Address: s, Weight: 1}
	}
	return specs
}

func normalizeSpecs(specs []ServerSpec) []ServerSpec {
	out := make([]ServerSpec, len(specs))
	for i, sp := range specs {
		sp.Weight = normWeight(sp.Weight)
		out[i] = sp
	}
	return out
}

func copySpecs(specs []ServerSpec) []ServerSpec {
	out := make([]ServerSpec, len(specs))
	copy(out, specs)
	return out
}

func addrsFromSpecs(specs []ServerSpec) []string {
	out := make([]string, len(specs))
	for i, sp := range specs {
		out[i] = sp.Address
	}
	return out
}

// mergeSpecsFromStrings builds a ServerSpec slice for addrs, preserving Weight
// and Backup flags from prev for any retained server and defaulting new
// servers to Weight: 1, Backup: false.
func mergeSpecsFromStrings(prev []ServerSpec, addrs []string) []ServerSpec {
	byAddr := make(map[string]ServerSpec, len(prev))
	for _, sp := range prev {
		if _, exists := byAddr[sp.Address]; !exists {
			byAddr[sp.Address] = sp
		}
	}
	out := make([]ServerSpec, len(addrs))
	for i, addr := range addrs {
		if old, ok := byAddr[addr]; ok {
			out[i] = ServerSpec{
				Address: addr,
				Weight:  normWeight(old.Weight),
				Backup:  old.Backup,
			}
		} else {
			out[i] = ServerSpec{Address: addr, Weight: 1}
		}
	}
	return out
}

// activeEntry is an immutable description of an available server inside a
// balancer snapshot tier.
type activeEntry struct {
	addr        string
	weight      int
	recoveredAt time.Time
}

// effectiveWeight returns the server's active weight at now, applying linear
// slow-start ramping during [recoveredAt, recoveredAt+slowStart).
func effectiveWeight(weight int, recoveredAt time.Time, slowStart time.Duration, now time.Time) int {
	if weight <= 1 || slowStart <= 0 || recoveredAt.IsZero() {
		if weight < 1 {
			return 1
		}
		return weight
	}
	elapsed := now.Sub(recoveredAt)
	if elapsed >= slowStart {
		return weight
	}
	if elapsed <= 0 {
		return 1
	}
	eff := int(float64(weight) * float64(elapsed) / float64(slowStart))
	if eff < 1 {
		return 1
	}
	if eff > weight {
		return weight
	}
	return eff
}

// activeTiers partitions available servers into primary and backup tiers in
// configuration order.
//
// Tier and AllOut semantics:
//   - Normally, a server is available when active-healthy (status[addr] == true)
//     and not passively ejected at now.
//   - If all primaries are passively ejected (or active-DOWN) while at least one
//     backup is active-healthy and not ejected, primaries is empty, backups holds
//     the healthy backups, and allOut is false (backups take traffic cleanly).
//   - Only when NO server in either tier is both active-healthy and non-ejected,
//     yet at least one server is active-healthy (meaning passive health ejected
//     every up server across both primaries and backups), does allOut become true:
//     all active-healthy servers are placed back into their respective primary and
//     backup tiers so primaries are preferred first and active-DOWN servers stay
//     out.
func activeTiers(
	specs []ServerSpec,
	status map[string]bool,
	ejected map[string]time.Time,
	recovered map[string]time.Time,
	slowStart time.Duration,
	now time.Time,
) (primaries []activeEntry, backups []activeEntry, allOut bool) {
	upCount := 0
	for _, sp := range specs {
		if !status[sp.Address] {
			continue
		}
		upCount++
		if until, ok := ejected[sp.Address]; ok && now.Before(until) {
			continue
		}
		e := makeActiveEntry(sp, recovered, slowStart, now)
		if sp.Backup {
			backups = append(backups, e)
		} else {
			primaries = append(primaries, e)
		}
	}
	if len(primaries) == 0 && len(backups) == 0 && upCount > 0 {
		for _, sp := range specs {
			if !status[sp.Address] {
				continue
			}
			e := makeActiveEntry(sp, recovered, slowStart, now)
			if sp.Backup {
				backups = append(backups, e)
			} else {
				primaries = append(primaries, e)
			}
		}
		return primaries, backups, true
	}
	return primaries, backups, false
}

func makeActiveEntry(sp ServerSpec, recovered map[string]time.Time, slowStart time.Duration, now time.Time) activeEntry {
	e := activeEntry{
		addr:   sp.Address,
		weight: normWeight(sp.Weight),
	}
	if slowStart > 0 && e.weight > 1 {
		if rec, ok := recovered[sp.Address]; ok && !rec.IsZero() && now.Sub(rec) < slowStart {
			e.recoveredAt = rec
		}
	}
	return e
}

// tierRampWindow computes whether any entry in entries is still ramping at now,
// returning the maximum remaining ramp duration relative to now.
func tierRampWindow(entries []activeEntry, slowStart time.Duration, now time.Time) (bool, time.Duration) {
	if slowStart <= 0 {
		return false, 0
	}
	var maxRem time.Duration
	for _, e := range entries {
		if e.weight <= 1 || e.recoveredAt.IsZero() {
			continue
		}
		rem := slowStart - now.Sub(e.recoveredAt)
		if rem > maxRem {
			maxRem = rem
		}
	}
	return maxRem > 0, maxRem
}

// pruneStateLocked drops ejections, timers, and slow-start recovery timestamps
// for servers that are no longer present in specs. mu must be held.
func pruneStateLocked(
	ejected map[string]time.Time,
	timers map[string]*time.Timer,
	recovered map[string]time.Time,
	specs []ServerSpec,
) {
	keep := make(map[string]struct{}, len(specs))
	for _, sp := range specs {
		keep[sp.Address] = struct{}{}
	}
	for s := range ejected {
		if _, ok := keep[s]; !ok {
			delete(ejected, s)
		}
	}
	for s, t := range timers {
		if _, ok := keep[s]; !ok {
			t.Stop()
			delete(timers, s)
		}
	}
	for s := range recovered {
		if _, ok := keep[s]; !ok {
			delete(recovered, s)
		}
	}
}

func makeExcludeSet(exclude []string) map[string]struct{} {
	if len(exclude) <= 8 {
		return nil
	}
	m := make(map[string]struct{}, len(exclude))
	for _, e := range exclude {
		m[e] = struct{}{}
	}
	return m
}

func isExcluded(addr string, exclude []string, exclSet map[string]struct{}) bool {
	if exclSet != nil {
		_, ok := exclSet[addr]
		return ok
	}
	return containsStr(exclude, addr)
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// lessWeightedConn returns true iff cA/wA < cB/wB using exact 128-bit
// cross-multiplication (cA*wB < cB*wA) with negative counts clamped to 0.
func lessWeightedConn(cA int64, wA int, cB int64, wB int) bool {
	if cA < 0 {
		cA = 0
	}
	if cB < 0 {
		cB = 0
	}
	hiA, loA := bits.Mul64(uint64(cA), uint64(wB))
	hiB, loB := bits.Mul64(uint64(cB), uint64(wA))
	return hiA < hiB || (hiA == hiB && loA < loB)
}

// buildSWRRSchedule builds the exact NGINX Smooth Weighted Round-Robin cycle
// for entries when the GCD-reduced total weight is <= maxPrecomputedSWRR.
// Returns nil when the reduced total weight exceeds maxPrecomputedSWRR (signaling
// online SWRR fallback).
func buildSWRRSchedule(entries []activeEntry) []string {
	n := len(entries)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return []string{entries[0].addr}
	}

	g := entries[0].weight
	allEqual := true
	for i := 1; i < n; i++ {
		if entries[i].weight != entries[0].weight {
			allEqual = false
		}
		g = gcdInt(g, entries[i].weight)
	}
	if allEqual {
		sched := make([]string, n)
		for i, e := range entries {
			sched[i] = e.addr
		}
		return sched
	}

	var total int64
	weights := make([]int, n)
	for i, e := range entries {
		w := e.weight / g
		weights[i] = w
		total += int64(w)
	}
	if total > maxPrecomputedSWRR {
		return nil
	}

	sched := make([]string, int(total))
	cw := make([]int, n)
	tot := int(total)
	for step := 0; step < tot; step++ {
		bestIdx := 0
		cw[0] += weights[0]
		bestCW := cw[0]
		for i := 1; i < n; i++ {
			cw[i] += weights[i]
			if cw[i] > bestCW {
				bestIdx = i
				bestCW = cw[i]
			}
		}
		cw[bestIdx] -= tot
		sched[step] = entries[bestIdx].addr
	}
	return sched
}

// swrrOnline holds mutex-protected online Smooth Weighted Round-Robin state,
// used only when a tier's reduced weight exceeds maxPrecomputedSWRR or while a
// server in the tier is actively in its slow-start ramp window.
type swrrOnline struct {
	mu sync.Mutex
	cw []int64
}

func newSWRROnline(n int) *swrrOnline {
	return &swrrOnline{cw: make([]int64, n)}
}

func (s *swrrOnline) next(entries []activeEntry, slowStart time.Duration, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	bestIdx := -1
	var bestCW int64
	for i := range entries {
		w := int64(effectiveWeight(entries[i].weight, entries[i].recoveredAt, slowStart, now))
		s.cw[i] += w
		total += w
		if bestIdx == -1 || s.cw[i] > bestCW {
			bestIdx = i
			bestCW = s.cw[i]
		}
	}
	if bestIdx == -1 {
		return ""
	}
	s.cw[bestIdx] -= total
	return entries[bestIdx].addr
}

func (s *swrrOnline) nextExcluding(entries []activeEntry, slowStart time.Duration, now time.Time, exclude []string, exclSet map[string]struct{}) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	bestIdx := -1
	var bestCW int64
	for i := range entries {
		if isExcluded(entries[i].addr, exclude, exclSet) {
			continue
		}
		w := int64(effectiveWeight(entries[i].weight, entries[i].recoveredAt, slowStart, now))
		s.cw[i] += w
		total += w
		if bestIdx == -1 || s.cw[i] > bestCW {
			bestIdx = i
			bestCW = s.cw[i]
		}
	}
	if bestIdx == -1 {
		return ""
	}
	s.cw[bestIdx] -= total
	return entries[bestIdx].addr
}

// rrTier is an immutable tier snapshot for RoundRobin.
type rrTier struct {
	entries    []activeEntry
	schedule   []string    // precomputed SWRR cycle when reduced total weight <= maxPrecomputedSWRR
	online     *swrrOnline // allocated only when schedule == nil or ramping
	ramping    atomic.Bool
	rampOrigin time.Time
	rampMaxDur time.Duration
}

func buildRRTier(entries []activeEntry, slowStart time.Duration, now time.Time) *rrTier {
	t := &rrTier{entries: entries}
	if len(entries) == 0 {
		return t
	}
	t.schedule = buildSWRRSchedule(entries)
	ramping, maxRem := tierRampWindow(entries, slowStart, now)
	if ramping {
		t.ramping.Store(true)
		t.rampOrigin = now
		t.rampMaxDur = maxRem
	}
	if t.schedule == nil || ramping {
		t.online = newSWRROnline(len(entries))
	}
	return t
}

// randTier is an immutable tier snapshot for Random.
type randTier struct {
	entries     []activeEntry
	uniform     bool
	cumWeights  []int64
	totalWeight int64
	ramping     atomic.Bool
	rampOrigin  time.Time
	rampMaxDur  time.Duration
}

func buildRandTier(entries []activeEntry, slowStart time.Duration, now time.Time) *randTier {
	t := &randTier{entries: entries}
	if len(entries) == 0 {
		return t
	}
	uniform := true
	firstW := entries[0].weight
	for i := 1; i < len(entries); i++ {
		if entries[i].weight != firstW {
			uniform = false
			break
		}
	}
	t.uniform = uniform
	if !uniform {
		cum := make([]int64, len(entries))
		var total int64
		for i, e := range entries {
			total += int64(e.weight)
			cum[i] = total
		}
		t.cumWeights = cum
		t.totalWeight = total
	}
	ramping, maxRem := tierRampWindow(entries, slowStart, now)
	if ramping {
		t.ramping.Store(true)
		t.rampOrigin = now
		t.rampMaxDur = maxRem
	}
	return t
}

// lcTier is an immutable tier snapshot shared by LeastConn and P2C.
type lcTier struct {
	entries    []activeEntry
	counts     []*paddedCounter
	uniform    bool
	ramping    atomic.Bool
	rampOrigin time.Time
	rampMaxDur time.Duration
}

func buildLCTier(entries []activeEntry, conns map[string]*paddedCounter, slowStart time.Duration, now time.Time) (*lcTier, bool) {
	t := &lcTier{entries: entries}
	if len(entries) == 0 {
		return t, false
	}
	counts := make([]*paddedCounter, len(entries))
	added := false
	uniform := true
	firstW := entries[0].weight
	for i, e := range entries {
		if e.weight != firstW {
			uniform = false
		}
		c, ok := conns[e.addr]
		if !ok {
			c = &paddedCounter{}
			conns[e.addr] = c
			added = true
		}
		counts[i] = c
	}
	t.counts = counts
	t.uniform = uniform
	ramping, maxRem := tierRampWindow(entries, slowStart, now)
	if ramping {
		t.ramping.Store(true)
		t.rampOrigin = now
		t.rampMaxDur = maxRem
	}
	return t, added
}
