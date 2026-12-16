package lb

import (
	"math"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maglevSmallM    = 6553  // prime; used when configured tier total weight <= 64
	maglevLargeM    = 65537 // prime; used when configured tier total weight > 64
	maglevMaxSlots  = 4096  // cap virtual slots when total weight is very large
	maglevEmptySlot = ^uint32(0)

	// Fixed deterministic SipHash-2-4 keys (consistent across restarts).
	maglevKey1K0  uint64 = 0x506172746974696f
	maglevKey1K1  uint64 = 0x6e4d61676c657631
	maglevKey2K0  uint64 = 0x4d61676c6576536b
	maglevKey2K1  uint64 = 0x6970486173684b32
	maglevSlot1K0 uint64 = 0x0706050403020100
	maglevSlot1K1 uint64 = 0x0f0e0d0c0b0a0908
	maglevSlot2K0 uint64 = 0x1716151413121110
	maglevSlot2K1 uint64 = 0x1f1e1d1c1b1a1918
)

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13)
	v1 ^= v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16)
	v3 ^= v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21)
	v3 ^= v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17)
	v1 ^= v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}

// sipHash24 computes standard SipHash-2-4 over s with zero allocations.
func sipHash24(s string, k0, k1 uint64) uint64 {
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573

	n := len(s)
	i := 0
	for ; i+8 <= n; i += 8 {
		m := uint64(s[i]) |
			uint64(s[i+1])<<8 |
			uint64(s[i+2])<<16 |
			uint64(s[i+3])<<24 |
			uint64(s[i+4])<<32 |
			uint64(s[i+5])<<40 |
			uint64(s[i+6])<<48 |
			uint64(s[i+7])<<56
		v3 ^= m
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0 ^= m
	}

	b := uint64(n&0xff) << 56
	switch n - i {
	case 7:
		b |= uint64(s[i+6]) << 48
		fallthrough
	case 6:
		b |= uint64(s[i+5]) << 40
		fallthrough
	case 5:
		b |= uint64(s[i+4]) << 32
		fallthrough
	case 4:
		b |= uint64(s[i+3]) << 24
		fallthrough
	case 3:
		b |= uint64(s[i+2]) << 16
		fallthrough
	case 2:
		b |= uint64(s[i+1]) << 8
		fallthrough
	case 1:
		b |= uint64(s[i])
	}

	v3 ^= b
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= b

	v2 ^= 0xff
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)

	return v0 ^ v1 ^ v2 ^ v3
}

func sipHash24Bytes(data []byte, k0, k1 uint64) uint64 {
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573

	n := len(data)
	i := 0
	for ; i+8 <= n; i += 8 {
		m := uint64(data[i]) |
			uint64(data[i+1])<<8 |
			uint64(data[i+2])<<16 |
			uint64(data[i+3])<<24 |
			uint64(data[i+4])<<32 |
			uint64(data[i+5])<<40 |
			uint64(data[i+6])<<48 |
			uint64(data[i+7])<<56
		v3 ^= m
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0 ^= m
	}

	b := uint64(n&0xff) << 56
	switch n - i {
	case 7:
		b |= uint64(data[i+6]) << 48
		fallthrough
	case 6:
		b |= uint64(data[i+5]) << 40
		fallthrough
	case 5:
		b |= uint64(data[i+4]) << 32
		fallthrough
	case 4:
		b |= uint64(data[i+3]) << 24
		fallthrough
	case 3:
		b |= uint64(data[i+2]) << 16
		fallthrough
	case 2:
		b |= uint64(data[i+1]) << 8
		fallthrough
	case 1:
		b |= uint64(data[i])
	}

	v3 ^= b
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= b

	v2 ^= 0xff
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)

	return v0 ^ v1 ^ v2 ^ v3
}

func maglevSlotHashes(addr string, slot int) (h1, h2 uint64) {
	var buf [128]byte
	var raw []byte
	if len(addr)+9 <= len(buf) {
		raw = buf[:len(addr)+9]
	} else {
		raw = make([]byte, len(addr)+9)
	}
	n := copy(raw, addr)
	raw[n] = '#'
	u := uint64(slot)
	raw[n+1] = byte(u)
	raw[n+2] = byte(u >> 8)
	raw[n+3] = byte(u >> 16)
	raw[n+4] = byte(u >> 24)
	raw[n+5] = byte(u >> 32)
	raw[n+6] = byte(u >> 40)
	raw[n+7] = byte(u >> 48)
	raw[n+8] = byte(u >> 56)
	h1 = sipHash24Bytes(raw, maglevSlot1K0, maglevSlot1K1)
	h2 = sipHash24Bytes(raw, maglevSlot2K0, maglevSlot2K1)
	return h1, h2
}

// buildMaglevTable builds Google's Maglev O(1) lookup table of prime size m
// mapping each table slot [0, m) to an index in entries [0, len(entries)).
// entries must be sorted deterministically (by addr) before calling.
func buildMaglevTable(entries []activeEntry, weights []int, m int) []uint32 {
	n := len(entries)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return []uint32{0}
	}

	var totalWeight int64
	for _, w := range weights {
		if w < 1 {
			w = 1
		}
		totalWeight += int64(w)
	}

	maxSlots := maglevMaxSlots
	if maxSlots > m/2 {
		maxSlots = m / 2
	}
	if maxSlots < n && n < m {
		maxSlots = n
	}

	slotsPerServer := make([]int, n)
	totalSlots := 0
	if totalWeight <= int64(maxSlots) {
		for i, w := range weights {
			if w < 1 {
				w = 1
			}
			slotsPerServer[i] = w
			totalSlots += w
		}
	} else {
		for i, w := range weights {
			if w < 1 {
				w = 1
			}
			s := int(math.Round(float64(w) * float64(maxSlots) / float64(totalWeight)))
			if s < 1 {
				s = 1
			}
			slotsPerServer[i] = s
			totalSlots += s
		}
	}

	// Guard against pathological configurations with >= m distinct servers.
	if totalSlots >= m {
		totalSlots = m - 1
	}

	owner := make([]uint32, 0, totalSlots)
	cur := make([]int, 0, totalSlots)
	skip := make([]int, 0, totalSlots)
	m64 := uint64(m)
	mMinus1 := uint64(m - 1)

	for i, e := range entries {
		sCount := slotsPerServer[i]
		for slot := 0; slot < sCount && len(owner) < totalSlots; slot++ {
			h1, h2 := maglevSlotHashes(e.addr, slot)
			owner = append(owner, uint32(i))
			cur = append(cur, int(h1%m64))
			skip = append(skip, int(h2%mMinus1)+1)
		}
	}

	table := make([]uint32, m)
	for i := range table {
		table[i] = maglevEmptySlot
	}

	k := len(owner)
	filled := 0
	for filled < m {
		for i := 0; i < k; i++ {
			c := cur[i]
			sk := skip[i]
			for table[c] != maglevEmptySlot {
				c += sk
				if c >= m {
					c -= m
				}
			}
			table[c] = owner[i]
			c += sk
			if c >= m {
				c -= m
			}
			cur[i] = c
			filled++
			if filled == m {
				break
			}
		}
	}
	return table
}

type maglevRampCache struct {
	effWeights []int
	table      []uint32
	builtAt    time.Time
}

type maglevTier struct {
	entries     []activeEntry // sorted by addr for DNS-order invariance
	table       []uint32      // full-weight steady-state Maglev lookup table
	m           int
	ramping     atomic.Bool
	rampOrigin  time.Time
	rampMaxDur  time.Duration
	rampMinStep time.Duration
	rampMu      sync.Mutex
	rampCache   atomic.Pointer[maglevRampCache]
}

func buildMaglevTier(entries []activeEntry, configuredTotalWeight int64, slowStart time.Duration, now time.Time) *maglevTier {
	t := &maglevTier{}
	if len(entries) == 0 {
		return t
	}
	sorted := make([]activeEntry, len(entries))
	copy(sorted, entries)
	slices.SortFunc(sorted, func(a, b activeEntry) int {
		return strings.Compare(a.addr, b.addr)
	})
	t.entries = sorted

	m := maglevSmallM
	if configuredTotalWeight > 64 {
		m = maglevLargeM
	}
	t.m = m

	fullWeights := make([]int, len(sorted))
	for i, e := range sorted {
		fullWeights[i] = e.weight
	}
	t.table = buildMaglevTable(sorted, fullWeights, m)

	ramping, maxRem := tierRampWindow(sorted, slowStart, now)
	if ramping {
		t.ramping.Store(true)
		t.rampOrigin = now
		t.rampMaxDur = maxRem
		minStep := slowStart / 64
		if minStep < time.Millisecond {
			minStep = time.Millisecond
		}
		t.rampMinStep = minStep

		effW := make([]int, len(sorted))
		for i, e := range sorted {
			effW[i] = effectiveWeight(e.weight, e.recoveredAt, slowStart, now)
		}
		t.rampCache.Store(&maglevRampCache{
			effWeights: effW,
			table:      buildMaglevTable(sorted, effW, m),
			builtAt:    now,
		})
	}
	return t
}

func (t *maglevTier) weightsChanged(cached []int, slowStart time.Duration, now time.Time) bool {
	if len(cached) != len(t.entries) {
		return true
	}
	for i, e := range t.entries {
		if effectiveWeight(e.weight, e.recoveredAt, slowStart, now) != cached[i] {
			return true
		}
	}
	return false
}

func (t *maglevTier) tableForLookup(slowStart time.Duration) []uint32 {
	if !t.ramping.Load() {
		return t.table
	}
	now := time.Now()
	if now.Sub(t.rampOrigin) >= t.rampMaxDur {
		t.ramping.Store(false)
		return t.table
	}
	cache := t.rampCache.Load()
	if cache != nil && (now.Sub(cache.builtAt) < t.rampMinStep || !t.weightsChanged(cache.effWeights, slowStart, now)) {
		return cache.table
	}
	t.rampMu.Lock()
	defer t.rampMu.Unlock()
	cache = t.rampCache.Load()
	if cache != nil && (now.Sub(cache.builtAt) < t.rampMinStep || !t.weightsChanged(cache.effWeights, slowStart, now)) {
		return cache.table
	}
	effW := make([]int, len(t.entries))
	for i, e := range t.entries {
		effW[i] = effectiveWeight(e.weight, e.recoveredAt, slowStart, now)
	}
	tbl := buildMaglevTable(t.entries, effW, t.m)
	t.rampCache.Store(&maglevRampCache{
		effWeights: effW,
		table:      tbl,
		builtAt:    now,
	})
	return tbl
}

func (t *maglevTier) lookup(key string, slowStart time.Duration) string {
	n := len(t.entries)
	if n == 0 {
		return ""
	}
	if n == 1 {
		return t.entries[0].addr
	}
	tbl := t.tableForLookup(slowStart)
	h := sipHash24(key, maglevKey1K0, maglevKey1K1)
	idx := h % uint64(len(tbl))
	return t.entries[tbl[idx]].addr
}

func (t *maglevTier) lookupExcluding(key string, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
	n := len(t.entries)
	if n == 0 {
		return ""
	}
	if n == 1 {
		if !isExcluded(t.entries[0].addr, exclude, exclSet) {
			return t.entries[0].addr
		}
		return ""
	}
	tbl := t.tableForLookup(slowStart)
	m := uint64(len(tbl))
	h1 := sipHash24(key, maglevKey1K0, maglevKey1K1)
	idx := h1 % m
	cand := t.entries[tbl[idx]].addr
	if !isExcluded(cand, exclude, exclSet) {
		return cand
	}

	// Avoid scanning all M slots when every server in this tier is excluded.
	if len(exclude) >= n {
		anyAvail := false
		for _, e := range t.entries {
			if !isExcluded(e.addr, exclude, exclSet) {
				anyAvail = true
				break
			}
		}
		if !anyAvail {
			return ""
		}
	}

	h2 := sipHash24(key, maglevKey2K0, maglevKey2K1)
	skip := h2%(m-1) + 1
	for probes := uint64(1); probes < m; probes++ {
		idx += skip
		if idx >= m {
			idx -= m
		}
		cand = t.entries[tbl[idx]].addr
		if !isExcluded(cand, exclude, exclSet) {
			return cand
		}
	}
	return ""
}

type maglevSnapshot struct {
	primaries   *maglevTier
	backups     *maglevTier
	primariesRR *rrTier
	backupsRR   *rrTier
	slowStart   time.Duration
	allOut      bool
}

// ConsistentHash implements Google's Maglev O(1) consistent-hash load balancer
// with weighted virtual slots, deterministic SipHash-2-4 hashing, lock-free
// atomic table snapshots, primary/backup tiers, and slow-start ramping.
type ConsistentHash struct {
	_           [64]byte
	current     atomic.Uint64
	_           [56]byte
	exclCounter atomic.Uint64
	_           [56]byte
	snap        atomic.Pointer[maglevSnapshot]

	mu          sync.RWMutex
	specs       []ServerSpec
	status      map[string]bool
	ejected     map[string]time.Time
	ejectTimers map[string]*time.Timer
	recovered   map[string]time.Time
	slowStart   time.Duration
	allOut      bool
}

// NewConsistentHash constructs a Maglev consistent-hash balancer for specs.
func NewConsistentHash(specs []ServerSpec) *ConsistentHash {
	norm := normalizeSpecs(specs)
	status := make(map[string]bool, len(norm))
	for _, sp := range norm {
		status[sp.Address] = true
	}

	b := &ConsistentHash{
		specs:       norm,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
		recovered:   make(map[string]time.Time),
	}
	b.rebuildLocked()
	return b
}

func (b *ConsistentHash) NextForKey(key string) (string, error) {
	snap := b.snap.Load()
	if s := snap.primaries.lookup(key, snap.slowStart); s != "" {
		return s, nil
	}
	if s := snap.backups.lookup(key, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *ConsistentHash) NextForKeyExcluding(key string, exclude []string) (string, error) {
	if len(exclude) == 0 {
		return b.NextForKey(key)
	}
	snap := b.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := snap.primaries.lookupExcluding(key, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := snap.backups.lookupExcluding(key, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *ConsistentHash) nextRRFromTier(t *rrTier, slowStart time.Duration) string {
	if len(t.entries) == 0 {
		return ""
	}
	if t.ramping.Load() {
		now := time.Now()
		if now.Sub(t.rampOrigin) < t.rampMaxDur {
			return t.online.next(t.entries, slowStart, now)
		}
		t.ramping.Store(false)
	}
	if n := uint64(len(t.schedule)); n > 0 {
		idx := (b.current.Add(1) - 1) % n
		return t.schedule[idx]
	}
	return t.online.next(t.entries, 0, time.Time{})
}

func (b *ConsistentHash) nextRRExcludingFromTier(t *rrTier, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
	if len(t.entries) == 0 {
		return ""
	}
	if t.ramping.Load() {
		now := time.Now()
		if now.Sub(t.rampOrigin) < t.rampMaxDur {
			return t.online.nextExcluding(t.entries, slowStart, now, exclude, exclSet)
		}
		t.ramping.Store(false)
	}
	if n := uint64(len(t.schedule)); n > 0 {
		idx := (b.current.Add(1) - 1) % n
		cand := t.schedule[idx]
		if !isExcluded(cand, exclude, exclSet) {
			return cand
		}
		var total int64
		for _, e := range t.entries {
			if !isExcluded(e.addr, exclude, exclSet) {
				total += int64(e.weight)
			}
		}
		if total == 0 {
			return ""
		}
		pos := int64((b.exclCounter.Add(1) - 1) % uint64(total))
		var acc int64
		for _, e := range t.entries {
			if isExcluded(e.addr, exclude, exclSet) {
				continue
			}
			acc += int64(e.weight)
			if pos < acc {
				return e.addr
			}
		}
		return ""
	}
	return t.online.nextExcluding(t.entries, 0, time.Time{}, exclude, exclSet)
}

func (b *ConsistentHash) Next() (string, error) {
	snap := b.snap.Load()
	if s := b.nextRRFromTier(snap.primariesRR, snap.slowStart); s != "" {
		return s, nil
	}
	if s := b.nextRRFromTier(snap.backupsRR, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *ConsistentHash) NextExcluding(exclude []string) (string, error) {
	if len(exclude) == 0 {
		return b.Next()
	}
	snap := b.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := b.nextRRExcludingFromTier(snap.primariesRR, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := b.nextRRExcludingFromTier(snap.backupsRR, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *ConsistentHash) OnConnect(server string)    {}
func (b *ConsistentHash) OnDisconnect(server string) {}

func (b *ConsistentHash) UpdateStatus(server string, healthy bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	prev, existed := b.status[server]
	wasUnhealthy := existed && (!prev || ejectedNow(b.ejected, server))
	b.status[server] = healthy
	if healthy {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
		if wasUnhealthy && b.slowStart > 0 {
			b.recovered[server] = time.Now()
		}
	} else {
		delete(b.recovered, server)
	}
	b.rebuildLocked()
}

func (b *ConsistentHash) rebuildLocked() {
	now := time.Now()
	var cfgPrimW, cfgBackW int64
	for _, sp := range b.specs {
		w := int64(normWeight(sp.Weight))
		if sp.Backup {
			cfgBackW += w
		} else {
			cfgPrimW += w
		}
	}
	primaries, backups, allOut := activeTiers(b.specs, b.status, b.ejected, b.recovered, b.slowStart, now)
	b.allOut = allOut
	b.snap.Store(&maglevSnapshot{
		primaries:   buildMaglevTier(primaries, cfgPrimW, b.slowStart, now),
		backups:     buildMaglevTier(backups, cfgBackW, b.slowStart, now),
		primariesRR: buildRRTier(primaries, b.slowStart, now),
		backupsRR:   buildRRTier(backups, b.slowStart, now),
		slowStart:   b.slowStart,
		allOut:      allOut,
	})
}

func (b *ConsistentHash) Eject(server string, d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d <= 0 {
		wasEjected := ejectedNow(b.ejected, server)
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
		if wasEjected && b.status[server] && b.slowStart > 0 {
			b.recovered[server] = time.Now()
		}
		b.rebuildLocked()
		return
	}
	until := time.Now().Add(d)
	b.ejected[server] = until
	delete(b.recovered, server)
	b.rebuildLocked()
	setEjectionTimerLocked(&b.mu, b.ejected, b.ejectTimers, server, d, until, func() {
		if b.status[server] && b.slowStart > 0 {
			b.recovered[server] = time.Now()
		}
		b.rebuildLocked()
	})
}

func (b *ConsistentHash) MarkDraining(server string) {
	b.UpdateStatus(server, false)
}

func (b *ConsistentHash) IsHealthy(server string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.status[server] && (b.allOut || !ejectedNow(b.ejected, server))
}

func (b *ConsistentHash) AllOut() bool {
	return b.snap.Load().allOut
}

func (b *ConsistentHash) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return addrsFromSpecs(b.specs)
}

func (b *ConsistentHash) ServerSpecs() []ServerSpec {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return copySpecs(b.specs)
}

func (b *ConsistentHash) SetSlowStart(d time.Duration) {
	if d < 0 {
		d = 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.slowStart = d
	if d == 0 {
		clear(b.recovered)
	}
	b.rebuildLocked()
}

func (b *ConsistentHash) UpdateServers(servers []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(mergeSpecsFromStrings(b.specs, servers))
}

func (b *ConsistentHash) UpdateServerSpecs(specs []ServerSpec) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(normalizeSpecs(specs))
}

func (b *ConsistentHash) updateSpecsLocked(norm []ServerSpec) {
	b.specs = norm
	newStatus := make(map[string]bool, len(norm))
	for _, sp := range norm {
		if st, ok := b.status[sp.Address]; ok {
			newStatus[sp.Address] = st
		} else {
			newStatus[sp.Address] = true
		}
	}
	b.status = newStatus
	pruneStateLocked(b.ejected, b.ejectTimers, b.recovered, norm)
	b.rebuildLocked()
}
