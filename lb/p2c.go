package lb

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// P2C implements Power of Two Choices load balancing with lock-free atomic
// snapshots, per-server atomic connection counters, weighted comparison,
// primary/backup tiers, and optional slow-start recovery ramping.
type P2C struct {
	snap atomic.Pointer[leastConnSnapshot]

	mu          sync.RWMutex
	specs       []ServerSpec
	status      map[string]bool
	ejected     map[string]time.Time
	ejectTimers map[string]*time.Timer
	recovered   map[string]time.Time
	slowStart   time.Duration
	allOut      bool

	conns  map[string]*paddedCounter // mutable under mu
	byAddr map[string]*paddedCounter // immutable map shared with snapshots
}

// NewP2C constructs a Power of Two Choices balancer for the given specs.
func NewP2C(specs []ServerSpec) *P2C {
	norm := normalizeSpecs(specs)
	status := make(map[string]bool, len(norm))
	conns := make(map[string]*paddedCounter, len(norm))
	for _, sp := range norm {
		status[sp.Address] = true
		if _, ok := conns[sp.Address]; !ok {
			conns[sp.Address] = &paddedCounter{}
		}
	}

	b := &P2C{
		specs:       norm,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
		recovered:   make(map[string]time.Time),
		conns:       conns,
	}
	b.rebuildByAddrLocked()
	b.rebuildLocked()
	return b
}

func (b *P2C) rebuildByAddrLocked() {
	m := make(map[string]*paddedCounter, len(b.conns))
	for k, v := range b.conns {
		m[k] = v
	}
	b.byAddr = m
}

func p2cChoose(t *lcTier, i, j int, ramping bool, slowStart time.Duration, now time.Time, needTieRand bool) string {
	cI := t.counts[i].count.Load()
	cJ := t.counts[j].count.Load()

	if t.uniform && !ramping {
		if cJ < cI {
			return t.entries[j].addr
		}
		if cI < cJ {
			return t.entries[i].addr
		}
		if needTieRand && rand.IntN(2) == 1 {
			return t.entries[j].addr
		}
		return t.entries[i].addr
	}

	wI := t.entries[i].weight
	wJ := t.entries[j].weight
	if ramping {
		wI = effectiveWeight(wI, t.entries[i].recoveredAt, slowStart, now)
		wJ = effectiveWeight(wJ, t.entries[j].recoveredAt, slowStart, now)
	}
	if lessWeightedConn(cJ, wJ, cI, wI) {
		return t.entries[j].addr
	}
	if lessWeightedConn(cI, wI, cJ, wJ) {
		return t.entries[i].addr
	}
	if wI != wJ {
		if rand.IntN(wI+wJ) < wJ {
			return t.entries[j].addr
		}
		return t.entries[i].addr
	}
	if needTieRand && rand.IntN(2) == 1 {
		return t.entries[j].addr
	}
	return t.entries[i].addr
}

func nextP2CFromTier(t *lcTier, slowStart time.Duration) string {
	n := len(t.entries)
	if n == 0 {
		return ""
	}
	if n == 1 {
		return t.entries[0].addr
	}

	ramping := false
	var now time.Time
	if t.ramping.Load() {
		now = time.Now()
		if now.Sub(t.rampOrigin) < t.rampMaxDur {
			ramping = true
		} else {
			t.ramping.Store(false)
		}
	}

	// Pick two distinct random indices uniformly over all n*(n-1) ordered pairs.
	i := rand.IntN(n)
	j := rand.IntN(n - 1)
	if j >= i {
		j++
	}
	return p2cChoose(t, i, j, ramping, slowStart, now, false)
}

func nextP2CExcludingFromTier(t *lcTier, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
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

	ramping := false
	var now time.Time
	if t.ramping.Load() {
		now = time.Now()
		if now.Sub(t.rampOrigin) < t.rampMaxDur {
			ramping = true
		} else {
			t.ramping.Store(false)
		}
	}

	// Fast path: sample up to a few attempts to find two distinct non-excluded servers.
	if len(exclude) < n {
		idx0 := -1
		for attempt := 0; attempt < 4; attempt++ {
			k := rand.IntN(n)
			if !isExcluded(t.entries[k].addr, exclude, exclSet) {
				idx0 = k
				break
			}
		}
		if idx0 >= 0 {
			for attempt := 0; attempt < 4; attempt++ {
				k := rand.IntN(n - 1)
				if k >= idx0 {
					k++
				}
				if !isExcluded(t.entries[k].addr, exclude, exclSet) {
					return p2cChoose(t, idx0, k, ramping, slowStart, now, false)
				}
			}
		}
	}

	// Fallback: zero-alloc single-pass reservoir sample of 2 distinct non-excluded entries.
	idx0, idx1 := -1, -1
	seen := 0
	for idx, e := range t.entries {
		if isExcluded(e.addr, exclude, exclSet) {
			continue
		}
		seen++
		if seen == 1 {
			idx0 = idx
		} else if seen == 2 {
			idx1 = idx
		} else {
			r := rand.IntN(seen)
			if r == 0 {
				idx0 = idx
			} else if r == 1 {
				idx1 = idx
			}
		}
	}
	if seen == 0 {
		return ""
	}
	if seen == 1 {
		return t.entries[idx0].addr
	}
	return p2cChoose(t, idx0, idx1, ramping, slowStart, now, true)
}

func (b *P2C) Next() (string, error) {
	snap := b.snap.Load()
	if s := nextP2CFromTier(snap.primaries, snap.slowStart); s != "" {
		return s, nil
	}
	if s := nextP2CFromTier(snap.backups, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *P2C) NextExcluding(exclude []string) (string, error) {
	if len(exclude) == 0 {
		return b.Next()
	}
	snap := b.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := nextP2CExcludingFromTier(snap.primaries, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := nextP2CExcludingFromTier(snap.backups, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *P2C) OnConnect(server string) {
	if c, ok := b.snap.Load().byAddr[server]; ok {
		c.count.Add(1)
		return
	}
	b.mu.Lock()
	c, ok := b.conns[server]
	if !ok {
		c = &paddedCounter{}
		b.conns[server] = c
		b.rebuildByAddrLocked()
		b.rebuildLocked()
	}
	b.mu.Unlock()
	c.count.Add(1)
}

func (b *P2C) OnDisconnect(server string) {
	c, ok := b.snap.Load().byAddr[server]
	if !ok {
		return
	}
	for {
		cur := c.count.Load()
		if cur <= 0 {
			return
		}
		if c.count.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

func (b *P2C) UpdateStatus(server string, healthy bool) {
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

func (b *P2C) rebuildLocked() {
	now := time.Now()
	primaries, backups, allOut := activeTiers(b.specs, b.status, b.ejected, b.recovered, b.slowStart, now)
	pTier, pAdded := buildLCTier(primaries, b.conns, b.slowStart, now)
	bTier, bAdded := buildLCTier(backups, b.conns, b.slowStart, now)
	if pAdded || bAdded {
		b.rebuildByAddrLocked()
	}
	b.allOut = allOut
	b.snap.Store(&leastConnSnapshot{
		primaries: pTier,
		backups:   bTier,
		byAddr:    b.byAddr,
		slowStart: b.slowStart,
		allOut:    allOut,
	})
}

func (b *P2C) Eject(server string, d time.Duration) {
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

func (b *P2C) MarkDraining(server string) {
	b.UpdateStatus(server, false)
}

func (b *P2C) IsHealthy(server string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.status[server] && (b.allOut || !ejectedNow(b.ejected, server))
}

func (b *P2C) AllOut() bool {
	return b.snap.Load().allOut
}

func (b *P2C) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return addrsFromSpecs(b.specs)
}

func (b *P2C) ServerSpecs() []ServerSpec {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return copySpecs(b.specs)
}

func (b *P2C) SetSlowStart(d time.Duration) {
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

func (b *P2C) UpdateServers(servers []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(mergeSpecsFromStrings(b.specs, servers))
}

func (b *P2C) UpdateServerSpecs(specs []ServerSpec) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(normalizeSpecs(specs))
}

func (b *P2C) updateSpecsLocked(norm []ServerSpec) {
	b.specs = norm
	newStatus := make(map[string]bool, len(norm))
	newConns := make(map[string]*paddedCounter, len(norm))
	for _, sp := range norm {
		if st, ok := b.status[sp.Address]; ok {
			newStatus[sp.Address] = st
		} else {
			newStatus[sp.Address] = true
		}
		if c, ok := b.conns[sp.Address]; ok {
			newConns[sp.Address] = c
		} else {
			newConns[sp.Address] = &paddedCounter{}
		}
	}
	b.status = newStatus
	b.conns = newConns
	pruneStateLocked(b.ejected, b.ejectTimers, b.recovered, norm)
	b.rebuildByAddrLocked()
	b.rebuildLocked()
}
