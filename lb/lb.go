package lb

import (
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrNoServers = errors.New("no healthy servers available")
)

// ServerSpec describes a backend server with optional weight and backup flag.
type ServerSpec struct {
	Address string
	Weight  int  // <= 0 treated as 1
	Backup  bool // used only when all healthy primary servers are unavailable/excluded
}

// Balancer selects a backend server for a new connection.
type Balancer interface {
	Next() (string, error)
	// NextExcluding selects a server excluding the given list (for retries).
	NextExcluding(exclude []string) (string, error)
	// OnConnect notifies the balancer that a connection has been established (for leastconn/p2c).
	OnConnect(server string)
	// OnDisconnect notifies the balancer that a connection has closed (for leastconn/p2c).
	OnDisconnect(server string)
	// UpdateStatus updates the health status of a server.
	UpdateStatus(server string, healthy bool)
	// MarkDraining marks a server as draining (no new connections, existing continue).
	MarkDraining(server string)
	// IsHealthy returns whether a server is currently in the healthy pool.
	IsHealthy(server string) bool
	// UpdateServers replaces the server list (for DNS-based discovery).
	UpdateServers(servers []string)
	// Eject takes a server out of rotation for d (passive health). The
	// ejection expires on its own and is independent of UpdateStatus: an
	// expired ejection never re-enables a server that an active health
	// check or the admin API marked down, and UpdateStatus(server, true)
	// ends an ejection early.
	Eject(server string, d time.Duration)
	// AllOut reports whether passive health has ejected every server that
	// is up: the balancer then uses them as if they were healthy (Next,
	// IsHealthy) until one is back.
	AllOut() bool
	// Servers returns a copy of the configured server list, healthy or not.
	Servers() []string
}

// SpecBalancer is implemented by balancers that accept weighted/backup ServerSpecs
// and optional slow-start recovery ramping.
type SpecBalancer interface {
	Balancer
	UpdateServerSpecs(specs []ServerSpec)
	ServerSpecs() []ServerSpec
	SetSlowStart(d time.Duration)
}

// KeyedBalancer is implemented by consistent-hash balancers that route by
// a per-request key (client IP, URI, header, cookie, query param).
type KeyedBalancer interface {
	Balancer
	NextForKey(key string) (string, error)
	NextForKeyExcluding(key string, exclude []string) (string, error)
}

var (
	_ SpecBalancer  = (*RoundRobin)(nil)
	_ SpecBalancer  = (*Random)(nil)
	_ SpecBalancer  = (*LeastConn)(nil)
	_ SpecBalancer  = (*P2C)(nil)
	_ SpecBalancer  = (*ConsistentHash)(nil)
	_ KeyedBalancer = (*ConsistentHash)(nil)
)

type paddedCounter struct {
	count atomic.Int64
	_     [56]byte
}

type rrSnapshot struct {
	primaries *rrTier
	backups   *rrTier
	slowStart time.Duration
	allOut    bool
}

type randSnapshot struct {
	primaries *randTier
	backups   *randTier
	slowStart time.Duration
	allOut    bool
}

type leastConnSnapshot struct {
	primaries *lcTier
	backups   *lcTier
	byAddr    map[string]*paddedCounter
	slowStart time.Duration
	allOut    bool
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// ejectedNow reports whether server has an ejection that has not expired.
func ejectedNow(ejected map[string]time.Time, server string) bool {
	until, ok := ejected[server]
	return ok && time.Now().Before(until)
}

// stopEjectionTimerLocked stops and removes any pending ejection timer for
// server. mu must be held.
func stopEjectionTimerLocked(timers map[string]*time.Timer, server string) {
	if t, ok := timers[server]; ok {
		t.Stop()
		delete(timers, server)
	}
}

// setEjectionTimerLocked replaces any existing ejection timer for server and
// schedules onExpire when the ejection expires. mu must be held.
func setEjectionTimerLocked(
	mu *sync.RWMutex,
	ejected map[string]time.Time,
	timers map[string]*time.Timer,
	server string,
	d time.Duration,
	until time.Time,
	onExpire func(),
) {
	stopEjectionTimerLocked(timers, server)
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		mu.Lock()
		defer mu.Unlock()
		if timers[server] != t {
			return
		}
		delete(timers, server)
		if cur, ok := ejected[server]; ok && cur.Equal(until) {
			delete(ejected, server)
			onExpire()
		}
	})
	timers[server] = t
}

// NewBalancer creates a new load balancer based on the algorithm name.
func NewBalancer(algorithm string, servers []string) Balancer {
	return NewBalancerSpecs(algorithm, specsFromStrings(servers))
}

// NewBalancerSpecs creates a new load balancer configured with weighted/backup
// ServerSpecs based on the algorithm name.
func NewBalancerSpecs(algorithm string, specs []ServerSpec) Balancer {
	switch algorithm {
	case "roundrobin", "round_robin", "wrr", "weighted":
		return NewRoundRobinSpecs(specs)
	case "leastconn", "least_conn":
		return NewLeastConnSpecs(specs)
	case "random":
		return NewRandomSpecs(specs)
	case "p2c", "power_of_two":
		return NewP2C(specs)
	case "consistent_hash", "maglev", "hash", "ip_hash":
		return NewConsistentHash(specs)
	default:
		return NewRoundRobinSpecs(specs)
	}
}

// RoundRobin implements round-robin and NGINX Smooth Weighted Round-Robin (SWRR)
// with primary/backup tiers and optional slow-start recovery ramping.
type RoundRobin struct {
	_           [64]byte
	current     atomic.Uint64
	_           [56]byte
	exclCounter atomic.Uint64
	_           [56]byte
	snap        atomic.Pointer[rrSnapshot]

	mu          sync.RWMutex
	specs       []ServerSpec         // Configured server specs
	status      map[string]bool      // Current status (active checks / admin)
	ejected     map[string]time.Time // Passive ejections (until)
	ejectTimers map[string]*time.Timer
	recovered   map[string]time.Time // Slow-start recovery timestamps
	slowStart   time.Duration
	allOut      bool // every up server across both tiers is passively ejected
}

func NewRoundRobin(servers []string) *RoundRobin {
	return NewRoundRobinSpecs(specsFromStrings(servers))
}

// NewWeightedRoundRobin is an alias constructor for NewRoundRobinSpecs.
func NewWeightedRoundRobin(specs []ServerSpec) *RoundRobin {
	return NewRoundRobinSpecs(specs)
}

func NewRoundRobinSpecs(specs []ServerSpec) *RoundRobin {
	norm := normalizeSpecs(specs)
	status := make(map[string]bool, len(norm))
	for _, sp := range norm {
		status[sp.Address] = true
	}

	b := &RoundRobin{
		specs:       norm,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
		recovered:   make(map[string]time.Time),
	}
	b.rebuildLocked()
	return b
}

func (b *RoundRobin) nextFromTier(t *rrTier, slowStart time.Duration) string {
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

func (b *RoundRobin) nextExcludingFromTier(t *rrTier, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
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

func (b *RoundRobin) Next() (string, error) {
	snap := b.snap.Load()
	if s := b.nextFromTier(snap.primaries, snap.slowStart); s != "" {
		return s, nil
	}
	if s := b.nextFromTier(snap.backups, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *RoundRobin) NextExcluding(exclude []string) (string, error) {
	if len(exclude) == 0 {
		return b.Next()
	}
	snap := b.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := b.nextExcludingFromTier(snap.primaries, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := b.nextExcludingFromTier(snap.backups, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *RoundRobin) UpdateStatus(server string, healthy bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	prev, existed := b.status[server]
	wasUnhealthy := existed && (!prev || ejectedNow(b.ejected, server))
	b.status[server] = healthy
	if healthy {
		delete(b.ejected, server) // an explicit "up" ends a passive ejection
		stopEjectionTimerLocked(b.ejectTimers, server)
		if wasUnhealthy && b.slowStart > 0 {
			b.recovered[server] = time.Now()
		}
	} else {
		delete(b.recovered, server)
	}
	b.rebuildLocked()
}

// rebuildLocked recomputes and publishes the healthy snapshot, preserving order. b.mu held.
func (b *RoundRobin) rebuildLocked() {
	now := time.Now()
	primaries, backups, allOut := activeTiers(b.specs, b.status, b.ejected, b.recovered, b.slowStart, now)
	b.allOut = allOut
	b.snap.Store(&rrSnapshot{
		primaries: buildRRTier(primaries, b.slowStart, now),
		backups:   buildRRTier(backups, b.slowStart, now),
		slowStart: b.slowStart,
		allOut:    allOut,
	})
}

func (b *RoundRobin) Eject(server string, d time.Duration) {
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

func (b *RoundRobin) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return addrsFromSpecs(b.specs)
}

func (b *RoundRobin) ServerSpecs() []ServerSpec {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return copySpecs(b.specs)
}

func (b *RoundRobin) SetSlowStart(d time.Duration) {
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

func (b *RoundRobin) OnConnect(server string)    {}
func (b *RoundRobin) OnDisconnect(server string) {}

func (b *RoundRobin) MarkDraining(server string) {
	b.UpdateStatus(server, false)
}

func (b *RoundRobin) AllOut() bool {
	return b.snap.Load().allOut
}

func (b *RoundRobin) IsHealthy(server string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.status[server] && (b.allOut || !ejectedNow(b.ejected, server))
}

func (b *RoundRobin) UpdateServers(servers []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(mergeSpecsFromStrings(b.specs, servers))
}

func (b *RoundRobin) UpdateServerSpecs(specs []ServerSpec) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(normalizeSpecs(specs))
}

func (b *RoundRobin) updateSpecsLocked(norm []ServerSpec) {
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

// Random selects servers randomly (weighted via prefix-sum binary search when
// weights are non-uniform). Selection uses math/rand/v2's top-level functions,
// which are safe for concurrent lock-free use against immutable snapshots.
type Random struct {
	snap atomic.Pointer[randSnapshot]

	mu          sync.RWMutex
	specs       []ServerSpec
	status      map[string]bool
	ejected     map[string]time.Time
	ejectTimers map[string]*time.Timer
	recovered   map[string]time.Time
	slowStart   time.Duration
	allOut      bool
}

func NewRandom(servers []string) *Random {
	return NewRandomSpecs(specsFromStrings(servers))
}

func NewRandomSpecs(specs []ServerSpec) *Random {
	norm := normalizeSpecs(specs)
	status := make(map[string]bool, len(norm))
	for _, sp := range norm {
		status[sp.Address] = true
	}

	r := &Random{
		specs:       norm,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
		recovered:   make(map[string]time.Time),
	}
	r.rebuildLocked()
	return r
}

func nextRandFromTier(t *randTier, slowStart time.Duration) string {
	n := len(t.entries)
	if n == 0 {
		return ""
	}
	if n == 1 {
		return t.entries[0].addr
	}
	if t.ramping.Load() {
		now := time.Now()
		if now.Sub(t.rampOrigin) < t.rampMaxDur {
			var total int64
			for _, e := range t.entries {
				total += int64(effectiveWeight(e.weight, e.recoveredAt, slowStart, now))
			}
			pick := rand.Int64N(total)
			var acc int64
			for _, e := range t.entries {
				acc += int64(effectiveWeight(e.weight, e.recoveredAt, slowStart, now))
				if pick < acc {
					return e.addr
				}
			}
			return t.entries[n-1].addr
		}
		t.ramping.Store(false)
	}
	if t.uniform {
		return t.entries[rand.IntN(n)].addr
	}
	pick := rand.Int64N(t.totalWeight)
	lo, hi := 0, len(t.cumWeights)-1
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if t.cumWeights[mid] <= pick {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return t.entries[lo].addr
}

func nextRandExcludingFromTier(t *randTier, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
	if len(t.entries) == 0 {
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
	if t.uniform && !ramping {
		chosen := ""
		count := 0
		for _, e := range t.entries {
			if isExcluded(e.addr, exclude, exclSet) {
				continue
			}
			count++
			if count == 1 || rand.IntN(count) == 0 {
				chosen = e.addr
			}
		}
		return chosen
	}
	var total int64
	for _, e := range t.entries {
		if isExcluded(e.addr, exclude, exclSet) {
			continue
		}
		if ramping {
			total += int64(effectiveWeight(e.weight, e.recoveredAt, slowStart, now))
		} else {
			total += int64(e.weight)
		}
	}
	if total == 0 {
		return ""
	}
	pick := rand.Int64N(total)
	var acc int64
	for _, e := range t.entries {
		if isExcluded(e.addr, exclude, exclSet) {
			continue
		}
		if ramping {
			acc += int64(effectiveWeight(e.weight, e.recoveredAt, slowStart, now))
		} else {
			acc += int64(e.weight)
		}
		if pick < acc {
			return e.addr
		}
	}
	return ""
}

func (r *Random) Next() (string, error) {
	snap := r.snap.Load()
	if s := nextRandFromTier(snap.primaries, snap.slowStart); s != "" {
		return s, nil
	}
	if s := nextRandFromTier(snap.backups, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (r *Random) NextExcluding(exclude []string) (string, error) {
	if len(exclude) == 0 {
		return r.Next()
	}
	snap := r.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := nextRandExcludingFromTier(snap.primaries, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := nextRandExcludingFromTier(snap.backups, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (r *Random) UpdateStatus(server string, healthy bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	prev, existed := r.status[server]
	wasUnhealthy := existed && (!prev || ejectedNow(r.ejected, server))
	r.status[server] = healthy
	if healthy {
		delete(r.ejected, server)
		stopEjectionTimerLocked(r.ejectTimers, server)
		if wasUnhealthy && r.slowStart > 0 {
			r.recovered[server] = time.Now()
		}
	} else {
		delete(r.recovered, server)
	}
	r.rebuildLocked()
}

// rebuildLocked recomputes and publishes the healthy snapshot. r.mu held.
func (r *Random) rebuildLocked() {
	now := time.Now()
	primaries, backups, allOut := activeTiers(r.specs, r.status, r.ejected, r.recovered, r.slowStart, now)
	r.allOut = allOut
	r.snap.Store(&randSnapshot{
		primaries: buildRandTier(primaries, r.slowStart, now),
		backups:   buildRandTier(backups, r.slowStart, now),
		slowStart: r.slowStart,
		allOut:    allOut,
	})
}

func (r *Random) Eject(server string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d <= 0 {
		wasEjected := ejectedNow(r.ejected, server)
		delete(r.ejected, server)
		stopEjectionTimerLocked(r.ejectTimers, server)
		if wasEjected && r.status[server] && r.slowStart > 0 {
			r.recovered[server] = time.Now()
		}
		r.rebuildLocked()
		return
	}
	until := time.Now().Add(d)
	r.ejected[server] = until
	delete(r.recovered, server)
	r.rebuildLocked()
	setEjectionTimerLocked(&r.mu, r.ejected, r.ejectTimers, server, d, until, func() {
		if r.status[server] && r.slowStart > 0 {
			r.recovered[server] = time.Now()
		}
		r.rebuildLocked()
	})
}

func (r *Random) Servers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return addrsFromSpecs(r.specs)
}

func (r *Random) ServerSpecs() []ServerSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return copySpecs(r.specs)
}

func (r *Random) SetSlowStart(d time.Duration) {
	if d < 0 {
		d = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.slowStart = d
	if d == 0 {
		clear(r.recovered)
	}
	r.rebuildLocked()
}

func (r *Random) OnConnect(server string)    {}
func (r *Random) OnDisconnect(server string) {}

func (r *Random) MarkDraining(server string) {
	r.UpdateStatus(server, false)
}

func (r *Random) AllOut() bool {
	return r.snap.Load().allOut
}

func (r *Random) IsHealthy(server string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.status[server] && (r.allOut || !ejectedNow(r.ejected, server))
}

func (r *Random) UpdateServers(servers []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateSpecsLocked(mergeSpecsFromStrings(r.specs, servers))
}

func (r *Random) UpdateServerSpecs(specs []ServerSpec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateSpecsLocked(normalizeSpecs(specs))
}

func (r *Random) updateSpecsLocked(norm []ServerSpec) {
	r.specs = norm
	newStatus := make(map[string]bool, len(norm))
	for _, sp := range norm {
		if st, ok := r.status[sp.Address]; ok {
			newStatus[sp.Address] = st
		} else {
			newStatus[sp.Address] = true
		}
	}
	r.status = newStatus
	pruneStateLocked(r.ejected, r.ejectTimers, r.recovered, norm)
	r.rebuildLocked()
}

// LeastConn implements weighted least-connections balancing using exact
// cross-multiplication (conns(a)*weight(b) vs conns(b)*weight(a)) with atomic
// per-server counters and atomic tie-break rotation.
type LeastConn struct {
	_        [64]byte
	tieBreak atomic.Uint64
	_        [56]byte
	snap     atomic.Pointer[leastConnSnapshot]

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

func NewLeastConn(servers []string) *LeastConn {
	return NewLeastConnSpecs(specsFromStrings(servers))
}

func NewLeastConnSpecs(specs []ServerSpec) *LeastConn {
	norm := normalizeSpecs(specs)
	status := make(map[string]bool, len(norm))
	conns := make(map[string]*paddedCounter, len(norm))
	for _, sp := range norm {
		status[sp.Address] = true
		if _, ok := conns[sp.Address]; !ok {
			conns[sp.Address] = &paddedCounter{}
		}
	}

	b := &LeastConn{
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

func (b *LeastConn) rebuildByAddrLocked() {
	m := make(map[string]*paddedCounter, len(b.conns))
	for k, v := range b.conns {
		m[k] = v
	}
	b.byAddr = m
}

func (b *LeastConn) connCount(server string) int64 {
	if c, ok := b.snap.Load().byAddr[server]; ok {
		return c.count.Load()
	}
	return 0
}

func (b *LeastConn) nextFromTier(t *lcTier, slowStart time.Duration) string {
	n := uint64(len(t.entries))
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

	start := b.tieBreak.Add(1) - 1
	bestIdx := start % n
	bestAddr := t.entries[bestIdx].addr
	bestC := t.counts[bestIdx].count.Load()

	if t.uniform && !ramping {
		for i := uint64(1); i < n; i++ {
			idx := (start + i) % n
			c := t.counts[idx].count.Load()
			if c < bestC {
				bestAddr = t.entries[idx].addr
				bestC = c
			}
		}
		return bestAddr
	}

	bestW := t.entries[bestIdx].weight
	if ramping {
		bestW = effectiveWeight(bestW, t.entries[bestIdx].recoveredAt, slowStart, now)
	}
	for i := uint64(1); i < n; i++ {
		idx := (start + i) % n
		c := t.counts[idx].count.Load()
		w := t.entries[idx].weight
		if ramping {
			w = effectiveWeight(w, t.entries[idx].recoveredAt, slowStart, now)
		}
		if lessWeightedConn(c, w, bestC, bestW) {
			bestAddr = t.entries[idx].addr
			bestC = c
			bestW = w
		}
	}
	return bestAddr
}

func (b *LeastConn) nextExcludingFromTier(t *lcTier, slowStart time.Duration, exclude []string, exclSet map[string]struct{}) string {
	n := uint64(len(t.entries))
	if n == 0 {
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

	start := b.tieBreak.Add(1) - 1
	bestAddr := ""
	var bestC int64
	bestW := 1

	for i := uint64(0); i < n; i++ {
		idx := (start + i) % n
		e := t.entries[idx]
		if isExcluded(e.addr, exclude, exclSet) {
			continue
		}
		c := t.counts[idx].count.Load()
		if bestAddr == "" {
			bestAddr = e.addr
			bestC = c
			if ramping {
				bestW = effectiveWeight(e.weight, e.recoveredAt, slowStart, now)
			} else {
				bestW = e.weight
			}
			continue
		}
		if t.uniform && !ramping {
			if c < bestC {
				bestAddr = e.addr
				bestC = c
			}
		} else {
			w := e.weight
			if ramping {
				w = effectiveWeight(w, e.recoveredAt, slowStart, now)
			}
			if lessWeightedConn(c, w, bestC, bestW) {
				bestAddr = e.addr
				bestC = c
				bestW = w
			}
		}
	}
	return bestAddr
}

func (b *LeastConn) Next() (string, error) {
	snap := b.snap.Load()
	if s := b.nextFromTier(snap.primaries, snap.slowStart); s != "" {
		return s, nil
	}
	if s := b.nextFromTier(snap.backups, snap.slowStart); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *LeastConn) NextExcluding(exclude []string) (string, error) {
	if len(exclude) == 0 {
		return b.Next()
	}
	snap := b.snap.Load()
	exclSet := makeExcludeSet(exclude)
	if s := b.nextExcludingFromTier(snap.primaries, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	if s := b.nextExcludingFromTier(snap.backups, snap.slowStart, exclude, exclSet); s != "" {
		return s, nil
	}
	return "", ErrNoServers
}

func (b *LeastConn) UpdateStatus(server string, healthy bool) {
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

// rebuildLocked recomputes and publishes the healthy snapshot. b.mu held.
func (b *LeastConn) rebuildLocked() {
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

func (b *LeastConn) Eject(server string, d time.Duration) {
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

func (b *LeastConn) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return addrsFromSpecs(b.specs)
}

func (b *LeastConn) ServerSpecs() []ServerSpec {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return copySpecs(b.specs)
}

func (b *LeastConn) SetSlowStart(d time.Duration) {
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

func (b *LeastConn) OnConnect(server string) {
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

// OnDisconnect decrements the active connection count for server, clamped
// at 0. An unpaired disconnect (or double-disconnect on an error path)
// used to drive the counter negative — making that server look like
// "most idle" forever and concentrating all new traffic on it.
func (b *LeastConn) OnDisconnect(server string) {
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

func (b *LeastConn) MarkDraining(server string) {
	b.UpdateStatus(server, false)
}

func (b *LeastConn) AllOut() bool {
	return b.snap.Load().allOut
}

func (b *LeastConn) IsHealthy(server string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.status[server] && (b.allOut || !ejectedNow(b.ejected, server))
}

func (b *LeastConn) UpdateServers(servers []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(mergeSpecsFromStrings(b.specs, servers))
}

func (b *LeastConn) UpdateServerSpecs(specs []ServerSpec) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateSpecsLocked(normalizeSpecs(specs))
}

func (b *LeastConn) updateSpecsLocked(norm []ServerSpec) {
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
			newConns[sp.Address] = c // preserve existing atomic counter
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
