package lb

import (
	"errors"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrNoServers = errors.New("no healthy servers available")
)

// Balancer selects a backend server for a new connection.
type Balancer interface {
	Next() (string, error)
	// NextExcluding selects a server excluding the given list (for retries).
	NextExcluding(exclude []string) (string, error)
	// OnConnect notifies the balancer that a connection has been established (for leastconn).
	OnConnect(server string)
	// OnDisconnect notifies the balancer that a connection has closed (for leastconn).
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

type healthySnapshot struct {
	healthy []string
	allOut  bool
}

type paddedCounter struct {
	count atomic.Int64
	_     [56]byte
}

type leastConnSnapshot struct {
	healthy []string
	counts  []*paddedCounter
	byAddr  map[string]*paddedCounter
	allOut  bool
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// activeServers returns, in configuration order, the servers that are up
// (status) and not passively ejected at now. When passive ejections would
// leave none, it returns every server that is up, ejected or not, and
// allOut is true: a backend whose servers passive health took out sends to
// them as if they were healthy rather than to nobody. (A client that knows
// a page the servers answer slowly could otherwise have every server taken
// out, and the backend would answer 503 to everyone.) A server an active
// health check or the admin API marked down stays out.
func activeServers(all []string, status map[string]bool, ejected map[string]time.Time, now time.Time) (active []string, allOut bool) {
	active = make([]string, 0, len(all))
	up := 0
	for _, s := range all {
		if !status[s] {
			continue
		}
		up++
		if until, ok := ejected[s]; ok && now.Before(until) {
			continue
		}
		active = append(active, s)
	}
	if len(active) == 0 && up > 0 {
		for _, s := range all {
			if status[s] {
				active = append(active, s)
			}
		}
		return active, true
	}
	return active, false
}

// ejectedNow reports whether server has an ejection that has not expired.
func ejectedNow(ejected map[string]time.Time, server string) bool {
	until, ok := ejected[server]
	return ok && time.Now().Before(until)
}

// pruneEjectionsLocked drops ejections and stops timers for servers that are no
// longer in all. mu must be held.
func pruneEjectionsLocked(ejected map[string]time.Time, timers map[string]*time.Timer, all []string) {
	keep := make(map[string]struct{}, len(all))
	for _, s := range all {
		keep[s] = struct{}{}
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
// schedules rebuild when the ejection expires. mu must be held.
func setEjectionTimerLocked(mu *sync.RWMutex, ejected map[string]time.Time, timers map[string]*time.Timer, server string, d time.Duration, until time.Time, rebuild func()) {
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
			rebuild()
		}
	})
	timers[server] = t
}

// NewBalancer creates a new load balancer based on the algorithm name.
func NewBalancer(algorithm string, servers []string) Balancer {
	switch algorithm {
	case "roundrobin":
		return NewRoundRobin(servers)
	case "leastconn":
		return NewLeastConn(servers)
	case "random":
		return NewRandom(servers)
	default:
		return NewRoundRobin(servers)
	}
}

// RoundRobin implementation.
type RoundRobin struct {
	_       [64]byte
	current atomic.Uint64
	_       [56]byte
	snap    atomic.Pointer[healthySnapshot]

	mu          sync.RWMutex
	allServers  []string             // Configured server list
	status      map[string]bool      // Current status (active checks / admin)
	ejected     map[string]time.Time // Passive ejections (until)
	ejectTimers map[string]*time.Timer
	allOut      bool // every server that is up is ejected: they are in healthy anyway
}

func NewRoundRobin(servers []string) *RoundRobin {
	all := make([]string, len(servers))
	copy(all, servers)

	status := make(map[string]bool, len(all))
	for _, s := range all {
		status[s] = true
	}

	healthy := make([]string, len(all))
	copy(healthy, all)

	b := &RoundRobin{
		allServers:  all,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
	}
	b.snap.Store(&healthySnapshot{healthy: healthy})
	return b
}

func (b *RoundRobin) Next() (string, error) {
	snap := b.snap.Load()
	n := uint64(len(snap.healthy))
	if n == 0 {
		return "", ErrNoServers
	}
	idx := (b.current.Add(1) - 1) % n
	return snap.healthy[idx], nil
}

func (b *RoundRobin) UpdateStatus(server string, healthy bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.status[server] = healthy
	if healthy {
		delete(b.ejected, server) // an explicit "up" ends a passive ejection
		stopEjectionTimerLocked(b.ejectTimers, server)
	}
	b.rebuildLocked()
}

// rebuildLocked recomputes and publishes the healthy snapshot, preserving order. b.mu held.
func (b *RoundRobin) rebuildLocked() {
	healthy, allOut := activeServers(b.allServers, b.status, b.ejected, time.Now())
	b.allOut = allOut
	b.snap.Store(&healthySnapshot{healthy: healthy, allOut: allOut})
}

func (b *RoundRobin) Eject(server string, d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d <= 0 {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
		b.rebuildLocked()
		return
	}
	until := time.Now().Add(d)
	b.ejected[server] = until
	b.rebuildLocked()
	setEjectionTimerLocked(&b.mu, b.ejected, b.ejectTimers, server, d, until, b.rebuildLocked)
}

func (b *RoundRobin) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]string(nil), b.allServers...)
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
	b.allServers = make([]string, len(servers))
	copy(b.allServers, servers)
	newStatus := make(map[string]bool, len(b.allServers))
	for _, s := range b.allServers {
		if st, ok := b.status[s]; ok {
			newStatus[s] = st
		} else {
			newStatus[s] = true
		}
	}
	b.status = newStatus
	pruneEjectionsLocked(b.ejected, b.ejectTimers, b.allServers)
	b.rebuildLocked()
}

func (b *RoundRobin) NextExcluding(exclude []string) (string, error) {
	snap := b.snap.Load()
	healthy := snap.healthy
	n := uint64(len(healthy))
	if n == 0 {
		return "", ErrNoServers
	}
	start := b.current.Add(1) - 1
	if len(exclude) == 0 {
		return healthy[start%n], nil
	}
	if len(exclude) <= 8 {
		for i := uint64(0); i < n; i++ {
			s := healthy[(start+i)%n]
			if !containsStr(exclude, s) {
				return s, nil
			}
		}
		return "", ErrNoServers
	}
	excl := make(map[string]struct{}, len(exclude))
	for _, e := range exclude {
		excl[e] = struct{}{}
	}
	for i := uint64(0); i < n; i++ {
		s := healthy[(start+i)%n]
		if _, ok := excl[s]; !ok {
			return s, nil
		}
	}
	return "", ErrNoServers
}

// Random implementation. Selection uses math/rand/v2's top-level functions,
// which are safe for concurrent lock-free use against immutable snapshots.
type Random struct {
	snap atomic.Pointer[healthySnapshot]

	mu          sync.RWMutex
	allServers  []string
	status      map[string]bool
	ejected     map[string]time.Time
	ejectTimers map[string]*time.Timer
	allOut      bool // every server that is up is ejected: they are in healthy anyway
}

func NewRandom(servers []string) *Random {
	all := make([]string, len(servers))
	copy(all, servers)

	status := make(map[string]bool, len(all))
	for _, s := range all {
		status[s] = true
	}

	healthy := make([]string, len(all))
	copy(healthy, all)

	r := &Random{
		allServers:  all,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
	}
	r.snap.Store(&healthySnapshot{healthy: healthy})
	return r
}

func (b *Random) Next() (string, error) {
	snap := b.snap.Load()
	if len(snap.healthy) == 0 {
		return "", ErrNoServers
	}
	return snap.healthy[rand.IntN(len(snap.healthy))], nil
}

func (b *Random) UpdateStatus(server string, healthy bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.status[server] = healthy
	if healthy {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
	}
	b.rebuildLocked()
}

// rebuildLocked recomputes and publishes the healthy snapshot. b.mu held.
func (b *Random) rebuildLocked() {
	healthy, allOut := activeServers(b.allServers, b.status, b.ejected, time.Now())
	b.allOut = allOut
	b.snap.Store(&healthySnapshot{healthy: healthy, allOut: allOut})
}

func (b *Random) Eject(server string, d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d <= 0 {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
		b.rebuildLocked()
		return
	}
	until := time.Now().Add(d)
	b.ejected[server] = until
	b.rebuildLocked()
	setEjectionTimerLocked(&b.mu, b.ejected, b.ejectTimers, server, d, until, b.rebuildLocked)
}

func (b *Random) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]string(nil), b.allServers...)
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
	r.allServers = make([]string, len(servers))
	copy(r.allServers, servers)
	newStatus := make(map[string]bool, len(r.allServers))
	for _, s := range r.allServers {
		if st, ok := r.status[s]; ok {
			newStatus[s] = st
		} else {
			newStatus[s] = true
		}
	}
	r.status = newStatus
	pruneEjectionsLocked(r.ejected, r.ejectTimers, r.allServers)
	r.rebuildLocked()
}

func (r *Random) NextExcluding(exclude []string) (string, error) {
	snap := r.snap.Load()
	healthy := snap.healthy
	if len(healthy) == 0 {
		return "", ErrNoServers
	}
	if len(exclude) == 0 {
		return healthy[rand.IntN(len(healthy))], nil
	}
	var excl map[string]struct{}
	if len(exclude) > 8 {
		excl = make(map[string]struct{}, len(exclude))
		for _, e := range exclude {
			excl[e] = struct{}{}
		}
	}
	chosen := ""
	count := 0
	for _, s := range healthy {
		if excl != nil {
			if _, ok := excl[s]; ok {
				continue
			}
		} else if containsStr(exclude, s) {
			continue
		}
		count++
		if count == 1 || rand.IntN(count) == 0 {
			chosen = s
		}
	}
	if count == 0 {
		return "", ErrNoServers
	}
	return chosen, nil
}

// LeastConn implementation.
type LeastConn struct {
	_        [64]byte
	tieBreak atomic.Uint64
	_        [56]byte
	snap     atomic.Pointer[leastConnSnapshot]

	mu          sync.RWMutex
	allServers  []string
	status      map[string]bool
	ejected     map[string]time.Time
	ejectTimers map[string]*time.Timer
	allOut      bool // every server that is up is ejected: they are in healthy anyway

	conns  map[string]*paddedCounter // mutable under mu
	byAddr map[string]*paddedCounter // immutable map shared with snapshots
}

func NewLeastConn(servers []string) *LeastConn {
	all := make([]string, len(servers))
	copy(all, servers)

	status := make(map[string]bool, len(all))
	conns := make(map[string]*paddedCounter, len(all))
	for _, s := range all {
		status[s] = true
		if _, ok := conns[s]; !ok {
			conns[s] = &paddedCounter{}
		}
	}

	b := &LeastConn{
		allServers:  all,
		status:      status,
		ejected:     make(map[string]time.Time),
		ejectTimers: make(map[string]*time.Timer),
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

func (b *LeastConn) Next() (string, error) {
	snap := b.snap.Load()
	n := uint64(len(snap.healthy))
	if n == 0 {
		return "", ErrNoServers
	}

	start := b.tieBreak.Add(1) - 1
	bestIdx := start % n
	best := snap.healthy[bestIdx]
	min := snap.counts[bestIdx].count.Load()

	for i := uint64(1); i < n; i++ {
		idx := (start + i) % n
		c := snap.counts[idx].count.Load()
		if c < min {
			best = snap.healthy[idx]
			min = c
		}
	}
	return best, nil
}

func (b *LeastConn) UpdateStatus(server string, healthy bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.status[server] = healthy
	if healthy {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
	}
	b.rebuildLocked()
}

// rebuildLocked recomputes and publishes the healthy snapshot. b.mu held.
func (b *LeastConn) rebuildLocked() {
	healthy, allOut := activeServers(b.allServers, b.status, b.ejected, time.Now())
	counts := make([]*paddedCounter, len(healthy))
	added := false
	for i, s := range healthy {
		c, ok := b.conns[s]
		if !ok {
			c = &paddedCounter{}
			b.conns[s] = c
			added = true
		}
		counts[i] = c
	}
	if added {
		b.rebuildByAddrLocked()
	}
	b.allOut = allOut
	b.snap.Store(&leastConnSnapshot{
		healthy: healthy,
		counts:  counts,
		byAddr:  b.byAddr,
		allOut:  allOut,
	})
}

func (b *LeastConn) Eject(server string, d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d <= 0 {
		delete(b.ejected, server)
		stopEjectionTimerLocked(b.ejectTimers, server)
		b.rebuildLocked()
		return
	}
	until := time.Now().Add(d)
	b.ejected[server] = until
	b.rebuildLocked()
	setEjectionTimerLocked(&b.mu, b.ejected, b.ejectTimers, server, d, until, b.rebuildLocked)
}

func (b *LeastConn) Servers() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]string(nil), b.allServers...)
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
	b.allServers = make([]string, len(servers))
	copy(b.allServers, servers)
	newStatus := make(map[string]bool, len(b.allServers))
	newConns := make(map[string]*paddedCounter, len(b.allServers))
	for _, s := range b.allServers {
		if st, ok := b.status[s]; ok {
			newStatus[s] = st
		} else {
			newStatus[s] = true
		}
		if c, ok := b.conns[s]; ok {
			newConns[s] = c // preserve existing atomic counter
		} else {
			newConns[s] = &paddedCounter{}
		}
	}
	b.status = newStatus
	b.conns = newConns
	pruneEjectionsLocked(b.ejected, b.ejectTimers, b.allServers)
	b.rebuildByAddrLocked()
	b.rebuildLocked()
}

func (b *LeastConn) NextExcluding(exclude []string) (string, error) {
	snap := b.snap.Load()
	n := uint64(len(snap.healthy))
	if n == 0 {
		return "", ErrNoServers
	}
	if len(exclude) == 0 {
		return b.Next()
	}
	start := b.tieBreak.Add(1) - 1
	var excl map[string]struct{}
	if len(exclude) > 8 {
		excl = make(map[string]struct{}, len(exclude))
		for _, e := range exclude {
			excl[e] = struct{}{}
		}
	}
	best := ""
	min := int64(math.MaxInt64)
	for i := uint64(0); i < n; i++ {
		idx := (start + i) % n
		s := snap.healthy[idx]
		if excl != nil {
			if _, ok := excl[s]; ok {
				continue
			}
		} else if containsStr(exclude, s) {
			continue
		}
		c := snap.counts[idx].count.Load()
		if c < min {
			best = s
			min = c
		}
	}
	if best == "" {
		return "", ErrNoServers
	}
	return best, nil
}
