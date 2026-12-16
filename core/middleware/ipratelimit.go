package middleware

import (
	"hash/maphash"
	"net"
	"sync"
	"time"
)

const (
	ipRateLimitShards  = 64
	ipRateLimitMaxIPs  = 100000
	maxEntriesPerShard = (ipRateLimitMaxIPs + ipRateLimitShards - 1) / ipRateLimitShards
)

// IPRateLimiter provides per-IP rate limiting using sharded token buckets
// with O(1) intrusive-LRU eviction per shard.
type IPRateLimiter struct {
	rate     float64
	burst    int
	seed     maphash.Seed
	shards   [ipRateLimitShards]ipShard
	stopCh   chan struct{}
	stopOnce sync.Once
}

type ipShard struct {
	mu   sync.Mutex
	ips  map[string]*ipEntry
	head *ipEntry // oldest (least recently used)
	tail *ipEntry // newest (most recently used)
}

type ipEntry struct {
	ip       string
	tokens   float64
	lastTime time.Time
	prev     *ipEntry
	next     *ipEntry
}

// NewIPRateLimiter creates a per-IP rate limiter.
func NewIPRateLimiter(rate float64, burst int) *IPRateLimiter {
	if burst < 1 {
		burst = 1
	}
	rl := &IPRateLimiter{
		rate:   rate,
		burst:  burst,
		seed:   maphash.MakeSeed(),
		stopCh: make(chan struct{}),
	}
	for i := range rl.shards {
		rl.shards[i].ips = make(map[string]*ipEntry)
	}
	go rl.cleanupLoop()
	return rl
}

func (rl *IPRateLimiter) shardFor(host string) *ipShard {
	h := maphash.String(rl.seed, host)
	return &rl.shards[h&(ipRateLimitShards-1)]
}

func (s *ipShard) pushBackLocked(e *ipEntry) {
	e.prev = s.tail
	e.next = nil
	if s.tail != nil {
		s.tail.next = e
	} else {
		s.head = e
	}
	s.tail = e
}

func (s *ipShard) unlinkLocked(e *ipEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else if s.head == e {
		s.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if s.tail == e {
		s.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (s *ipShard) moveToBackLocked(e *ipEntry) {
	if e == s.tail {
		return
	}
	s.unlinkLocked(e)
	s.pushBackLocked(e)
}

// evictOldestLocked pops up to n least-recently-used entries from the head of
// the shard's intrusive LRU list in O(1) per victim. Must be called with s.mu held.
func (s *ipShard) evictOldestLocked(n int) {
	for i := 0; i < n && s.head != nil; i++ {
		victim := s.head
		s.unlinkLocked(victim)
		delete(s.ips, victim.ip)
	}
}

// Allow checks if a request from the given remote address is allowed.
func (rl *IPRateLimiter) Allow(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	s := rl.shardFor(host)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.ips[host]
	if !ok {
		if len(s.ips) >= maxEntriesPerShard {
			s.evictOldestLocked(1)
		}
		entry = &ipEntry{
			ip:       host,
			tokens:   float64(rl.burst) - 1,
			lastTime: now,
		}
		s.ips[host] = entry
		s.pushBackLocked(entry)
		return true
	}

	elapsed := now.Sub(entry.lastTime).Seconds()
	entry.lastTime = now
	s.moveToBackLocked(entry)

	if elapsed > 0 {
		entry.tokens += elapsed * rl.rate
		if entry.tokens > float64(rl.burst) {
			entry.tokens = float64(rl.burst)
		}
	}

	if entry.tokens >= 1.0 {
		entry.tokens -= 1.0
		return true
	}
	return false
}

// Stop shuts down the cleanup goroutine.
func (rl *IPRateLimiter) Stop() {
	rl.stopOnce.Do(func() {
		close(rl.stopCh)
	})
}

func (rl *IPRateLimiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case <-ticker.C:
			rl.evict()
		}
	}
}

func (rl *IPRateLimiter) evict() {
	cutoff := time.Now().Add(-10 * time.Minute)
	for i := range rl.shards {
		s := &rl.shards[i]
		s.mu.Lock()
		// List is ordered oldest-first by lastTime; stop at the first fresh entry.
		for s.head != nil && s.head.lastTime.Before(cutoff) {
			victim := s.head
			s.unlinkLocked(victim)
			delete(s.ips, victim.ip)
		}
		s.mu.Unlock()
	}
}
