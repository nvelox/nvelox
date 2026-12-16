package middleware

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestIPRateLimiter_Basic(t *testing.T) {
	rl := NewIPRateLimiter(10, 3)
	defer rl.Stop()

	// First 3 from same IP allowed (burst)
	for i := 0; i < 3; i++ {
		if !rl.Allow("10.0.0.1:1234") {
			t.Errorf("request %d should be allowed (burst)", i)
		}
	}

	// 4th should be denied
	if rl.Allow("10.0.0.1:1234") {
		t.Error("4th request should be denied")
	}
}

func TestIPRateLimiter_DifferentIPs(t *testing.T) {
	rl := NewIPRateLimiter(10, 2)
	defer rl.Stop()

	// Each IP gets its own bucket
	if !rl.Allow("10.0.0.1:1234") {
		t.Error("IP1 request 1 should be allowed")
	}
	if !rl.Allow("10.0.0.2:1234") {
		t.Error("IP2 request 1 should be allowed")
	}
	if !rl.Allow("10.0.0.1:1234") {
		t.Error("IP1 request 2 should be allowed (burst=2)")
	}
	if rl.Allow("10.0.0.1:1234") {
		t.Error("IP1 request 3 should be denied")
	}
	// IP2 still has 1 token
	if !rl.Allow("10.0.0.2:5678") {
		t.Error("IP2 request 2 should be allowed (same IP different port)")
	}
}

// TestEvictOldestLocked_PrefersOldest verifies the O(1) LRU eviction removes
// the least-recently-used entries first, and that hitting an older entry
// promotes it to the tail so it survives eviction.
func TestEvictOldestLocked_PrefersOldest(t *testing.T) {
	rl := NewIPRateLimiter(1, 1)
	defer rl.Stop()

	s := &rl.shards[0]
	base := time.Now()
	s.mu.Lock()
	for i, ip := range []string{"old1", "old2", "new1", "new2", "new3"} {
		e := &ipEntry{
			ip:       ip,
			tokens:   1.0,
			lastTime: base.Add(time.Duration(i) * time.Second),
		}
		s.ips[ip] = e
		s.pushBackLocked(e)
	}
	// Promote old1 as if it was just hit: now old2 and new1 are oldest.
	s.moveToBackLocked(s.ips["old1"])
	s.evictOldestLocked(2)

	_, hasOld1 := s.ips["old1"]
	_, hasOld2 := s.ips["old2"]
	_, hasNew1 := s.ips["new1"]
	_, hasNew2 := s.ips["new2"]
	s.mu.Unlock()

	if !hasOld1 {
		t.Error("recently-promoted entry (old1) must survive eviction")
	}
	if hasOld2 || hasNew1 {
		t.Error("least-recently-used entries (old2, new1) must be evicted first")
	}
	if !hasNew2 {
		t.Error("newer entry (new2) must survive eviction")
	}
}

func TestIPRateLimiter_ShardedConcurrentAndEvict(t *testing.T) {
	rl := NewIPRateLimiter(100, 5)
	defer func() {
		rl.Stop()
		rl.Stop() // double Stop must not panic
	}()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ip := fmt.Sprintf("10.%d.%d.%d:1234", id, i/10, i%10)
				_ = rl.Allow(ip)
				if i%50 == 0 {
					rl.evict()
				}
			}
		}(g)
	}
	wg.Wait()

	// Verify entries spread across multiple shards.
	nonEmptyShards := 0
	for i := range rl.shards {
		rl.shards[i].mu.Lock()
		if len(rl.shards[i].ips) > 0 {
			nonEmptyShards++
		}
		rl.shards[i].mu.Unlock()
	}
	if nonEmptyShards < 16 {
		t.Errorf("expected entries spread across many shards, only %d non-empty", nonEmptyShards)
	}
}

func TestIPRateLimiter_Replenish(t *testing.T) {
	rl := NewIPRateLimiter(20, 1)
	defer rl.Stop()

	if !rl.Allow("10.0.0.1:80") {
		t.Error("first request should be allowed")
	}
	if rl.Allow("10.0.0.1:80") {
		t.Error("second request should be denied")
	}

	time.Sleep(100 * time.Millisecond) // 20/s * 0.1s = 2 tokens replenished, capped to burst=1

	if !rl.Allow("10.0.0.1:80") {
		t.Error("request after replenish should be allowed")
	}
}
