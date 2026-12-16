package core

import (
	"math"
	"sync/atomic"
	"time"
)

// RateLimiter implements a lock-free token bucket rate limiter using GCRA
// (Generic Cell Rate Algorithm) over a single atomic theoretical arrival time.
type RateLimiter struct {
	rate       float64 // tokens per second
	burst      float64 // max tokens (bucket capacity)
	intervalNs int64   // nanoseconds per token (<= 0 when rate <= 0)
	burstNs    int64   // burst window in nanoseconds
	start      time.Time
	tat        atomic.Int64 // theoretical arrival time (ns since start), or remaining burst when rate <= 0
}

// NewRateLimiter creates a rate limiter with the given rate (tokens/sec) and burst size.
func NewRateLimiter(rate float64, burst int) *RateLimiter {
	b := float64(burst)
	if b < 1 {
		b = 1
	}
	rl := &RateLimiter{
		rate:  rate,
		burst: b,
		start: time.Now(),
	}
	if rate > 0 {
		iv := float64(time.Second) / rate
		if iv < 1 {
			iv = 1
		}
		if iv > float64(math.MaxInt64/4) {
			iv = float64(math.MaxInt64 / 4)
		}
		rl.intervalNs = int64(math.Round(iv))
		if rl.intervalNs < 1 {
			rl.intervalNs = 1
		}
		bn := iv * b
		if bn > float64(math.MaxInt64/2) {
			bn = float64(math.MaxInt64 / 2)
		}
		rl.burstNs = int64(math.Round(bn))
	} else {
		rl.tat.Store(int64(b))
	}
	return rl
}

// Allow returns true if a token is available, consuming one token.
func (rl *RateLimiter) Allow() bool {
	if rl.intervalNs <= 0 {
		for {
			rem := rl.tat.Load()
			if rem <= 0 {
				return false
			}
			if rl.tat.CompareAndSwap(rem, rem-1) {
				return true
			}
		}
	}
	now := time.Since(rl.start).Nanoseconds()
	for {
		tat := rl.tat.Load()
		base := tat
		if now > base {
			base = now
		}
		newTAT := base + rl.intervalNs
		if newTAT-rl.burstNs > now {
			return false
		}
		if rl.tat.CompareAndSwap(tat, newTAT) {
			return true
		}
	}
}
