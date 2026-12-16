package core

import (
	"sync/atomic"

	"nvelox/core/logging"
)

// ConnLimiter limits concurrent connections to a backend using a lock-free
// atomic counter.
//
// Over-release (Release without a matching Acquire, or a double Release) is
// logged at WARN and reflected in OverReleaseCount() so callers / tests can
// observe error-path bugs instead of letting capacity drift.
type ConnLimiter struct {
	active           atomic.Int64
	max              int64
	overReleaseCount atomic.Int64
}

// NewConnLimiter creates a limiter allowing up to max concurrent connections.
func NewConnLimiter(max int) *ConnLimiter {
	return &ConnLimiter{
		max: int64(max),
	}
}

// Acquire tries to acquire a slot. Returns false if at capacity.
func (cl *ConnLimiter) Acquire() bool {
	for {
		cur := cl.active.Load()
		if cur >= cl.max {
			return false
		}
		if cl.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// Release releases a slot. Over-release (Release without a matching
// Acquire, or a double Release) is logged and counted via OverReleaseCount
// rather than silently ignored — which used to mask bugs that inflated
// effective capacity beyond max.
func (cl *ConnLimiter) Release() {
	for {
		cur := cl.active.Load()
		if cur <= 0 {
			total := cl.overReleaseCount.Add(1)
			logging.Warn("[CONNLIMIT] Release() called with no outstanding Acquire (bug: total=%d)", total)
			return
		}
		if cl.active.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// Active returns the number of active connections.
func (cl *ConnLimiter) Active() int {
	return int(cl.active.Load())
}

// Max returns the maximum allowed connections.
func (cl *ConnLimiter) Max() int {
	return int(cl.max)
}

// OverReleaseCount reports the total number of Release calls that had no
// matching Acquire. Non-zero indicates a bug in error-path handling.
func (cl *ConnLimiter) OverReleaseCount() int64 {
	return cl.overReleaseCount.Load()
}
