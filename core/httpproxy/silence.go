package httpproxy

import (
	"fmt"
	"io"
	"sync"
	"time"

	"nvelox/config"
)

// backendSilenceLimit is backend be's timeouts.read: the longest it may stay
// silent once it has started answering. 0 (unset, or "0"): no limit.
func backendSilenceLimit(be *config.Backend) time.Duration {
	if be == nil {
		return 0
	}
	return max(be.Timeouts.ParseRead(), 0)
}

// silenceBody ends a backend's response when the backend sends nothing for
// limit while nvelox waits to read from it. Only that wait counts: while
// nvelox is writing to a slow client no read is pending, and a backend
// that has to wait for the client is not silent.
type silenceBody struct {
	io.ReadCloser
	limit  time.Duration
	server string

	mu     sync.Mutex
	gen    uint64
	active bool
	closed bool
	fired  bool
	timer  *time.Timer
}

func newSilenceBody(rc io.ReadCloser, limit time.Duration, server string) *silenceBody {
	return &silenceBody{ReadCloser: rc, limit: limit, server: server}
}

// expire closes the body under the read waiting on it, which ends that read
// with an error. Guarded by gen + active under mu so a late timer callback
// from a completed read can never close the body during a subsequent read.
func (b *silenceBody) expire(gen uint64) {
	b.mu.Lock()
	if !b.active || b.closed || b.gen != gen {
		b.mu.Unlock()
		return
	}
	b.fired = true
	b.active = false
	b.timer = nil
	b.gen++
	b.mu.Unlock()
	_ = b.ReadCloser.Close()
}

func (b *silenceBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if !b.closed {
		b.active = true
		if b.timer == nil {
			gen := b.gen
			b.timer = time.AfterFunc(b.limit, func() { b.expire(gen) })
		} else {
			b.timer.Reset(b.limit)
		}
	}
	b.mu.Unlock()

	n, err := b.ReadCloser.Read(p)

	b.mu.Lock()
	b.active = false
	if b.timer != nil && !b.timer.Stop() {
		// Timer already fired; advance gen and drop b.timer so the late
		// callback cannot affect any subsequent Read.
		b.timer = nil
		b.gen++
	}
	fired := b.fired
	b.mu.Unlock()

	if err != nil && err != io.EOF && fired {
		// ReverseProxy logs it ("read error during body copy") and aborts
		// the response.
		err = fmt.Errorf("backend server %s sent nothing for %v (its timeouts.read)", b.server, b.limit)
	}
	return n, err
}

func (b *silenceBody) Close() error {
	b.mu.Lock()
	b.closed = true
	b.active = false
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
		b.gen++
	}
	b.mu.Unlock()
	return b.ReadCloser.Close()
}
