package throttle

import (
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Reader wraps an io.Reader with bandwidth throttling.
type Reader struct {
	r           io.Reader
	bytesPerSec int64
	mu          sync.Mutex
	tokens      float64
	lastTime    time.Time
}

// NewReader creates a throttled reader with the given bytes/sec limit.
func NewReader(r io.Reader, bytesPerSec int64) *Reader {
	return &Reader{
		r:           r,
		bytesPerSec: bytesPerSec,
		tokens:      float64(bytesPerSec), // start with 1 second of burst
		lastTime:    time.Now(),
	}
}

func deficitWait(tokens float64, bytesPerSec int64) time.Duration {
	deficit := 1.0 - tokens
	if deficit <= 0 {
		return time.Microsecond
	}
	wait := time.Duration(math.Ceil(deficit / float64(bytesPerSec) * float64(time.Second)))
	if wait < time.Microsecond {
		return time.Microsecond
	}
	return wait
}

func (t *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if t.bytesPerSec <= 0 {
		return t.r.Read(p)
	}

	// Reserve tokens under the lock, sleeping for the exact deficit duration
	// until at least 1 token is available (so Read never violates io.Reader by
	// returning (0, nil) for a non-empty buffer). Refund unused tokens if the
	// inner Reader returns fewer bytes than reserved.
	var maxRead int
	for {
		t.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(t.lastTime).Seconds()
		if elapsed > 0 {
			t.lastTime = now
			t.tokens += elapsed * float64(t.bytesPerSec)
			if t.tokens > float64(t.bytesPerSec) {
				t.tokens = float64(t.bytesPerSec)
			}
		}

		maxRead = int(t.tokens)
		if maxRead >= 1 {
			if maxRead > len(p) {
				maxRead = len(p)
			}
			t.tokens -= float64(maxRead) // reserve before releasing lock
			t.mu.Unlock()
			break
		}
		wait := deficitWait(t.tokens, t.bytesPerSec)
		t.mu.Unlock()
		time.Sleep(wait)
	}

	n, err := t.r.Read(p[:maxRead])

	// Refund unread portion if the inner Reader returned less than we reserved.
	if n < maxRead {
		t.mu.Lock()
		t.tokens += float64(maxRead - n)
		if t.tokens > float64(t.bytesPerSec) {
			t.tokens = float64(t.bytesPerSec)
		}
		t.mu.Unlock()
	}
	return n, err
}

// Writer wraps an io.Writer with bandwidth throttling.
type Writer struct {
	w           io.Writer
	bytesPerSec int64
	mu          sync.Mutex
	tokens      float64
	lastTime    time.Time
}

// NewWriter creates a throttled writer with the given bytes/sec limit.
func NewWriter(w io.Writer, bytesPerSec int64) *Writer {
	return &Writer{
		w:           w,
		bytesPerSec: bytesPerSec,
		tokens:      float64(bytesPerSec),
		lastTime:    time.Now(),
	}
}

func (t *Writer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if t.bytesPerSec <= 0 {
		return t.w.Write(p)
	}

	written := 0
	for written < len(p) {
		t.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(t.lastTime).Seconds()
		if elapsed > 0 {
			t.lastTime = now
			t.tokens += elapsed * float64(t.bytesPerSec)
			if t.tokens > float64(t.bytesPerSec) {
				t.tokens = float64(t.bytesPerSec)
			}
		}

		chunk := int(t.tokens)
		if chunk < 1 {
			wait := deficitWait(t.tokens, t.bytesPerSec)
			t.mu.Unlock()
			time.Sleep(wait)
			continue
		}
		remaining := len(p) - written
		if chunk > remaining {
			chunk = remaining
		}
		t.tokens -= float64(chunk)
		t.mu.Unlock()

		n, err := t.w.Write(p[written : written+chunk])
		// Refund unused reservation on partial write.
		if n < chunk {
			t.mu.Lock()
			t.tokens += float64(chunk - n)
			if t.tokens > float64(t.bytesPerSec) {
				t.tokens = float64(t.bytesPerSec)
			}
			t.mu.Unlock()
		}
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

// ParseRate parses a rate string like "10MB/s" into bytes per second.
// Returns 0 for empty, malformed, or overflowing inputs.
func ParseRate(s string) int64 {
	s = strings.TrimSpace(s)
	if len(s) < 2 || !strings.EqualFold(s[len(s)-2:], "/s") {
		return 0
	}
	s = s[:len(s)-2]
	if len(s) == 0 {
		return 0
	}

	multiplier := int64(1)
	if len(s) >= 2 {
		switch strings.ToUpper(s[len(s)-2:]) {
		case "KB":
			multiplier = 1024
			s = s[:len(s)-2]
		case "MB":
			multiplier = 1024 * 1024
			s = s[:len(s)-2]
		case "GB":
			multiplier = 1024 * 1024 * 1024
			s = s[:len(s)-2]
		}
	}
	if multiplier == 1 && len(s) >= 1 && (s[len(s)-1] == 'B' || s[len(s)-1] == 'b') {
		s = s[:len(s)-1]
	}
	if len(s) == 0 {
		return 0
	}

	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	if n > math.MaxInt64/multiplier {
		return 0
	}
	return n * multiplier
}
