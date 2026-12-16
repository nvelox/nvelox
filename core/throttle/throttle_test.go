package throttle

import (
	"bytes"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRate(t *testing.T) {
	tests := []struct {
		input string
		want  int64
	}{
		{"10MB/s", 10 * 1024 * 1024},
		{"1KB/s", 1024},
		{"5GB/s", 5 * 1024 * 1024 * 1024},
		{"100/s", 100},
	}

	for _, tt := range tests {
		got := ParseRate(tt.input)
		if got != tt.want {
			t.Errorf("ParseRate(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestThrottledReader(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 1000)
	r := NewReader(bytes.NewReader(data), 10000) // 10KB/s

	buf, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	if len(buf) != 1000 {
		t.Errorf("expected 1000 bytes, got %d", len(buf))
	}
}

func TestThrottledWriter(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, 10000) // 10KB/s

	data := bytes.Repeat([]byte("y"), 500)
	n, err := w.Write(data)
	if err != nil {
		t.Fatalf("write error: %v", err)
	}
	if n != 500 {
		t.Errorf("expected 500 written, got %d", n)
	}
	if buf.Len() != 500 {
		t.Errorf("expected 500 in buffer, got %d", buf.Len())
	}
}

// infiniteXReader is a thread-safe source of 'x' bytes. bytes.Reader is
// NOT goroutine-safe; using it as the source for a concurrent-reads test
// trips the race detector on the underlying reader, not on our throttle.
type infiniteXReader struct{}

func (infiniteXReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// TestThrottledReader_ConcurrentNoOverConsumption spins up many concurrent
// readers against one Reader and verifies that total bytes consumed in a
// short window cannot exceed the cap + one burst. Previously, readers
// could each reserve-after-syscall, briefly driving tokens negative and
// over-consuming.
func TestThrottledReader_ConcurrentNoOverConsumption(t *testing.T) {
	const rate = int64(10000) // 10 KB/s cap
	r := NewReader(infiniteXReader{}, rate)

	var wg sync.WaitGroup
	var total atomic.Int64
	start := time.Now()
	deadline := start.Add(100 * time.Millisecond)

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for time.Now().Before(deadline) {
				n, err := r.Read(buf)
				if err != nil && err != io.EOF {
					return
				}
				total.Add(int64(n))
			}
		}()
	}
	wg.Wait()

	// Over 100ms at 10KB/s we accrue 1KB. Plus the initial 10KB burst
	// (tokens start full). So upper bound ≈ 11KB. Allow a small
	// scheduler slack (20%) → 13.2KB. Over-consumption past this would
	// indicate the reservation logic regressed.
	consumed := total.Load()
	if consumed > 13200 {
		t.Errorf("consumed %d bytes in 100ms at 10KB/s cap — reservation logic regressed", consumed)
	}
	if consumed < 5000 {
		t.Errorf("consumed only %d bytes — readers starved", consumed)
	}
}

func TestThrottledReader_RefundOnShortRead(t *testing.T) {
	// Source returns at most 10 bytes per Read call to simulate short reads.
	src := &shortReader{data: bytes.Repeat([]byte{'x'}, 10000), max: 10}
	r := NewReader(src, 1000)

	// Reserve 100, get back 10 → refund 90.
	buf := make([]byte, 100)
	n, err := r.Read(buf)
	if err != nil {
		t.Fatalf("read err: %v", err)
	}
	if n != 10 {
		t.Fatalf("expected 10 bytes from shortReader, got %d", n)
	}
	// After this, we should have tokens ≈ 1000 - 10 = 990 (reservation
	// was 100, actual was 10, refund 90). Not exactly testable without
	// exposing internals; the next call should succeed immediately
	// without a sleep stall.
	start := time.Now()
	n2, _ := r.Read(buf)
	if time.Since(start) > 5*time.Millisecond {
		t.Errorf("next Read stalled — refund didn't restore tokens (took %v)", time.Since(start))
	}
	if n2 <= 0 {
		t.Error("next Read returned no bytes after refund")
	}
}

type shortReader struct {
	data []byte
	pos  int
	max  int
}

func (s *shortReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := len(p)
	if n > s.max {
		n = s.max
	}
	if s.pos+n > len(s.data) {
		n = len(s.data) - s.pos
	}
	copy(p, s.data[s.pos:s.pos+n])
	s.pos += n
	return n, nil
}

func TestParseRate_EdgeCases(t *testing.T) {
	tests := []struct {
		input string
		want  int64
	}{
		{"", 0},
		{"1", 0},
		{"/", 0},
		{"/s", 0},
		{"10MB", 0},             // missing "/s"
		{"100", 0},              // missing "/s"
		{"abc/s", 0},            // non-numeric
		{"10x2MB/s", 0},         // malformed digits
		{"-5MB/s", 0},           // negative
		{"999999999999GB/s", 0}, // int64 overflow
		{"100B/s", 100},
		{"10mb/s", 10 * 1024 * 1024},
		{" 2KB/s ", 2048},
	}
	for _, tt := range tests {
		if got := ParseRate(tt.input); got != tt.want {
			t.Errorf("ParseRate(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestThrottledReader_NeverReturnsZeroNilWhenDepleted(t *testing.T) {
	// 50 bytes/sec => 1 token takes 20ms.
	r := NewReader(infiniteXReader{}, 50)

	// Drain initial 50-byte burst completely.
	buf := make([]byte, 50)
	n, err := r.Read(buf)
	if err != nil || n != 50 {
		t.Fatalf("initial burst read: n=%d err=%v, want 50, nil", n, err)
	}

	// Next Read must NOT return (0, nil); it must wait for >= 1 token (~20ms)
	// and return n >= 1.
	start := time.Now()
	n2, err := r.Read(buf)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("post-burst Read err: %v", err)
	}
	if n2 == 0 {
		t.Fatal("Read returned (0, nil) on non-empty buffer when depleted")
	}
	if elapsed < 10*time.Millisecond {
		t.Errorf("Read returned too early (%v), expected ~20ms deficit sleep", elapsed)
	}
}

func TestThrottledWriter_DeficitSleep(t *testing.T) {
	var out bytes.Buffer
	// 50 bytes/sec; writing 52 bytes consumes 50-byte burst + waits ~40ms for remaining 2 bytes.
	w := NewWriter(&out, 50)
	data := bytes.Repeat([]byte("z"), 52)

	start := time.Now()
	n, err := w.Write(data)
	elapsed := time.Since(start)
	if err != nil || n != 52 || out.Len() != 52 {
		t.Fatalf("Write: n=%d len=%d err=%v", n, out.Len(), err)
	}
	if elapsed < 15*time.Millisecond {
		t.Errorf("Write completed too fast (%v), expected deficit sleep", elapsed)
	}
}
