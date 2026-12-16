package httpproxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nvelox/config"
)

func boolPtr(b bool) *bool { return &b }

func TestV060_Cache_64ShardConcurrentStress(t *testing.T) {
	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:    true,
		MaxSize:    "64KB",
		DefaultTTL: "1m",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var wg sync.WaitGroup
	const workers = 32
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('a' + id%26)}, 256)
			for i := 0; i < 200; i++ {
				key := CacheKeyWithEncoding("GET", "stress.test", fmt.Sprintf("/item/%d/%d", id%8, i%40), "", "identity")
				switch i % 5 {
				case 0, 1:
					c.Put(key, &CacheEntry{
						StatusCode: http.StatusOK,
						Headers:    http.Header{"Content-Type": {"text/plain"}, "Etag": {fmt.Sprintf(`"e-%d"`, i)}},
						Body:       payload,
						CreatedAt:  time.Now(),
					})
				case 2, 3:
					_, _ = c.Lookup(key)
				case 4:
					if i%25 == 0 {
						c.Purge(fmt.Sprintf("/item/%d/", id%8))
					} else {
						_ = c.Get(key)
					}
				}
			}
		}(g)
	}
	wg.Wait()

	// Verify exact memory accounting across all 64 shards with zero drift.
	c.mu.Lock()
	var sum int64
	for _, n := range c.entries {
		sum += n.size
	}
	cur := c.curSize
	c.mu.Unlock()

	if cur != sum || cur < 0 {
		t.Fatalf("64-shard accounting drift: curSize=%d actualSum=%d", cur, sum)
	}
	if cur > 64*1024 {
		t.Fatalf("MemorySize=%d exceeded max_size=65536", cur)
	}
}

func TestV060_Cache_RFC9111DirectivesAndPrecedence(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:              true,
		DefaultTTL:           "5m",
		MaxTTL:               "1h",
		StaleWhileRevalidate: "30s",
		StaleIfError:         "2m",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	t.Run("s-maxage overrides max-age and Expires", func(t *testing.T) {
		h := http.Header{
			"Cache-Control": {"public, max-age=60, s-maxage=600"},
			"Expires":       {now.Add(10 * time.Second).Format(http.TimeFormat)},
		}
		fresh, swr, sie, mustReval, ok := c.ComputeLifetimes(h, now)
		if !ok || mustReval {
			t.Fatalf("ok=%v mustReval=%v", ok, mustReval)
		}
		if got := fresh.Sub(now); got != 600*time.Second {
			t.Errorf("fresh TTL = %v, want 600s", got)
		}
		if got := swr.Sub(fresh); got != 30*time.Second {
			t.Errorf("swr window = %v, want 30s (config fallback)", got)
		}
		if got := sie.Sub(fresh); got != 2*time.Minute {
			t.Errorf("sie window = %v, want 2m (config fallback)", got)
		}
	})

	t.Run("max-age overrides Expires and default_ttl", func(t *testing.T) {
		h := http.Header{
			"Cache-Control": {"max-age=120"},
			"Expires":       {now.Add(10 * time.Minute).Format(http.TimeFormat)},
		}
		fresh, _, _, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 120*time.Second {
			t.Fatalf("ok=%v ttl=%v, want true 120s", ok, fresh.Sub(now))
		}
	})

	t.Run("Expires used when max-age absent (Date-relative)", func(t *testing.T) {
		originDate := now.Add(-10 * time.Second)
		h := http.Header{
			"Date":    {originDate.Format(http.TimeFormat)},
			"Expires": {originDate.Add(90 * time.Second).Format(http.TimeFormat)},
		}
		fresh, _, _, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 90*time.Second {
			t.Fatalf("ok=%v ttl=%v, want true 90s", ok, fresh.Sub(now))
		}
	})

	t.Run("falls back to default_ttl when origin sets none", func(t *testing.T) {
		h := http.Header{"Content-Type": {"text/plain"}}
		fresh, _, _, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 5*time.Minute {
			t.Fatalf("ok=%v ttl=%v, want true 5m", ok, fresh.Sub(now))
		}
	})

	t.Run("clamped to max_ttl", func(t *testing.T) {
		h := http.Header{"Cache-Control": {"s-maxage=999999"}}
		fresh, _, _, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != time.Hour {
			t.Fatalf("ok=%v ttl=%v, want clamped 1h", ok, fresh.Sub(now))
		}
	})

	t.Run("no-store and private uncacheable", func(t *testing.T) {
		for _, cc := range []string{"no-store", "private, max-age=300", "public, NO-STORE"} {
			h := http.Header{"Cache-Control": {cc}}
			if _, _, _, _, ok := c.ComputeLifetimes(h, now); ok {
				t.Errorf("Cache-Control %q should not be cacheable", cc)
			}
		}
	})

	t.Run("quoted commas do not falsely trigger no-store", func(t *testing.T) {
		h := http.Header{"Cache-Control": {`ext="a, no-store", max-age="180"`}}
		fresh, _, _, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 180*time.Second {
			t.Fatalf("quoted directive misparsed: ok=%v ttl=%v", ok, fresh.Sub(now))
		}
	})

	t.Run("no-cache requires validator and immediate revalidation", func(t *testing.T) {
		// Without validator -> uncacheable.
		hNoVal := http.Header{"Cache-Control": {"no-cache"}}
		if _, _, _, _, ok := c.ComputeLifetimes(hNoVal, now); ok {
			t.Error("no-cache without validator should not be cacheable")
		}
		// With ETag -> cacheable with FreshUntil==now and MustRevalidate==true.
		hVal := http.Header{}
		hVal.Set("Cache-Control", "no-cache")
		hVal.Set("ETag", `"v1"`)
		fresh, swr, _, mustReval, ok := c.ComputeLifetimes(hVal, now)
		if !ok || !mustReval || !fresh.Equal(now) || !swr.IsZero() {
			t.Fatalf("no-cache with ETag: ok=%v mustReval=%v fresh=%v swr=%v", ok, mustReval, fresh, swr)
		}
	})

	t.Run("must-revalidate disables stale-while-revalidate", func(t *testing.T) {
		h := http.Header{"Cache-Control": {"max-age=60, must-revalidate"}}
		fresh, swr, sie, mustReval, ok := c.ComputeLifetimes(h, now)
		if !ok || !mustReval || fresh.Sub(now) != 60*time.Second || !swr.IsZero() || !sie.IsZero() {
			t.Fatalf("must-revalidate: ok=%v mustReval=%v ttl=%v swr=%v sie=%v", ok, mustReval, fresh.Sub(now), swr, sie)
		}
	})

	t.Run("origin stale-while-revalidate and stale-if-error directives", func(t *testing.T) {
		h := http.Header{"Cache-Control": {"max-age=10, stale-while-revalidate=45, stale-if-error=300"}}
		fresh, swr, sie, _, ok := c.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 10*time.Second || swr.Sub(fresh) != 45*time.Second || sie.Sub(fresh) != 300*time.Second {
			t.Fatalf("origin SWR/SIE: ok=%v ttl=%v swr=%v sie=%v", ok, fresh.Sub(now), swr.Sub(fresh), sie.Sub(fresh))
		}
	})

	t.Run("respect_origin_headers=false ignores origin max-age", func(t *testing.T) {
		cIgnore, err := NewCacheWithConfig(config.CacheConfig{
			Enabled:              true,
			DefaultTTL:           "2m",
			RespectOriginHeaders: boolPtr(false),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cIgnore.Close()

		h := http.Header{"Cache-Control": {"max-age=5"}}
		fresh, _, _, _, ok := cIgnore.ComputeLifetimes(h, now)
		if !ok || fresh.Sub(now) != 2*time.Minute {
			t.Fatalf("respect_origin_headers=false: ok=%v ttl=%v, want 2m", ok, fresh.Sub(now))
		}
	})
}

func TestV060_Cache_LookupStatesSWRAndSIE(t *testing.T) {
	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:    true,
		DefaultTTL: "1m",
		MaxTTL:     "1h",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	now := time.Now()

	// 1. Fresh hit.
	c.Put("fresh", &CacheEntry{
		StatusCode: 200,
		Body:       []byte("fresh-body"),
		CreatedAt:  now,
		FreshUntil: now.Add(time.Minute),
	})
	if e, st := c.Lookup("fresh"); st != CacheHitFresh || e == nil || string(e.Body) != "fresh-body" {
		t.Fatalf("fresh lookup: st=%v entry=%v", st, e)
	}

	// 2. Stale-while-revalidate window.
	c.Put("swr", &CacheEntry{
		StatusCode: 200,
		Body:       []byte("stale-body"),
		CreatedAt:  now.Add(-2 * time.Minute),
		FreshUntil: now.Add(-time.Minute),
		StaleUntil: now.Add(time.Minute),
	})
	if e, st := c.Lookup("swr"); st != CacheHitStaleRevalidate || e == nil {
		t.Fatalf("swr lookup: st=%v entry=%v, want CacheHitStaleRevalidate", st, e)
	}
	// Legacy Get() must NOT treat stale as fresh.
	if got := c.Get("swr"); got != nil {
		t.Errorf("Get(swr) returned non-nil stale entry")
	}

	// 3. Expired with validator -> CacheExpiredRevalidate (plus SIE usable on error).
	c.Put("reval", &CacheEntry{
		StatusCode:      200,
		Body:            []byte("reval-body"),
		ETag:            `"v1"`,
		CreatedAt:       now.Add(-2 * time.Minute),
		FreshUntil:      now.Add(-time.Minute),
		ErrorStaleUntil: now.Add(5 * time.Minute),
	})
	if e, st := c.Lookup("reval"); st != CacheExpiredRevalidate || e == nil || !e.CanServeStaleOnError(time.Now()) {
		t.Fatalf("reval lookup: st=%v entry=%v", st, e)
	}

	// 4. Expired without validator, within stale-if-error window -> CacheStaleErrorOnly.
	c.Put("sie", &CacheEntry{
		StatusCode:      200,
		Body:            []byte("sie-body"),
		CreatedAt:       now.Add(-2 * time.Minute),
		FreshUntil:      now.Add(-time.Minute),
		ErrorStaleUntil: now.Add(5 * time.Minute),
	})
	if e, st := c.Lookup("sie"); st != CacheStaleErrorOnly || e == nil {
		t.Fatalf("sie lookup: st=%v entry=%v, want CacheStaleErrorOnly", st, e)
	}

	// 5. Completely expired without validator or stale window -> CacheMiss and evicted.
	c.Put("dead", &CacheEntry{
		StatusCode: 200,
		Body:       []byte("dead"),
		CreatedAt:  now.Add(-2 * time.Minute),
		FreshUntil: now.Add(-time.Second),
	})
	if e, st := c.Lookup("dead"); st != CacheMiss || e != nil {
		t.Fatalf("dead lookup: st=%v entry=%v, want CacheMiss", st, e)
	}
}

func TestV060_Cache_StampedeLockAndRefreshDedup(t *testing.T) {
	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:     true,
		Lock:        true,
		LockTimeout: "2s",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	const callers = 50
	var leaders atomic.Int32
	var hitsAfterWait atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			isLeader, release := c.AcquireLock(context.Background(), "hot-key")
			if isLeader {
				leaders.Add(1)
				// Simulate backend fetch + cache fill before releasing waiters.
				time.Sleep(30 * time.Millisecond)
				c.Put("hot-key", &CacheEntry{
					StatusCode: 200,
					Body:       []byte("coalesced-value"),
					CreatedAt:  time.Now(),
				})
				release()
				// Double-release must be a safe no-op.
				release()
				return
			}
			if e, st := c.Lookup("hot-key"); st == CacheHitFresh && string(e.Body) == "coalesced-value" {
				hitsAfterWait.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if leaders.Load() != 1 {
		t.Fatalf("leaders = %d, want exactly 1", leaders.Load())
	}
	if hitsAfterWait.Load() != callers-1 {
		t.Fatalf("hitsAfterWait = %d, want %d", hitsAfterWait.Load(), callers-1)
	}

	// Lock timeout behavior.
	cShort, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:     true,
		Lock:        true,
		LockTimeout: "40ms",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cShort.Close()

	isLeader, release := cShort.AcquireLock(context.Background(), "slow-key")
	if !isLeader {
		t.Fatal("expected first caller to become leader")
	}
	t0 := time.Now()
	waitLeader, _ := cShort.AcquireLock(context.Background(), "slow-key")
	elapsed := time.Since(t0)
	if waitLeader {
		t.Error("waiter unexpectedly became leader")
	}
	if elapsed < 30*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Errorf("lock_timeout elapsed = %v, expected ~40ms", elapsed)
	}

	// Context cancellation wakes waiter immediately.
	holdLeader, releaseHold := c.AcquireLock(context.Background(), "ctx-key-hold")
	if !holdLeader {
		t.Fatal("expected leader on ctx-key-hold")
	}
	defer releaseHold()
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel2()
	}()
	t1 := time.Now()
	w2, _ := c.AcquireLock(ctx2, "ctx-key-hold")
	if w2 {
		t.Error("second caller on ctx-key-hold unexpectedly became leader")
	}
	if time.Since(t1) > 500*time.Millisecond {
		t.Errorf("ctx cancellation did not wake waiter promptly: %v", time.Since(t1))
	}
	release()

	// TryStartRefresh deduplication + Close rejection.
	ok1, done1 := c.TryStartRefresh("swr-key")
	ok2, _ := c.TryStartRefresh("swr-key")
	if !ok1 || ok2 {
		t.Fatalf("TryStartRefresh dedup failed: ok1=%v ok2=%v", ok1, ok2)
	}
	done1()
	done1() // idempotent
	ok3, done3 := c.TryStartRefresh("swr-key")
	if !ok3 {
		t.Fatal("TryStartRefresh after done() returned false")
	}
	done3()

	c.Close()
	select {
	case <-c.Context().Done():
	default:
		t.Error("cache Context() not cancelled after Close()")
	}
	if okAfter, _ := c.TryStartRefresh("swr-key"); okAfter {
		t.Error("TryStartRefresh succeeded after Close()")
	}
}

func TestV060_Cache_Revalidate304(t *testing.T) {
	dir := t.TempDir()
	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:    true,
		DefaultTTL: "1m",
		MaxTTL:     "1h",
		Dir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	key := CacheKeyWithEncoding("GET", "ex.test", "/doc", "", "identity")
	origHdrs := http.Header{
		"Content-Type":   {"text/plain"},
		"Content-Length": {"11"},
		"Etag":           {`"v1"`},
		"X-Keep":         {"kept"},
		"X-Update":       {"old"},
		"Cache-Control":  {"max-age=1"},
	}
	old := &CacheEntry{
		StatusCode: 200,
		Headers:    origHdrs,
		Body:       []byte("hello world"),
		ETag:       `"v1"`,
		CreatedAt:  time.Now().Add(-10 * time.Second),
		FreshUntil: time.Now().Add(-5 * time.Second),
	}
	c.Put(key, old)

	if _, st := c.Lookup(key); st != CacheExpiredRevalidate {
		t.Fatalf("before 304: state=%v want CacheExpiredRevalidate", st)
	}

	resp304 := http.Header{
		"Cache-Control":  {"max-age=300"},
		"ETag":           {`"v2"`},
		"X-Update":       {"new"},
		"X-Added":        {"added"},
		"Content-Length": {"0"}, // 304 has empty body; must not overwrite 11
		"Connection":     {"X-Secret-Hop"},
		"X-Secret-Hop":   {"drop-me"},
		"Set-Cookie":     {"sid=never-store"},
	}
	refreshed := c.Revalidate(key, old, resp304)
	if refreshed == nil {
		t.Fatal("Revalidate returned nil")
	}

	// Original entry headers must NOT be mutated in place.
	if old.Headers.Get("X-Update") != "old" || old.Headers.Get("X-Added") != "" {
		t.Fatalf("Revalidate mutated old.Headers in place: %v", old.Headers)
	}
	if refreshed.Headers.Get("X-Keep") != "kept" || refreshed.Headers.Get("X-Update") != "new" || refreshed.Headers.Get("X-Added") != "added" {
		t.Errorf("merged headers wrong: %v", refreshed.Headers)
	}
	if refreshed.Headers.Get("Content-Length") != "11" {
		t.Errorf("Content-Length clobbered by 304: got %q want 11", refreshed.Headers.Get("Content-Length"))
	}
	if refreshed.Headers.Get("X-Secret-Hop") != "" || refreshed.Headers.Get("Set-Cookie") != "" || refreshed.Headers.Get("Connection") != "" {
		t.Errorf("hop-by-hop or sensitive header leaked into revalidated entry: %v", refreshed.Headers)
	}
	if refreshed.ETag != `"v2"` {
		t.Errorf("ETag = %q want \"v2\"", refreshed.ETag)
	}
	if ttl := time.Until(refreshed.FreshUntil); ttl < 290*time.Second || ttl > 310*time.Second {
		t.Errorf("refreshed TTL = %v, want ~300s", ttl)
	}

	// Subsequent Lookup must now be CacheHitFresh.
	got, st := c.Lookup(key)
	if st != CacheHitFresh || got == nil || got.ETag != `"v2"` || string(got.Body) != "hello world" {
		t.Fatalf("post-304 Lookup: st=%v entry=%+v", st, got)
	}

	// If 304 says no-store, entry must be evicted from memory and disk.
	c.Revalidate(key, got, http.Header{"Cache-Control": {"no-store"}})
	if _, st := c.Lookup(key); st != CacheMiss {
		t.Errorf("304 with no-store did not evict entry: state=%v", st)
	}
}

func TestV060_Cache_MultiEncodingKeys(t *testing.T) {
	algs := []string{"zstd", "br", "gzip"}
	for _, tc := range []struct {
		ae      string
		wantEnc string
	}{
		{"", "identity"},
		{"gzip", "gzip"},
		{"br, gzip", "br"},
		{"zstd, br, gzip", "zstd"},
		{"zstd;q=0.5, br;q=0.9", "br"},
		{"*;q=0", "identity"},
	} {
		k1 := CacheKeyForRequest("GET", "site.test", "/app.js", "v=1", tc.ae, algs)
		req := httptest.NewRequest("GET", "http://site.test/app.js?v=1", nil)
		req.Host = "site.test"
		if tc.ae != "" {
			req.Header.Set("Accept-Encoding", tc.ae)
		}
		k2 := CacheKeyForHTTPRequest(req, algs)
		want := "GET|site.test|/app.js|v=1|" + tc.wantEnc
		if k1 != want || k2 != want {
			t.Errorf("ae=%q: k1=%q k2=%q want=%q", tc.ae, k1, k2, want)
		}
	}

	// Verify ShouldSkipCacheResponseFor permits br/zstd when in supportedAlgs
	// and rejects mismatched encoding/key in cacheableResponseFor.
	brResp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Encoding": {"br"}},
		ContentLength: 100,
	}
	if !cacheableResponseFor(brResp, "GET|h|/p||br", 1024, algs, true) {
		t.Error("br response under |br key should be cacheable when br supported")
	}
	if cacheableResponseFor(brResp, "GET|h|/p||gzip", 1024, algs, true) {
		t.Error("br response under |gzip key must NOT be cacheable")
	}
	if cacheableResponseFor(brResp, "GET|h|/p||identity", 1024, algs, true) {
		t.Error("br response under |identity key must NOT be cacheable")
	}
}

func TestV060_Cache_DiskTierPersistenceEvictionCorruptionAndPurge(t *testing.T) {
	// Invalid dir paths rejected.
	for _, badDir := range []string{"relative/cache", "/tmp/a/../b", "/tmp/bad\x00dir"} {
		if _, err := NewCacheWithConfig(config.CacheConfig{Enabled: true, Dir: badDir}); err == nil {
			t.Errorf("expected error for invalid cache dir %q", badDir)
		}
	}

	dir := t.TempDir()
	// Memory fits ~1 entry (~1KB), disk fits ~10 entries (16KB).
	c1, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:      true,
		MaxSize:      "1KB",
		MaxEntrySize: "800B",
		DefaultTTL:   "10m",
		Dir:          dir,
		MaxDiskSize:  "16KB",
	})
	if err != nil {
		t.Fatal(err)
	}

	k1 := CacheKeyWithEncoding("GET", "ex.test", "/api/v1/one", "", "identity")
	k2 := CacheKeyWithEncoding("GET", "ex.test", "/api/v1/two", "", "identity")
	k3 := CacheKeyWithEncoding("GET", "ex.test", "/static/logo", "", "br")

	body1 := bytes.Repeat([]byte("1"), 500)
	body2 := bytes.Repeat([]byte("2"), 500)
	body3 := bytes.Repeat([]byte("3"), 500)

	c1.Put(k1, &CacheEntry{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}, "Etag": {`"e1"`}}, Body: body1})
	c1.Put(k2, &CacheEntry{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}, "Etag": {`"e2"`}}, Body: body2})
	c1.Put(k3, &CacheEntry{StatusCode: 200, Headers: http.Header{"Content-Type": {"image/svg+xml"}, "Content-Encoding": {"br"}}, Body: body3})

	// Memory max_size=1KB can hold at most 1 of these ~560B entries; k1 was evicted from memory!
	if c1.Len() > 1 {
		t.Fatalf("expected memory eviction, Len()=%d", c1.Len())
	}
	if c1.DiskLen() != 3 {
		t.Fatalf("expected all 3 entries on disk, DiskLen()=%d", c1.DiskLen())
	}

	// Lookup k1 misses memory, reads back from disk, and promotes to memory!
	got1, st1 := c1.Lookup(k1)
	if st1 != CacheHitFresh || got1 == nil || !bytes.Equal(got1.Body, body1) || got1.ETag != `"e1"` {
		t.Fatalf("disk readback for k1 failed: st=%v entry=%v", st1, got1)
	}
	c1.Close()

	// Write a stray .tmp-* file and a corrupt .nvc file before restart.
	strayTmp := filepath.Join(dir, ".tmp-leftover")
	if err := os.WriteFile(strayTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	badFile := filepath.Join(dir, "ff", "ee", "corrupt.nvc")
	if err := os.MkdirAll(filepath.Dir(badFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badFile, []byte("NOT-VALID-NVLC"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Restart: open a brand-new Cache on the same dir and verify recovery + cleanup!
	c2, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:      true,
		MaxSize:      "64KB",
		MaxEntrySize: "8KB",
		DefaultTTL:   "10m",
		Dir:          dir,
		MaxDiskSize:  "16KB",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	if _, err := os.Stat(strayTmp); !os.IsNotExist(err) {
		t.Error("startup scan did not clean up stray .tmp file")
	}
	if _, err := os.Stat(badFile); !os.IsNotExist(err) {
		t.Error("startup scan did not unlink corrupt .nvc file")
	}
	if c2.DiskLen() != 3 {
		t.Fatalf("post-restart DiskLen() = %d, want 3", c2.DiskLen())
	}
	for name, tc := range map[string]struct {
		key  string
		body []byte
	}{
		"k1": {k1, body1},
		"k2": {k2, body2},
		"k3": {k3, body3},
	} {
		e, st := c2.Lookup(tc.key)
		if st != CacheHitFresh || e == nil || !bytes.Equal(e.Body, tc.body) {
			t.Fatalf("post-restart %s: st=%v match=%v", name, st, e != nil && bytes.Equal(e.Body, tc.body))
		}
	}

	// Runtime corruption detection: corrupt k2's file on disk while evicting it from memory.
	k2Path := diskPathForKey(dir, k2)
	c2.shards[cacheShardIndex(k2)].mu.Lock()
	if n, ok := c2.shards[cacheShardIndex(k2)].entries[k2]; ok {
		c2.removeFromShardLocked(&c2.shards[cacheShardIndex(k2)], n)
	}
	c2.shards[cacheShardIndex(k2)].mu.Unlock()

	raw, err := os.ReadFile(k2Path)
	if err != nil {
		t.Fatalf("read k2 disk file: %v", err)
	}
	raw[len(raw)-1] ^= 0xFF // flip bit in SHA-256 footer
	if err := os.WriteFile(k2Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if e, st := c2.Lookup(k2); st != CacheMiss || e != nil {
		t.Fatalf("corrupted disk entry returned st=%v entry=%v, want CacheMiss", st, e)
	}
	if _, err := os.Stat(k2Path); !os.IsNotExist(err) {
		t.Error("corrupted disk entry was not unlinked on read")
	}

	// Purge by URL path prefix removes matching memory + disk files.
	purged := c2.Purge("/api/v1/")
	if purged != 1 { // k1 (k2 already unlinked)
		t.Errorf("Purge(/api/v1/) = %d, want 1", purged)
	}
	if _, err := os.Stat(diskPathForKey(dir, k1)); !os.IsNotExist(err) {
		t.Error("k1 disk file still exists after Purge")
	}
	if e, st := c2.Lookup(k3); st != CacheHitFresh || e == nil {
		t.Fatalf("k3 should survive Purge(/api/v1/): st=%v", st)
	}

	// PurgeAll removes remaining entries from memory and disk.
	purgedAll := c2.PurgeAll()
	if purgedAll != 1 {
		t.Errorf("PurgeAll() = %d, want 1", purgedAll)
	}
	if c2.Len() != 0 || c2.DiskLen() != 0 || c2.DiskSize() != 0 || c2.MemorySize() != 0 {
		t.Errorf("post-PurgeAll non-zero: len=%d diskLen=%d diskSize=%d memSize=%d",
			c2.Len(), c2.DiskLen(), c2.DiskSize(), c2.MemorySize())
	}
	if _, err := os.Stat(diskPathForKey(dir, k3)); !os.IsNotExist(err) {
		t.Error("k3 disk file still exists after PurgeAll")
	}

	// Test max_disk_size LRU eviction.
	dirEvict := t.TempDir()
	cEvict, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:      true,
		MaxSize:      "64KB",
		MaxEntrySize: "4KB",
		DefaultTTL:   "10m",
		Dir:          dirEvict,
		MaxDiskSize:  "2KB", // ~2048 bytes: fits ~2 entries of ~700B each, not 4
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cEvict.Close()

	for i := 0; i < 5; i++ {
		k := fmt.Sprintf("GET|ex.test|/evict/%d||identity", i)
		cEvict.Put(k, &CacheEntry{StatusCode: 200, Body: bytes.Repeat([]byte("x"), 600)})
	}
	if cEvict.DiskSize() > 2048 {
		t.Fatalf("DiskSize=%d exceeded MaxDiskSize=2048", cEvict.DiskSize())
	}
	if _, err := os.Stat(diskPathForKey(dirEvict, "GET|ex.test|/evict/0||identity")); !os.IsNotExist(err) {
		t.Error("oldest disk entry was not evicted under max_disk_size")
	}
	if _, err := os.Stat(diskPathForKey(dirEvict, "GET|ex.test|/evict/4||identity")); err != nil {
		t.Errorf("newest disk entry missing: %v", err)
	}
}

func FuzzCacheControl(f *testing.F) {
	f.Add("public, max-age=60", "", "")
	f.Add("s-maxage=300, max-age=60, stale-while-revalidate=30, stale-if-error=120", "must-revalidate", "Mon, 01 Jan 2035 00:00:00 GMT")
	f.Add(`no-cache="Set-Cookie, X-Foo", max-age="999999999999999999999999"`, "proxy-revalidate", "0")
	f.Add(`ext="unterminated quote, no-store`, "no-transform", "-1")
	f.Add("max-age=-5, s-maxage=abc, private, no-store", "", "invalid-date")
	f.Add(`a="escaped\"quote, private", max-age=10`, "", "")

	c, err := NewCacheWithConfig(config.CacheConfig{
		Enabled:    true,
		DefaultTTL: "5m",
		MaxTTL:     "1h",
	})
	if err != nil {
		f.Fatal(err)
	}
	defer c.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, cc1, cc2, expires string) {
		h := http.Header{}
		if cc1 != "" {
			h.Add("Cache-Control", cc1)
		}
		if cc2 != "" {
			h.Add("Cache-Control", cc2)
		}
		if expires != "" {
			h.Set("Expires", expires)
		}

		d := ParseCacheDirectives(h)
		if d.MaxAge < 0 || d.SMaxAge < 0 || d.StaleWhileRevalidate < 0 || d.StaleIfError < 0 {
			t.Fatalf("negative duration parsed: %+v", d)
		}

		fresh, swr, sie, _, ok := c.ComputeLifetimes(h, now)
		if (d.NoStore || d.Private) && ok {
			t.Fatalf("no-store/private marked cacheable: d=%+v cc=(%q,%q)", d, cc1, cc2)
		}
		if ok {
			if fresh.Before(now) {
				t.Fatalf("freshUntil before now: fresh=%v now=%v", fresh, now)
			}
			if fresh.Sub(now) > time.Hour {
				t.Fatalf("fresh TTL exceeded maxTTL: %v", fresh.Sub(now))
			}
			if !swr.IsZero() && swr.Before(fresh) {
				t.Fatalf("staleUntil before freshUntil: swr=%v fresh=%v", swr, fresh)
			}
			if !sie.IsZero() && sie.Before(fresh) {
				t.Fatalf("errorStaleUntil before freshUntil: sie=%v fresh=%v", sie, fresh)
			}
		}
	})
}
