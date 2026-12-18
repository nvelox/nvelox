package httpproxy

import (
	"bytes"
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/config"
)

const (
	// cacheShardCount is the number of independent lock-striped memory shards.
	// Must be a power of two for bitmask indexing.
	cacheShardCount = 64

	// defaultCacheMaxSize is the cache size when cache.max_size is unset or 0.
	defaultCacheMaxSize = 64 << 20
	// maxCacheEntrySize caps one cached response; a smaller max_size caps it
	// further. A larger response is relayed but neither buffered past the cap
	// nor stored.
	maxCacheEntrySize = 8 << 20
	// maxCacheKeyLen: a request whose cache key (method, host, path, query)
	// is longer is neither looked up nor stored.
	maxCacheKeyLen = 4096

	// maxCacheDeltaDuration clamps enormous RFC 9111 delta-seconds values so
	// time.Duration arithmetic never overflows into negative durations.
	maxCacheDeltaDuration = 100 * 365 * 24 * time.Hour
)

// CacheState classifies the result of a Cache.Lookup call.
type CacheState uint8

const (
	CacheMiss CacheState = iota
	CacheHitFresh
	CacheHitStaleRevalidate // serve stale now & trigger background refresh
	CacheExpiredRevalidate  // expired, has ETag/Last-Modified -> conditional upstream check
	CacheStaleErrorOnly     // expired, usable only on upstream 5xx/connect/timeout error
)

// String returns a human-readable cache state label.
func (s CacheState) String() string {
	switch s {
	case CacheMiss:
		return "MISS"
	case CacheHitFresh:
		return "HIT"
	case CacheHitStaleRevalidate:
		return "STALE"
	case CacheExpiredRevalidate:
		return "REVALIDATE"
	case CacheStaleErrorOnly:
		return "STALE_ERROR"
	default:
		return "MISS"
	}
}

type cacheFlight struct {
	done chan struct{}
}

type cacheNode struct {
	key        string
	entry      *CacheEntry
	size       int64
	lastUsed   atomic.Uint64
	prev, next *cacheNode
}

type cacheShard struct {
	mu      sync.RWMutex
	entries map[string]*cacheNode
	head    *cacheNode // most recently used
	tail    *cacheNode // least recently used
	curSize int64
	tailSeq atomic.Uint64 // tail.lastUsed or math.MaxUint64 when empty

	lockMu     sync.Mutex
	flights    map[string]*cacheFlight
	refreshing map[string]struct{}
}

func (s *cacheShard) syncTailSeqLocked() {
	if s.tail == nil {
		s.tailSeq.Store(math.MaxUint64)
	} else {
		s.tailSeq.Store(s.tail.lastUsed.Load())
	}
}

// cacheSnapshotLock preserves backward compatibility with internal tests that
// acquire c.mu to inspect c.curSize and c.entries. Normal cache operations
// never touch this lock; they operate purely on individual shards.
type cacheSnapshotLock struct {
	c  *Cache
	mu sync.Mutex
}

func (l *cacheSnapshotLock) Lock() {
	l.mu.Lock()
	if l.c == nil {
		return
	}
	for i := range l.c.shards {
		l.c.shards[i].mu.Lock()
	}
	snap := make(map[string]*cacheNode)
	for i := range l.c.shards {
		for k, n := range l.c.shards[i].entries {
			snap[k] = n
		}
	}
	l.c.entries = snap
	l.c.curSize = l.c.totalSize.Load()
}

func (l *cacheSnapshotLock) Unlock() {
	if l.c != nil {
		for i := len(l.c.shards) - 1; i >= 0; i-- {
			l.c.shards[i].mu.Unlock()
		}
	}
	l.mu.Unlock()
}

// Cache provides a 64-shard RFC 9111 HTTP response cache with O(1) LRU
// eviction, stampede coalescing, 304 revalidation, stale-while-revalidate,
// stale-if-error, and an optional on-disk tier.
type Cache struct {
	shards [cacheShardCount]cacheShard

	totalSize atomic.Int64
	clock     atomic.Uint64

	maxSize       int64
	maxEntry      int64
	ttl           time.Duration
	maxTTL        time.Duration
	swr           time.Duration
	sie           time.Duration
	respectOrigin bool
	lockEnabled   bool
	lockTimeout   time.Duration
	methods       map[string]bool
	cfg           config.CacheConfig

	disk *diskCache

	// Snapshot fields populated only when c.mu.Lock() is explicitly acquired.
	mu      cacheSnapshotLock
	curSize int64
	entries map[string]*cacheNode

	bgCtx    context.Context
	bgCancel context.CancelFunc
	closed   atomic.Bool
	stopCh   chan struct{}
	stopOnce sync.Once
}

// CacheEntry stores a cached HTTP response along with RFC 9111 freshness,
// validators, and stale-serving windows. Instances are immutable once stored.
type CacheEntry struct {
	StatusCode      int
	Headers         http.Header
	Body            []byte
	ETag            string
	LastModified    string
	CreatedAt       time.Time
	FreshUntil      time.Time
	ExpiresAt       time.Time // kept synced with FreshUntil for backward compatibility
	StaleUntil      time.Time // stale-while-revalidate window end
	ErrorStaleUntil time.Time // stale-if-error window end
	MustRevalidate  bool
	Size            int64
	Precompressed   map[string][]byte // optional immutable compressed variants by encoding
}

// HasValidator reports whether e carries an ETag or Last-Modified validator
// usable for conditional 304 Not Modified revalidation.
func (e *CacheEntry) HasValidator() bool {
	return e != nil && (e.ETag != "" || e.LastModified != "")
}

// CanServeStaleOnError reports whether e may be served on an upstream 5xx,
// connection, or timeout error at time now.
func (e *CacheEntry) CanServeStaleOnError(now time.Time) bool {
	return e != nil && !e.ErrorStaleUntil.IsZero() && now.Before(e.ErrorStaleUntil)
}

func cacheShardIndex(key string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= prime64
	}
	return h & (cacheShardCount - 1)
}

// NewCache creates an in-memory response cache with the given byte limit,
// default TTL, and allowed HTTP methods.
func NewCache(maxSize int64, ttl time.Duration, methods []string) *Cache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if maxSize <= 0 {
		maxSize = defaultCacheMaxSize
	}
	maxEntry := int64(maxCacheEntrySize)
	if maxSize < maxEntry {
		maxEntry = maxSize
	}
	maxTTL := config.DefaultCacheMaxTTL
	if ttl > maxTTL {
		maxTTL = ttl
	}
	cfg := config.CacheConfig{
		Enabled: true,
		Methods: append([]string(nil), methods...),
	}
	c, _ := newCacheInternal(cfg, maxSize, maxEntry, ttl, maxTTL)
	return c
}

// NewCacheWithConfig creates a response cache configured from cfg, including
// optional stampede locking, RFC 9111 origin header handling, SWR/SIE windows,
// and an optional on-disk cache tier when cfg.Dir is set.
func NewCacheWithConfig(cfg config.CacheConfig) (*Cache, error) {
	maxSize := cfg.ResolveMaxSize()
	if maxSize <= 0 {
		maxSize = defaultCacheMaxSize
	}
	maxEntry := cfg.ResolveMaxEntrySize()
	if maxEntry <= 0 {
		maxEntry = maxCacheEntrySize
	}
	if maxEntry > maxSize {
		maxEntry = maxSize
	}
	ttl := cfg.ResolveDefaultTTL()
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	maxTTL := cfg.ResolveMaxTTL()
	if maxTTL <= 0 {
		maxTTL = config.DefaultCacheMaxTTL
	}
	return newCacheInternal(cfg, maxSize, maxEntry, ttl, maxTTL)
}

func newCacheInternal(cfg config.CacheConfig, maxSize, maxEntry int64, ttl, maxTTL time.Duration) (*Cache, error) {
	allowedMethods := make(map[string]bool)
	if len(cfg.Methods) == 0 {
		allowedMethods["GET"] = true
	} else {
		for _, m := range cfg.Methods {
			if um := strings.ToUpper(strings.TrimSpace(m)); um != "" {
				allowedMethods[um] = true
			}
		}
		if len(allowedMethods) == 0 {
			allowedMethods["GET"] = true
		}
	}

	var disk *diskCache
	if cfg.Dir != "" {
		var err error
		disk, err = newDiskCache(cfg.Dir, cfg.ResolveMaxDiskSize(), maxEntry, maxTTL)
		if err != nil {
			return nil, err
		}
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	c := &Cache{
		maxSize:       maxSize,
		maxEntry:      maxEntry,
		ttl:           ttl,
		maxTTL:        maxTTL,
		swr:           cfg.ResolveStaleWhileRevalidate(),
		sie:           cfg.ResolveStaleIfError(),
		respectOrigin: cfg.RespectsOriginHeaders(),
		lockEnabled:   cfg.Lock,
		lockTimeout:   cfg.ResolveLockTimeout(),
		methods:       allowedMethods,
		cfg:           cfg,
		disk:          disk,
		bgCtx:         bgCtx,
		bgCancel:      bgCancel,
		stopCh:        make(chan struct{}),
	}
	c.mu.c = c
	for i := range c.shards {
		c.shards[i].entries = make(map[string]*cacheNode)
		c.shards[i].tailSeq.Store(math.MaxUint64)
		c.shards[i].flights = make(map[string]*cacheFlight)
		c.shards[i].refreshing = make(map[string]struct{})
	}
	go c.cleanupLoop()
	return c, nil
}

// Config returns the cache's configuration.
func (c *Cache) Config() config.CacheConfig {
	return c.cfg
}

// Context returns a context that is cancelled when the cache is closed.
// Background stale-while-revalidate refreshes should derive from it.
func (c *Cache) Context() context.Context {
	return c.bgCtx
}

// ShouldCache returns true if the request method is cacheable.
func (c *Cache) ShouldCache(method string) bool {
	return c.methods[method]
}

// MaxEntrySize is the largest entry Put accepts, in bytes (body, key, and headers).
func (c *Cache) MaxEntrySize() int64 { return c.maxEntry }

// MemorySize returns the total bytes currently held across all memory shards.
func (c *Cache) MemorySize() int64 { return c.totalSize.Load() }

// DiskLen returns the number of entries indexed in the disk tier (0 when disabled).
func (c *Cache) DiskLen() int {
	if c.disk == nil {
		return 0
	}
	return c.disk.Len()
}

// DiskSize returns the total on-disk bytes indexed in the disk tier (0 when disabled).
func (c *Cache) DiskSize() int64 {
	if c.disk == nil {
		return 0
	}
	return c.disk.CurSize()
}

// classifyEntry determines the RFC 9111 lookup state of e at time now.
func (c *Cache) classifyEntry(e *CacheEntry, now time.Time) CacheState {
	if e == nil {
		return CacheMiss
	}
	freshUntil := e.FreshUntil
	if freshUntil.IsZero() {
		if !e.ExpiresAt.IsZero() {
			freshUntil = e.ExpiresAt
		} else {
			freshUntil = e.CreatedAt.Add(c.ttl)
		}
	}
	if now.Before(freshUntil) {
		return CacheHitFresh
	}
	if !e.MustRevalidate && !e.StaleUntil.IsZero() && now.Before(e.StaleUntil) {
		return CacheHitStaleRevalidate
	}
	if e.HasValidator() {
		grace := c.maxTTL
		if grace <= 0 {
			grace = config.DefaultCacheMaxTTL
		}
		if now.Before(freshUntil.Add(grace)) ||
			(!e.ErrorStaleUntil.IsZero() && now.Before(e.ErrorStaleUntil)) {
			return CacheExpiredRevalidate
		}
	}
	if !e.ErrorStaleUntil.IsZero() && now.Before(e.ErrorStaleUntil) {
		return CacheStaleErrorOnly
	}
	return CacheMiss
}

// Lookup looks up key across the memory shard and optional disk tier, returning
// the cached entry and its freshness/revalidation state. Hot disk hits are
// promoted into the memory shard.
func (c *Cache) Lookup(key string) (*CacheEntry, CacheState) {
	if len(key) == 0 || len(key) > maxCacheKeyLen {
		return nil, CacheMiss
	}
	now := time.Now()
	s := &c.shards[cacheShardIndex(key)]

	// Fast path under RLock: miss or already-MRU hit avoids exclusive lock.
	s.mu.RLock()
	node, ok := s.entries[key]
	if ok {
		entry := node.entry
		state := c.classifyEntry(entry, now)
		if state != CacheMiss && s.head == node {
			seq := c.clock.Add(1)
			node.lastUsed.Store(seq)
			if s.tail == node {
				s.tailSeq.Store(seq)
			}
			s.mu.RUnlock()
			return entry, state
		}
		s.mu.RUnlock()

		// Slow path under write lock: either evict dead entry or promote to MRU.
		s.mu.Lock()
		node, ok = s.entries[key]
		if !ok {
			s.mu.Unlock()
			// Fall through to disk tier check.
		} else {
			state = c.classifyEntry(node.entry, now)
			if state == CacheMiss {
				c.removeFromShardLocked(s, node)
				s.mu.Unlock()
				if c.disk != nil {
					c.disk.Delete(key)
				}
				return nil, CacheMiss
			}
			seq := c.clock.Add(1)
			node.lastUsed.Store(seq)
			s.moveToFrontLocked(node)
			entry = node.entry
			s.mu.Unlock()
			return entry, state
		}
	} else {
		s.mu.RUnlock()
	}

	// Disk tier fallback.
	if c.disk == nil {
		return nil, CacheMiss
	}
	entry, found := c.disk.Get(key)
	if !found {
		return nil, CacheMiss
	}
	state := c.classifyEntry(entry, now)
	if state == CacheMiss {
		c.disk.Delete(key)
		return nil, CacheMiss
	}
	// Promote hot disk hit into memory shard.
	c.putMemory(key, entry)
	return entry, state
}

// Get returns a fresh cached entry for key, or nil if missing or expired.
func (c *Cache) Get(key string) *CacheEntry {
	entry, state := c.Lookup(key)
	if state != CacheHitFresh {
		return nil
	}
	return entry
}

// prepareEntry clones the CacheEntry struct and fills in missing timestamps,
// validators, and size so stored entries are immutable and self-consistent.
func (c *Cache) prepareEntry(key string, entry *CacheEntry) (*CacheEntry, int64) {
	cp := *entry
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	if cp.Headers != nil {
		if cp.ETag == "" {
			cp.ETag = strings.TrimSpace(cp.Headers.Get("ETag"))
		}
		if cp.LastModified == "" {
			cp.LastModified = strings.TrimSpace(cp.Headers.Get("Last-Modified"))
		}
	}
	switch {
	case !cp.FreshUntil.IsZero() && cp.ExpiresAt.IsZero():
		cp.ExpiresAt = cp.FreshUntil
	case cp.FreshUntil.IsZero() && !cp.ExpiresAt.IsZero():
		cp.FreshUntil = cp.ExpiresAt
	case cp.FreshUntil.IsZero() && cp.ExpiresAt.IsZero():
		fresh, swrUntil, sieUntil, mustReval := c.computeDurations(cp.Headers, cp.CreatedAt)
		cp.FreshUntil = fresh
		cp.ExpiresAt = fresh
		if cp.StaleUntil.IsZero() {
			cp.StaleUntil = swrUntil
		}
		if cp.ErrorStaleUntil.IsZero() {
			cp.ErrorStaleUntil = sieUntil
		}
		if mustReval {
			cp.MustRevalidate = true
		}
	}
	size := entrySize(key, &cp)
	cp.Size = size
	return &cp, size
}

// Put stores a response in the memory cache (and optional disk tier). An entry
// larger than MaxEntrySize, or with a key longer than maxCacheKeyLen, is not
// stored. The size counts key, headers, body, and any pre-compressed variants.
func (c *Cache) Put(key string, entry *CacheEntry) {
	if entry == nil || len(key) == 0 || len(key) > maxCacheKeyLen {
		return
	}
	stored, size := c.prepareEntry(key, entry)
	if size > c.maxEntry {
		return
	}
	c.putMemory(key, stored)
	if c.disk != nil {
		_ = c.disk.Put(key, stored)
	}
}

func (c *Cache) putMemory(key string, stored *CacheEntry) {
	size := stored.Size
	if size <= 0 {
		size = entrySize(key, stored)
		stored.Size = size
	}
	if size > c.maxEntry {
		return
	}

	idx := cacheShardIndex(key)
	s := &c.shards[idx]
	seq := c.clock.Add(1)

	s.mu.Lock()
	// Remove existing entry from map and LRU before eviction so its bytes are
	// never double-decremented.
	if old, ok := s.entries[key]; ok {
		c.removeFromShardLocked(s, old)
	}
	node := &cacheNode{key: key, entry: stored, size: size}
	node.lastUsed.Store(seq)
	s.entries[key] = node
	s.pushFrontLocked(node)
	s.curSize += size
	c.totalSize.Add(size)
	s.mu.Unlock()

	if c.maxSize > 0 && c.totalSize.Load() > c.maxSize {
		c.evictToFit(key)
	}
}

func (c *Cache) evictToFit(protectKey string) {
	for c.totalSize.Load() > c.maxSize {
		victimShard := -1
		var minSeq uint64 = math.MaxUint64
		for i := 0; i < cacheShardCount; i++ {
			seq := c.shards[i].tailSeq.Load()
			if seq < minSeq {
				minSeq = seq
				victimShard = i
			}
		}
		if victimShard < 0 {
			return
		}
		if c.evictOneFromShard(victimShard, protectKey) {
			continue
		}

		// The globally oldest tail was protectKey (sole entry in its shard) or
		// raced with a concurrent mutation; find the next-oldest shard.
		bestShard := -1
		var bestSeq uint64 = math.MaxUint64
		for i := 0; i < cacheShardCount; i++ {
			if i == victimShard {
				continue
			}
			seq := c.shards[i].tailSeq.Load()
			if seq < bestSeq {
				bestSeq = seq
				bestShard = i
			}
		}
		if bestShard >= 0 && c.evictOneFromShard(bestShard, protectKey) {
			continue
		}
		if !c.evictAnyExcept(protectKey) {
			return
		}
	}
}

func (c *Cache) evictOneFromShard(shardIdx int, protectKey string) bool {
	s := &c.shards[shardIdx]
	s.mu.Lock()
	defer s.mu.Unlock()
	victim := s.tail
	if victim == nil {
		return false
	}
	if victim.key == protectKey {
		victim = victim.prev
		if victim == nil {
			return false
		}
	}
	c.removeFromShardLocked(s, victim)
	return true
}

func (c *Cache) evictAnyExcept(protectKey string) bool {
	for i := 0; i < cacheShardCount; i++ {
		if c.evictOneFromShard(i, protectKey) {
			return true
		}
	}
	return false
}

// AcquireLock implements singleflight stampede coalescing for key, bounded by
// cache.lock_timeout and ctx. When cache.lock is disabled it immediately
// returns (true, noop). Otherwise the first caller becomes leader (true) and
// must call release() when done; concurrent callers wait for release,
// lock_timeout, or ctx cancellation and return (false, noop) so they can
// re-check Lookup(key).
func (c *Cache) AcquireLock(ctx context.Context, key string) (isLeader bool, release func()) {
	if !c.lockEnabled {
		return true, func() {}
	}
	s := &c.shards[cacheShardIndex(key)]
	s.lockMu.Lock()
	if f, active := s.flights[key]; active {
		s.lockMu.Unlock()
		var timer *time.Timer
		var timeoutCh <-chan time.Time
		if c.lockTimeout > 0 {
			timer = time.NewTimer(c.lockTimeout)
			timeoutCh = timer.C
		}
		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-f.done:
		case <-timeoutCh:
		case <-ctxDone:
		}
		if timer != nil {
			timer.Stop()
		}
		return false, func() {}
	}
	f := &cacheFlight{done: make(chan struct{})}
	s.flights[key] = f
	s.lockMu.Unlock()

	var once sync.Once
	release = func() {
		once.Do(func() {
			s.lockMu.Lock()
			if s.flights[key] == f {
				delete(s.flights, key)
			}
			s.lockMu.Unlock()
			close(f.done)
		})
	}
	return true, release
}

// TryStartRefresh deduplicates background stale-while-revalidate refreshes per
// key. Returns (false, noop) if a refresh is already running for key or if the
// cache is closing.
func (c *Cache) TryStartRefresh(key string) (ok bool, done func()) {
	if c.closed.Load() {
		return false, func() {}
	}
	s := &c.shards[cacheShardIndex(key)]
	s.lockMu.Lock()
	if c.closed.Load() {
		s.lockMu.Unlock()
		return false, func() {}
	}
	if _, active := s.refreshing[key]; active {
		s.lockMu.Unlock()
		return false, func() {}
	}
	s.refreshing[key] = struct{}{}
	s.lockMu.Unlock()

	var once sync.Once
	done = func() {
		once.Do(func() {
			s.lockMu.Lock()
			delete(s.refreshing, key)
			s.lockMu.Unlock()
		})
	}
	return true, done
}

// hopByHopHeaders lists standard RFC 9110 hop-by-hop headers that must not be
// copied onto a cached representation during 304 Not Modified revalidation.
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func isSensitiveOrHopByHop(canonicalKey string, connTokens map[string]bool) bool {
	if hopByHopHeaders[canonicalKey] || connTokens[canonicalKey] {
		return true
	}
	for _, s := range sensitiveCacheHeaders {
		if canonicalKey == s {
			return true
		}
	}
	return false
}

// Revalidate updates old in response to an upstream 304 Not Modified carrying
// respHeader: it clones old.Headers, merges non-hop-by-hop headers from
// respHeader, recomputes RFC 9111 lifetimes, updates memory and disk tiers,
// and returns the refreshed *CacheEntry. If respHeader forbids storage
// (no-store or private), the key is evicted and the merged entry is returned
// unstored.
func (c *Cache) Revalidate(key string, old *CacheEntry, respHeader http.Header) *CacheEntry {
	if old == nil {
		return nil
	}
	now := time.Now()
	merged := make(http.Header)
	if old.Headers != nil {
		merged = old.Headers.Clone()
	}

	connTokens := make(map[string]bool)
	for _, v := range respHeader.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				connTokens[http.CanonicalHeaderKey(tok)] = true
			}
		}
	}

	for k, vv := range respHeader {
		ck := http.CanonicalHeaderKey(k)
		if isSensitiveOrHopByHop(ck, connTokens) {
			continue
		}
		// 304 responses have no body; do not clobber the cached representation's
		// Content-Length with a 304's zero Content-Length.
		if ck == "Content-Length" {
			continue
		}
		merged[ck] = append([]string(nil), vv...)
	}

	d := ParseCacheDirectives(merged)
	etag := strings.TrimSpace(merged.Get("ETag"))
	if etag == "" {
		etag = old.ETag
	}
	lastMod := strings.TrimSpace(merged.Get("Last-Modified"))
	if lastMod == "" {
		lastMod = old.LastModified
	}

	fresh, stale, errStale, mustReval, cacheable := c.ComputeLifetimes(merged, now)
	refreshed := &CacheEntry{
		StatusCode:      old.StatusCode,
		Headers:         merged,
		Body:            old.Body,
		ETag:            etag,
		LastModified:    lastMod,
		CreatedAt:       now,
		FreshUntil:      fresh,
		ExpiresAt:       fresh,
		StaleUntil:      stale,
		ErrorStaleUntil: errStale,
		MustRevalidate:  mustReval,
		Precompressed:   old.Precompressed,
	}

	if d.NoStore || d.Private || !cacheable {
		c.deleteKey(key)
		return refreshed
	}
	c.Put(key, refreshed)
	return refreshed
}

func (c *Cache) deleteKey(key string) {
	s := &c.shards[cacheShardIndex(key)]
	s.mu.Lock()
	if node, ok := s.entries[key]; ok {
		c.removeFromShardLocked(s, node)
	}
	s.mu.Unlock()
	if c.disk != nil {
		c.disk.Delete(key)
	}
}

// keyMatchesPrefix matches either a raw cache key prefix (e.g. "GET|host|/api/"
// or "k1") or a URL path prefix starting with "/" against the path segment of
// canonical "method|host|path|query|enc" keys.
func keyMatchesPrefix(key, prefix string) bool {
	if prefix == "" || strings.HasPrefix(key, prefix) {
		return true
	}
	if strings.HasPrefix(prefix, "/") {
		// Extract the 3rd '|'-delimited field (path) from method|host|path|query|enc.
		first := strings.IndexByte(key, '|')
		if first < 0 {
			return false
		}
		rest := key[first+1:]
		second := strings.IndexByte(rest, '|')
		if second < 0 {
			return false
		}
		rest = rest[second+1:]
		third := strings.IndexByte(rest, '|')
		var pathPart string
		if third < 0 {
			pathPart = rest
		} else {
			pathPart = rest[:third]
		}
		return strings.HasPrefix(pathPart, prefix)
	}
	return false
}

// Purge removes all entries matching prefix from all 64 memory shards and the
// optional disk tier, returning the number of unique keys removed.
func (c *Cache) Purge(prefix string) int {
	if prefix == "" {
		return c.PurgeAll()
	}
	removed := make(map[string]struct{})
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for n := s.tail; n != nil; {
			prev := n.prev
			if keyMatchesPrefix(n.key, prefix) {
				removed[n.key] = struct{}{}
				c.removeFromShardLocked(s, n)
			}
			n = prev
		}
		s.mu.Unlock()
	}
	count := len(removed)
	if c.disk != nil {
		count += c.disk.Purge(prefix, removed)
	}
	return count
}

// PurgeAll removes every entry from all 64 memory shards and the optional disk
// tier, returning the number of unique keys removed.
func (c *Cache) PurgeAll() int {
	removed := make(map[string]struct{})
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for k := range s.entries {
			removed[k] = struct{}{}
		}
		if s.curSize != 0 {
			c.totalSize.Add(-s.curSize)
		}
		s.entries = make(map[string]*cacheNode)
		s.head = nil
		s.tail = nil
		s.curSize = 0
		s.tailSeq.Store(math.MaxUint64)
		s.mu.Unlock()
	}
	count := len(removed)
	if c.disk != nil {
		count += c.disk.PurgeAll(removed)
	}
	return count
}

// entrySize is the memory an entry takes: body, key, headers, validators, and
// any pre-compressed variants.
func entrySize(key string, e *CacheEntry) int64 {
	n := int64(len(key) + len(e.Body) + len(e.ETag) + len(e.LastModified))
	for k, vv := range e.Headers {
		n += int64(len(k))
		for _, v := range vv {
			n += int64(len(v))
		}
	}
	for enc, data := range e.Precompressed {
		n += int64(len(enc) + len(data))
	}
	return n
}

// CacheKey generates a cache key from the request.
//
// The path is the escaped path the request is sent upstream with, so two
// requests the backend may answer differently ("/a%2Fb" and "/a/b") never
// share an entry.
//
// Accept-Encoding is part of the key: without it, a gzipped response cached
// from a gzip-capable client would be served to an identity-only client,
// who'd see garbage. Normalized to "gzip" / "identity" (presence-based) so
// trivially-different Accept-Encoding strings from the same class of client
// still hit the same cache entry.
func forwardedCacheKeySuffix(xfHost, xfProto, xfPrefix, forwarded []string) string {
	if len(xfHost) == 0 && len(xfProto) == 0 && len(xfPrefix) == 0 && len(forwarded) == 0 {
		return ""
	}
	var b strings.Builder
	writePart := func(tag string, vals []string) {
		if len(vals) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(vals, ","))
		if joined == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(';')
		}
		b.WriteString(tag)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(joined)))
		b.WriteByte(':')
		b.WriteString(joined)
	}
	writePart("fh", xfHost)
	writePart("fp", xfProto)
	writePart("fx", xfPrefix)
	writePart("fd", forwarded)
	if b.Len() == 0 {
		return ""
	}
	return b.String()
}

func requestForwardedKeySuffix(h http.Header) string {
	if h == nil {
		return ""
	}
	return forwardedCacheKeySuffix(
		h.Values("X-Forwarded-Host"),
		h.Values("X-Forwarded-Proto"),
		h.Values("X-Forwarded-Prefix"),
		h.Values("Forwarded"),
	)
}

func cacheKeyWithEncodingAndForwarded(method, host, path, query, fwd, encoding string) string {
	if encoding == "" {
		encoding = "identity"
	}
	if fwd == "" {
		return method + "|" + host + "|" + path + "|" + query + "|" + encoding
	}
	return method + "|" + host + "|" + path + "|" + query + "\x00" + fwd + "|" + encoding
}

func CacheKey(r *http.Request) string {
	enc := "identity"
	if acceptsGzip(r) {
		enc = "gzip"
	}
	return cacheKeyWithEncodingAndForwarded(r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, requestForwardedKeySuffix(r.Header), enc)
}

// CacheKeyWithEncoding builds the canonical cache key for method, host,
// escaped path, raw query, and negotiated content encoding.
func CacheKeyWithEncoding(method, host, path, query, encoding string) string {
	return cacheKeyWithEncodingAndForwarded(method, host, path, query, "", encoding)
}

// CacheKeyForEncoding builds a cache key from r and an explicit encoding
// ("identity", "gzip", "br", "zstd").
func CacheKeyForEncoding(r *http.Request, encoding string) string {
	return cacheKeyWithEncodingAndForwarded(r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, requestForwardedKeySuffix(r.Header), encoding)
}

// CacheKeyForRequest builds the canonical cache key from raw request parts
// (shared by proxy.go and fasthost.go), negotiating Accept-Encoding against
// supportedAlgs (defaulting to ["gzip"] when empty).
func CacheKeyForRequest(method, host, path, query, acceptEncoding string, supportedAlgs []string) string {
	var ae []string
	if acceptEncoding != "" {
		ae = []string{acceptEncoding}
	}
	return CacheKeyForRequestValues(method, host, path, query, ae, nil, nil, nil, nil, supportedAlgs)
}

// CacheKeyForRequestValues builds the canonical cache key from raw request
// parts and multi-value Accept-Encoding / forwarding headers (used by the
// Linux ngx/web fast path so multi-line headers match net/http identically).
func CacheKeyForRequestValues(method, host, path, query string, acceptEncodings, xfHost, xfProto, xfPrefix, forwarded, supportedAlgs []string) string {
	algs := supportedAlgs
	if len(algs) == 0 {
		algs = []string{"gzip"}
	}
	enc := "identity"
	if len(acceptEncodings) > 0 {
		if picked := negotiateEncodingHeader(acceptEncodings, algs); picked != "" {
			enc = picked
		}
	}
	fwd := forwardedCacheKeySuffix(xfHost, xfProto, xfPrefix, forwarded)
	return cacheKeyWithEncodingAndForwarded(method, host, path, query, fwd, enc)
}

// CacheKeyForHTTPRequest builds the canonical cache key from an *http.Request
// inspecting all Accept-Encoding and forwarding header lines against supportedAlgs.
func CacheKeyForHTTPRequest(r *http.Request, supportedAlgs []string) string {
	algs := supportedAlgs
	if len(algs) == 0 {
		algs = []string{"gzip"}
	}
	enc := "identity"
	if picked := negotiateEncodingHeader(r.Header.Values("Accept-Encoding"), algs); picked != "" {
		enc = picked
	}
	return cacheKeyWithEncodingAndForwarded(r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, requestForwardedKeySuffix(r.Header), enc)
}

// CacheDirectives holds parsed RFC 9111 Cache-Control and Expires response
// directives.
type CacheDirectives struct {
	NoStore              bool
	NoCache              bool
	Private              bool
	Public               bool
	MustRevalidate       bool
	ProxyRevalidate      bool
	NoTransform          bool
	HasMaxAge            bool
	MaxAge               time.Duration
	HasSMaxAge           bool
	SMaxAge              time.Duration
	HasStaleWhileReval   bool
	StaleWhileRevalidate time.Duration
	HasStaleIfError      bool
	StaleIfError         time.Duration
	HasExpires           bool
	Expires              time.Time
}

// parseDeltaSeconds parses an RFC 9111 section 1.2.2 delta-seconds value
// (1*DIGIT), clamping huge values to maxCacheDeltaDuration without overflow.
func parseDeltaSeconds(val string) (time.Duration, bool) {
	val = trimOWS(val)
	if len(val) == 0 {
		return 0, false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0, false
		}
	}
	const maxSecs = int64(maxCacheDeltaDuration / time.Second)
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		// Overflow of all-digit non-negative value -> clamp to maxCacheDeltaDuration.
		return maxCacheDeltaDuration, true
	}
	if n > maxSecs {
		return maxCacheDeltaDuration, true
	}
	return time.Duration(n) * time.Second, true
}

// unquoteHeaderValue unquotes an HTTP quoted-string if wrapped in '"',
// handling backslash escapes cleanly even on truncated inputs.
func unquoteHeaderValue(s string) string {
	s = trimOWS(s)
	if len(s) == 0 || s[0] != '"' {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			continue
		}
		if c == '"' {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

// forEachCacheControlDirective iterates every comma-separated directive across
// all Cache-Control header lines in h, respecting quoted-string values so
// commas inside quotes never split directives.
func forEachCacheControlDirective(h http.Header, fn func(name, value string, hasVal bool) bool) {
	for _, line := range h.Values("Cache-Control") {
		n := len(line)
		i := 0
		for i < n {
			// Skip leading OWS and commas.
			for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
				i++
			}
			if i >= n {
				break
			}
			start := i
			inQuote := false
			for i < n {
				c := line[i]
				if inQuote {
					if c == '\\' && i+1 < n {
						i += 2
						continue
					}
					if c == '"' {
						inQuote = false
					}
					i++
					continue
				}
				if c == '"' {
					inQuote = true
					i++
					continue
				}
				if c == ',' {
					break
				}
				i++
			}
			part := trimOWS(line[start:i])
			if i < n && line[i] == ',' {
				i++
			}
			if part == "" {
				continue
			}
			name, val, hasVal := strings.Cut(part, "=")
			name = trimOWS(name)
			if name == "" {
				continue
			}
			if hasVal {
				val = unquoteHeaderValue(val)
			}
			if !fn(name, val, hasVal) {
				return
			}
		}
	}
}

// ParseCacheDirectives parses all Cache-Control header lines and the Expires
// header in h according to RFC 9111.
func ParseCacheDirectives(h http.Header) CacheDirectives {
	var d CacheDirectives
	if h == nil {
		return d
	}
	forEachCacheControlDirective(h, func(name, val string, hasVal bool) bool {
		switch strings.ToLower(name) {
		case "no-store":
			d.NoStore = true
		case "no-cache":
			d.NoCache = true
		case "private":
			d.Private = true
		case "public":
			d.Public = true
		case "must-revalidate":
			d.MustRevalidate = true
		case "proxy-revalidate":
			d.ProxyRevalidate = true
		case "no-transform":
			d.NoTransform = true
		case "s-maxage":
			if hasVal {
				if sec, ok := parseDeltaSeconds(val); ok {
					if !d.HasSMaxAge || sec < d.SMaxAge {
						d.HasSMaxAge = true
						d.SMaxAge = sec
					}
				}
			}
		case "max-age":
			if hasVal {
				if sec, ok := parseDeltaSeconds(val); ok {
					if !d.HasMaxAge || sec < d.MaxAge {
						d.HasMaxAge = true
						d.MaxAge = sec
					}
				}
			}
		case "stale-while-revalidate":
			if hasVal {
				if sec, ok := parseDeltaSeconds(val); ok {
					d.HasStaleWhileReval = true
					d.StaleWhileRevalidate = sec
				}
			}
		case "stale-if-error":
			if hasVal {
				if sec, ok := parseDeltaSeconds(val); ok {
					d.HasStaleIfError = true
					d.StaleIfError = sec
				}
			}
		}
		return true
	})

	if exp := strings.TrimSpace(h.Get("Expires")); exp != "" {
		d.HasExpires = true
		if t, err := http.ParseTime(exp); err == nil {
			d.Expires = t
		} else {
			// RFC 9111 section 5.3: invalid Expires (e.g. "0" or "-1") represents
			// a time in the past (already expired).
			d.Expires = time.Unix(0, 0)
		}
	}
	return d
}

// computeDurations computes freshness and stale windows from h and now without
// rejecting no-store/private (used by Put when callers omit explicit FreshUntil).
func (c *Cache) computeDurations(h http.Header, now time.Time) (freshUntil, staleUntil, errorStaleUntil time.Time, mustRevalidate bool) {
	d := ParseCacheDirectives(h)
	mustRevalidate = d.MustRevalidate || d.ProxyRevalidate

	ttl := c.ttl
	if c.respectOrigin {
		switch {
		case d.NoCache:
			ttl = 0
			mustRevalidate = true
		case d.HasSMaxAge:
			ttl = d.SMaxAge
		case d.HasMaxAge:
			ttl = d.MaxAge
		case d.HasExpires:
			base := now
			if dateStr := strings.TrimSpace(h.Get("Date")); dateStr != "" {
				if dt, err := http.ParseTime(dateStr); err == nil {
					base = dt
				}
			}
			ttl = d.Expires.Sub(base)
			if ttl < 0 {
				ttl = 0
			}
		}
	}
	if ttl < 0 {
		ttl = 0
	}
	if c.maxTTL > 0 && ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	freshUntil = now.Add(ttl)

	if !mustRevalidate {
		swr := c.swr
		if c.respectOrigin && d.HasStaleWhileReval {
			swr = d.StaleWhileRevalidate
			if c.maxTTL > 0 && swr > c.maxTTL {
				swr = c.maxTTL
			}
		}
		if swr > 0 {
			staleUntil = freshUntil.Add(swr)
		}

		sie := c.sie
		if c.respectOrigin && d.HasStaleIfError {
			sie = d.StaleIfError
			if c.maxTTL > 0 && sie > c.maxTTL {
				sie = c.maxTTL
			}
		}
		if sie > 0 {
			errorStaleUntil = freshUntil.Add(sie)
		}
	} else if c.respectOrigin && d.HasStaleIfError && d.StaleIfError > 0 {
		// RFC 5861 section 4: explicit stale-if-error directive applies on error.
		sie := d.StaleIfError
		if c.maxTTL > 0 && sie > c.maxTTL {
			sie = c.maxTTL
		}
		errorStaleUntil = freshUntil.Add(sie)
	}
	return freshUntil, staleUntil, errorStaleUntil, mustRevalidate
}

// ComputeLifetimes evaluates RFC 9111 Cache-Control & Expires headers on h
// combined with this cache's configuration and returns the computed freshness
// and stale windows plus whether the response may be cached.
func (c *Cache) ComputeLifetimes(h http.Header, now time.Time) (freshUntil, staleUntil, errorStaleUntil time.Time, mustRevalidate, cacheable bool) {
	d := ParseCacheDirectives(h)
	if d.NoStore || d.Private {
		return time.Time{}, time.Time{}, time.Time{}, false, false
	}
	if h != nil && len(h.Values("Set-Cookie")) > 0 {
		return time.Time{}, time.Time{}, time.Time{}, false, false
	}
	hasValidator := h != nil && (strings.TrimSpace(h.Get("ETag")) != "" || strings.TrimSpace(h.Get("Last-Modified")) != "")
	if d.NoCache && (!c.respectOrigin || !hasValidator) {
		return time.Time{}, time.Time{}, time.Time{}, false, false
	}

	freshUntil, staleUntil, errorStaleUntil, mustRevalidate = c.computeDurations(h, now)
	if !freshUntil.After(now) && !hasValidator && staleUntil.IsZero() && errorStaleUntil.IsZero() {
		return freshUntil, staleUntil, errorStaleUntil, mustRevalidate, false
	}
	return freshUntil, staleUntil, errorStaleUntil, mustRevalidate, true
}

// BuildEntry constructs an RFC 9111 CacheEntry from a response status, headers,
// and body at time now. Returns (nil, false) when the response is not cacheable.
func (c *Cache) BuildEntry(statusCode int, h http.Header, body []byte, now time.Time) (*CacheEntry, bool) {
	if statusCode != http.StatusOK {
		return nil, false
	}
	fresh, stale, errStale, mustReval, ok := c.ComputeLifetimes(h, now)
	if !ok {
		return nil, false
	}
	hdrs := cacheHeaders(h)
	entry := &CacheEntry{
		StatusCode:      statusCode,
		Headers:         hdrs,
		Body:            body,
		ETag:            strings.TrimSpace(hdrs.Get("ETag")),
		LastModified:    strings.TrimSpace(hdrs.Get("Last-Modified")),
		CreatedAt:       now,
		FreshUntil:      fresh,
		ExpiresAt:       fresh,
		StaleUntil:      stale,
		ErrorStaleUntil: errStale,
		MustRevalidate:  mustReval,
	}
	return entry, true
}

// conditionalRequestHeaders make a request partial or conditional. Its
// answer (206, 304, 412, or a full 200 the client may not expect) is not the
// plain response the cache key stands for, so such a request bypasses the
// cache in both directions.
var conditionalRequestHeaders = []string{
	"Range", "If-Range", "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since",
}

// hasCacheControlDirective reports whether any Cache-Control header line in h
// contains one of targets (case-insensitive directive name, quote-aware,
// ignoring optional "=value" arguments).
func hasCacheControlDirective(h http.Header, targets ...string) bool {
	if h == nil {
		return false
	}
	found := false
	forEachCacheControlDirective(h, func(name, _ string, _ bool) bool {
		for _, t := range targets {
			if strings.EqualFold(name, t) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// responseContentEncodingFor classifies a response's Content-Encoding headers
// against allowedAlgs plus "identity". Stacked or unsupported encodings return
// ok == false so they never poison incompatible clients.
func responseContentEncodingFor(h http.Header, allowedAlgs []string) (enc string, ok bool) {
	enc = "identity"
	seen := false
	for _, v := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if seen {
				// Multiple / stacked encodings cannot be safely keyed.
				return "", false
			}
			seen = true
			if strings.EqualFold(tok, "identity") {
				enc = "identity"
				continue
			}
			matched := false
			for _, alg := range allowedAlgs {
				if strings.EqualFold(tok, alg) {
					enc = strings.ToLower(alg)
					matched = true
					break
				}
			}
			if !matched {
				return "", false
			}
		}
	}
	return enc, true
}

// responseContentEncoding classifies a response's Content-Encoding headers into
// the two classes CacheKey distinguishes ("identity" or "gzip").
func responseContentEncoding(h http.Header) (enc string, ok bool) {
	return responseContentEncodingFor(h, []string{"gzip"})
}

// hasPragmaNoCache reports whether any Pragma header line contains the
// "no-cache" directive (case-insensitive, comma-separated tokens).
func hasPragmaNoCache(vals []string) bool {
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			tok = trimOWS(tok)
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				tok = trimOWS(tok[:eq])
			}
			if strings.EqualFold(tok, "no-cache") {
				return true
			}
		}
	}
	return false
}

// ShouldSkipCache checks if the request should bypass the cache.
// Skips caching for authenticated requests, cache-busting headers and
// range / conditional requests.
func ShouldSkipCache(r *http.Request) bool {
	// Never cache authenticated requests (check all header lines so an empty
	// first header cannot hide a subsequent Authorization/Cookie line).
	if len(r.Header.Values("Authorization")) > 0 {
		return true
	}
	if len(r.Header.Values("Cookie")) > 0 {
		return true
	}
	for _, h := range conditionalRequestHeaders {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	if hasCacheControlDirective(r.Header, "no-cache", "no-store") {
		return true
	}
	return hasPragmaNoCache(r.Header.Values("Pragma"))
}

// varyBeyondAcceptEncoding reports whether h carries any Vary token other than
// Accept-Encoding (case-insensitive).
func varyBeyondAcceptEncoding(h http.Header) bool {
	for _, v := range h.Values("Vary") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.EqualFold(tok, "accept-encoding") {
				continue
			}
			return true
		}
	}
	return false
}

// ShouldSkipCacheResponse checks if the response should not be cached under the
// default identity/gzip keying rules.
func ShouldSkipCacheResponse(h http.Header) bool {
	if hasCacheControlDirective(h, "no-cache", "no-store", "private") {
		return true
	}
	// Don't cache responses with Set-Cookie
	if len(h.Values("Set-Cookie")) > 0 {
		return true
	}
	// Refuse responses with Content-Encoding values outside CacheKey's
	// "identity"/"gzip" split (e.g. br, zstd, deflate, stacked encodings).
	if _, ok := responseContentEncoding(h); !ok {
		return true
	}
	return varyBeyondAcceptEncoding(h)
}

// ShouldSkipCacheResponseFor checks if a response should not be cached when
// cache keys support supportedAlgs (e.g. ["zstd", "br", "gzip"]) and optional
// origin Cache-Control no-cache revalidation when validators are present.
func ShouldSkipCacheResponseFor(h http.Header, supportedAlgs []string, respectOriginHeaders bool) bool {
	if len(supportedAlgs) == 0 {
		supportedAlgs = []string{"gzip"}
	}
	d := ParseCacheDirectives(h)
	if d.NoStore || d.Private {
		return true
	}
	if d.NoCache {
		hasValidator := strings.TrimSpace(h.Get("ETag")) != "" || strings.TrimSpace(h.Get("Last-Modified")) != ""
		if !respectOriginHeaders || !hasValidator {
			return true
		}
	}
	if len(h.Values("Set-Cookie")) > 0 {
		return true
	}
	if _, ok := responseContentEncodingFor(h, supportedAlgs); !ok {
		return true
	}
	return varyBeyondAcceptEncoding(h)
}

// IsCacheable reports whether a response with statusCode and headers h is
// eligible to be stored in the cache under default rules.
func IsCacheable(statusCode int, h http.Header) bool {
	return statusCode == http.StatusOK && !ShouldSkipCacheResponse(h)
}

// sensitiveCacheHeaders are headers that should never be stored in cache.
var sensitiveCacheHeaders = []string{
	"Set-Cookie", "Authorization", "WWW-Authenticate",
	"Proxy-Authenticate", "Proxy-Authorization",
}

// ExposeXCacheHeader controls whether X-Cache: HIT/MISS is emitted to
// clients. Default false: the header leaks cache state and lets an
// attacker enumerate what other users fetched via timing-free observation.
// Operators who need it for debugging can set it true.
var ExposeXCacheHeader = false

// ServeCached writes a cached response to the ResponseWriter.
func ServeCached(w http.ResponseWriter, entry *CacheEntry) {
	for k, vv := range entry.Headers {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	if ExposeXCacheHeader {
		w.Header().Set("X-Cache", "HIT")
	}
	w.WriteHeader(entry.StatusCode)
	w.Write(entry.Body)
}

// Close shuts down the cleanup goroutine and cancels background refresh work.
func (c *Cache) Close() {
	c.stopOnce.Do(func() {
		c.closed.Store(true)
		if c.bgCancel != nil {
			c.bgCancel()
		}
		close(c.stopCh)
	})
}

// Stop shuts down the cleanup goroutine and cancels background refresh work.
func (c *Cache) Stop() {
	c.Close()
}

// Len returns the number of cached entries currently held in memory.
func (c *Cache) Len() int {
	total := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		total += len(s.entries)
		s.mu.RUnlock()
	}
	return total
}

func (s *cacheShard) pushFrontLocked(n *cacheNode) {
	n.prev = nil
	n.next = s.head
	if s.head != nil {
		s.head.prev = n
	} else {
		s.tail = n
	}
	s.head = n
	s.syncTailSeqLocked()
}

func (s *cacheShard) unlinkLocked(n *cacheNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		s.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		s.tail = n.prev
	}
	n.prev = nil
	n.next = nil
	s.syncTailSeqLocked()
}

func (s *cacheShard) moveToFrontLocked(n *cacheNode) {
	if s.head == n {
		s.syncTailSeqLocked()
		return
	}
	s.unlinkLocked(n)
	s.pushFrontLocked(n)
}

func (c *Cache) removeFromShardLocked(s *cacheShard, n *cacheNode) {
	s.unlinkLocked(n)
	delete(s.entries, n.key)
	s.curSize -= n.size
	c.totalSize.Add(-n.size)
}

func (c *Cache) cleanupLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.evictExpired()
		}
	}
}

func (c *Cache) evictExpired() {
	now := time.Now()
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for n := s.tail; n != nil; {
			prev := n.prev
			if c.classifyEntry(n.entry, now) == CacheMiss {
				c.removeFromShardLocked(s, n)
			}
			n = prev
		}
		s.mu.Unlock()
	}
	if c.disk != nil {
		c.disk.EvictExpired(now)
	}
}

// cacheableResponse reports whether a backend response may be stored under
// cacheKey: a 200 (never a 206 / 304 / error), not marked uncacheable,
// encoding-compatible with cacheKey, not a stream, and not announced larger
// than limit.
func cacheableResponse(resp *http.Response, cacheKey string, limit int64) bool {
	if resp.StatusCode != http.StatusOK || ShouldSkipCacheResponse(resp.Header) {
		return false
	}
	// Never store a gzip-encoded response under an "identity" cache key:
	// future identity-only clients would receive gzipped bytes they cannot decode.
	if ce, ok := responseContentEncoding(resp.Header); !ok || (ce == "gzip" && !strings.HasSuffix(cacheKey, "|gzip")) {
		return false
	}
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream") {
		return false
	}
	return resp.ContentLength <= limit
}

// cacheableResponseFor generalizes cacheableResponse to multi-algorithm cache
// keys (zstd, br, gzip, identity) and RFC 9111 no-cache revalidation.
func cacheableResponseFor(resp *http.Response, cacheKey string, limit int64, supportedAlgs []string, respectOriginHeaders bool) bool {
	if resp.StatusCode != http.StatusOK || ShouldSkipCacheResponseFor(resp.Header, supportedAlgs, respectOriginHeaders) {
		return false
	}
	if len(supportedAlgs) == 0 {
		supportedAlgs = []string{"gzip"}
	}
	if ce, ok := responseContentEncodingFor(resp.Header, supportedAlgs); !ok || (ce != "identity" && !strings.HasSuffix(cacheKey, "|"+ce)) {
		return false
	}
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream") {
		return false
	}
	return resp.ContentLength <= limit
}

// cacheHeaders is the copy of a backend response's headers (hop-by-hop
// headers already removed, response header rules applied) that a cache
// entry keeps, minus credentials and cookies.
func cacheHeaders(h http.Header) http.Header {
	headers := h.Clone()
	for _, name := range sensitiveCacheHeaders {
		headers.Del(name)
	}
	return headers
}

// cacheWriter tees a response body into memory so it can be stored once it
// has been relayed in full. It buffers only after ModifyResponse marked the
// response cacheable (capture), and gives up — the response is then not
// stored — past limit bytes.
type cacheWriter struct {
	http.ResponseWriter
	limit    int64
	capture  bool
	status   int // final status written, 0 until then
	body     bytes.Buffer
	overflow bool
}

func newCacheWriter(w http.ResponseWriter, limit int64) *cacheWriter {
	return &cacheWriter{ResponseWriter: w, limit: limit}
}

func (w *cacheWriter) WriteHeader(code int) {
	if code >= 200 && w.status == 0 { // 1xx informational responses are not the response
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *cacheWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.capture && !w.overflow {
		if int64(w.body.Len())+int64(len(b)) > w.limit {
			w.overflow = true
			w.body = bytes.Buffer{}
		} else {
			w.body.Write(b)
		}
	}
	return w.ResponseWriter.Write(b)
}

// Flush keeps streaming responses streaming through the cache writer.
func (w *cacheWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the writers below.
func (w *cacheWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// complete reports whether the captured response may be stored: a 200 that
// was buffered whole. (The caller also checks the backend body hit EOF.)
func (w *cacheWriter) complete() bool {
	return w.capture && w.status == http.StatusOK && !w.overflow
}
