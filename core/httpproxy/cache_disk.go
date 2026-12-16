package httpproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	diskCacheMagic      = "NVLC01\x00\x00"
	diskCacheHeaderSize = 8 + 4 + 8 // magic (8) + metaLen (4) + bodyLen (8)
	diskCacheFooterSize = sha256.Size
	diskCacheMaxMetaLen = 1 << 20 // 1 MiB cap on serialized metadata
)

var (
	errDiskCorrupt  = errors.New("httpproxy: corrupt disk cache entry")
	errDiskBadPath  = errors.New("httpproxy: invalid disk cache directory")
	errDiskTooLarge = errors.New("httpproxy: disk cache entry exceeds limit")
)

type diskEntryMeta struct {
	Key             string            `json:"k"`
	StatusCode      int               `json:"s"`
	Headers         http.Header       `json:"h,omitempty"`
	ETag            string            `json:"e,omitempty"`
	LastModified    string            `json:"lm,omitempty"`
	CreatedAt       int64             `json:"c"`
	FreshUntil      int64             `json:"f"`
	StaleUntil      int64             `json:"swr,omitempty"`
	ErrorStaleUntil int64             `json:"sie,omitempty"`
	MustRevalidate  bool              `json:"mr,omitempty"`
	Precompressed   map[string][]byte `json:"pc,omitempty"`
}

type diskNode struct {
	key             string
	path            string
	size            int64
	freshUntil      int64
	staleUntil      int64
	errorStaleUntil int64
	hasValidator    bool
	prev, next      *diskNode
}

// diskCache implements the optional content-addressed on-disk tier for Cache.
type diskCache struct {
	dir          string
	maxSize      int64
	maxEntrySize int64
	maxTTL       time.Duration

	mu       sync.Mutex
	entries  map[string]*diskNode
	head     *diskNode // MRU
	tail     *diskNode // LRU
	curSize  int64
	purgeGen atomic.Uint64
}

func validateDiskDir(dir string) (string, error) {
	if dir == "" || strings.ContainsRune(dir, 0) {
		return "", fmt.Errorf("%w: empty or contains NUL", errDiskBadPath)
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("%w: must be an absolute path", errDiskBadPath)
	}
	for _, seg := range strings.Split(strings.ReplaceAll(dir, "\\", "/"), "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: contains '..' segment", errDiskBadPath)
		}
	}
	return filepath.Clean(dir), nil
}

func newDiskCache(dir string, maxDiskSize, maxEntrySize int64, maxTTL time.Duration) (*diskCache, error) {
	cleanDir, err := validateDiskDir(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("httpproxy: create cache dir %q: %w", cleanDir, err)
	}
	if maxTTL <= 0 {
		maxTTL = 24 * time.Hour
	}
	d := &diskCache{
		dir:          cleanDir,
		maxSize:      maxDiskSize,
		maxEntrySize: maxEntrySize,
		maxTTL:       maxTTL,
		entries:      make(map[string]*diskNode),
	}
	d.scan()
	return d, nil
}

func diskPathForKey(dir, key string) string {
	sum := sha256.Sum256([]byte(key))
	hexSum := hex.EncodeToString(sum[:])
	return filepath.Join(dir, hexSum[0:2], hexSum[2:4], hexSum+".nvc")
}

func unixNanoOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func timeFromUnixNano(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func encodeDiskEntry(key string, e *CacheEntry) ([]byte, error) {
	meta := diskEntryMeta{
		Key:             key,
		StatusCode:      e.StatusCode,
		Headers:         e.Headers,
		ETag:            e.ETag,
		LastModified:    e.LastModified,
		CreatedAt:       unixNanoOrZero(e.CreatedAt),
		FreshUntil:      unixNanoOrZero(e.FreshUntil),
		StaleUntil:      unixNanoOrZero(e.StaleUntil),
		ErrorStaleUntil: unixNanoOrZero(e.ErrorStaleUntil),
		MustRevalidate:  e.MustRevalidate,
		Precompressed:   e.Precompressed,
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	if len(metaBytes) > diskCacheMaxMetaLen {
		return nil, errDiskTooLarge
	}

	totalLen := diskCacheHeaderSize + len(metaBytes) + len(e.Body) + diskCacheFooterSize
	buf := make([]byte, totalLen)
	copy(buf[0:8], diskCacheMagic)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(metaBytes)))
	binary.BigEndian.PutUint64(buf[12:20], uint64(len(e.Body)))
	copy(buf[20:20+len(metaBytes)], metaBytes)
	bodyStart := 20 + len(metaBytes)
	copy(buf[bodyStart:bodyStart+len(e.Body)], e.Body)

	sum := sha256.Sum256(buf[:totalLen-diskCacheFooterSize])
	copy(buf[totalLen-diskCacheFooterSize:], sum[:])
	return buf, nil
}

func decodeDiskFile(data []byte, maxBodyBytes int64) (string, *CacheEntry, error) {
	if len(data) < diskCacheHeaderSize+diskCacheFooterSize {
		return "", nil, errDiskCorrupt
	}
	if !bytes.Equal(data[0:8], []byte(diskCacheMagic)) {
		return "", nil, errDiskCorrupt
	}
	metaLen := uint64(binary.BigEndian.Uint32(data[8:12]))
	bodyLen := binary.BigEndian.Uint64(data[12:20])
	if metaLen == 0 || metaLen > diskCacheMaxMetaLen {
		return "", nil, errDiskCorrupt
	}
	if maxBodyBytes > 0 && bodyLen > uint64(maxBodyBytes) {
		return "", nil, errDiskCorrupt
	}
	payloadEnd := uint64(diskCacheHeaderSize) + metaLen + bodyLen
	if payloadEnd < uint64(diskCacheHeaderSize) || payloadEnd+uint64(diskCacheFooterSize) != uint64(len(data)) {
		return "", nil, errDiskCorrupt
	}

	wantSum := sha256.Sum256(data[:payloadEnd])
	if !bytes.Equal(wantSum[:], data[payloadEnd:]) {
		return "", nil, errDiskCorrupt
	}

	var meta diskEntryMeta
	if err := json.Unmarshal(data[diskCacheHeaderSize:diskCacheHeaderSize+metaLen], &meta); err != nil {
		return "", nil, errDiskCorrupt
	}
	if meta.Key == "" || len(meta.Key) > maxCacheKeyLen {
		return "", nil, errDiskCorrupt
	}

	body := make([]byte, bodyLen)
	copy(body, data[diskCacheHeaderSize+metaLen:payloadEnd])

	freshUntil := timeFromUnixNano(meta.FreshUntil)
	entry := &CacheEntry{
		StatusCode:      meta.StatusCode,
		Headers:         meta.Headers,
		Body:            body,
		ETag:            meta.ETag,
		LastModified:    meta.LastModified,
		CreatedAt:       timeFromUnixNano(meta.CreatedAt),
		FreshUntil:      freshUntil,
		ExpiresAt:       freshUntil,
		StaleUntil:      timeFromUnixNano(meta.StaleUntil),
		ErrorStaleUntil: timeFromUnixNano(meta.ErrorStaleUntil),
		MustRevalidate:  meta.MustRevalidate,
		Precompressed:   meta.Precompressed,
	}
	entry.Size = entrySize(meta.Key, entry)
	return meta.Key, entry, nil
}

func (d *diskCache) readFile(path string) (string, *CacheEntry, int64, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return "", nil, 0, err
	}
	if !linfo.Mode().IsRegular() {
		return "", nil, 0, errDiskCorrupt
	}
	maxFile := d.maxEntrySize + diskCacheHeaderSize + diskCacheMaxMetaLen + diskCacheFooterSize
	if d.maxEntrySize > 0 && linfo.Size() > maxFile {
		return "", nil, 0, errDiskCorrupt
	}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", nil, 0, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(linfo, fi) {
		return "", nil, 0, errDiskCorrupt
	}
	if d.maxEntrySize > 0 && fi.Size() > maxFile {
		return "", nil, 0, errDiskCorrupt
	}
	var data []byte
	if d.maxEntrySize > 0 {
		data, err = io.ReadAll(io.LimitReader(f, maxFile+1))
		if err == nil && int64(len(data)) > maxFile {
			return "", nil, 0, errDiskCorrupt
		}
	} else {
		data, err = io.ReadAll(f)
	}
	if err != nil {
		return "", nil, 0, err
	}
	key, entry, err := decodeDiskFile(data, d.maxEntrySize)
	if err != nil {
		return "", nil, 0, err
	}
	return key, entry, int64(len(data)), nil
}

func (d *diskCache) retainable(freshUntil, staleUntil, errorStaleUntil int64, hasValidator bool, now time.Time) bool {
	nowNS := now.UnixNano()
	if freshUntil > nowNS {
		return true
	}
	if staleUntil > nowNS {
		return true
	}
	if errorStaleUntil > nowNS {
		return true
	}
	if hasValidator {
		revalEnd := freshUntil + d.maxTTL.Nanoseconds()
		if revalEnd > nowNS {
			return true
		}
	}
	return false
}

func (d *diskCache) scan() {
	type scanned struct {
		node    *diskNode
		modTime time.Time
	}
	var found []scanned
	now := time.Now()

	_ = filepath.WalkDir(d.dir, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		base := entry.Name()
		if strings.HasPrefix(base, ".tmp-") {
			_ = os.Remove(p)
			return nil
		}
		if !strings.HasSuffix(base, ".nvc") {
			return nil
		}
		key, ce, fileSize, rerr := d.readFile(p)
		if rerr != nil {
			_ = os.Remove(p)
			return nil
		}
		// Verify path matches content-addressed location for meta.Key.
		if filepath.Clean(p) != filepath.Clean(diskPathForKey(d.dir, key)) {
			_ = os.Remove(p)
			return nil
		}
		freshNS := unixNanoOrZero(ce.FreshUntil)
		staleNS := unixNanoOrZero(ce.StaleUntil)
		errNS := unixNanoOrZero(ce.ErrorStaleUntil)
		hasVal := ce.HasValidator()
		if !d.retainable(freshNS, staleNS, errNS, hasVal, now) {
			_ = os.Remove(p)
			return nil
		}
		modTime := ce.CreatedAt
		if fi, serr := entry.Info(); serr == nil {
			modTime = fi.ModTime()
		}
		found = append(found, scanned{
			node: &diskNode{
				key:             key,
				path:            p,
				size:            fileSize,
				freshUntil:      freshNS,
				staleUntil:      staleNS,
				errorStaleUntil: errNS,
				hasValidator:    hasVal,
			},
			modTime: modTime,
		})
		return nil
	})

	// Insert oldest first so newest ends up at head (MRU) and oldest at tail (LRU).
	sort.Slice(found, func(i, j int) bool {
		return found[i].modTime.Before(found[j].modTime)
	})

	d.mu.Lock()
	defer d.mu.Unlock()
	for _, sc := range found {
		if old, ok := d.entries[sc.node.key]; ok {
			d.removeLocked(old)
		}
		d.entries[sc.node.key] = sc.node
		d.pushFrontLocked(sc.node)
		d.curSize += sc.node.size
	}
	for d.maxSize > 0 && d.curSize > d.maxSize && d.tail != nil {
		victim := d.tail
		d.removeLocked(victim)
		_ = os.Remove(victim.path)
	}
}

func (d *diskCache) Put(key string, entry *CacheEntry) error {
	payload, err := encodeDiskEntry(key, entry)
	if err != nil {
		return err
	}
	fileSize := int64(len(payload))
	if d.maxSize > 0 && fileSize > d.maxSize {
		return errDiskTooLarge
	}

	finalPath := diskPathForKey(d.dir, key)
	subdir := filepath.Dir(finalPath)
	if err := os.MkdirAll(subdir, 0o700); err != nil {
		return err
	}

	startGen := d.purgeGen.Load()
	tmp, err := os.CreateTemp(subdir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, werr := tmp.Write(payload); werr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return werr
	}
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(tmpName)
		return cerr
	}

	var evictPaths []string

	d.mu.Lock()
	if d.purgeGen.Load() != startGen {
		d.mu.Unlock()
		_ = os.Remove(tmpName)
		return nil
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		d.mu.Unlock()
		_ = os.Remove(tmpName)
		return err
	}
	if old, ok := d.entries[key]; ok {
		d.removeLocked(old)
	}
	node := &diskNode{
		key:             key,
		path:            finalPath,
		size:            fileSize,
		freshUntil:      unixNanoOrZero(entry.FreshUntil),
		staleUntil:      unixNanoOrZero(entry.StaleUntil),
		errorStaleUntil: unixNanoOrZero(entry.ErrorStaleUntil),
		hasValidator:    entry.HasValidator(),
	}
	d.entries[key] = node
	d.pushFrontLocked(node)
	d.curSize += fileSize

	for d.maxSize > 0 && d.curSize > d.maxSize && d.tail != nil {
		victim := d.tail
		if victim == node {
			break
		}
		d.removeLocked(victim)
		evictPaths = append(evictPaths, victim.path)
	}
	d.mu.Unlock()

	for _, p := range evictPaths {
		_ = os.Remove(p)
	}
	return nil
}

func (d *diskCache) Get(key string) (*CacheEntry, bool) {
	d.mu.Lock()
	node, ok := d.entries[key]
	if !ok {
		d.mu.Unlock()
		return nil, false
	}
	path := node.path
	d.moveToFrontLocked(node)
	d.mu.Unlock()

	gotKey, entry, _, err := d.readFile(path)
	if err != nil || gotKey != key {
		// Corrupt or missing on disk: evict from index and unlink cleanly.
		d.mu.Lock()
		if cur, exists := d.entries[key]; exists && cur == node {
			d.removeLocked(cur)
		}
		d.mu.Unlock()
		_ = os.Remove(path)
		return nil, false
	}
	return entry, true
}

func (d *diskCache) Delete(key string) {
	d.mu.Lock()
	node, ok := d.entries[key]
	if !ok {
		d.mu.Unlock()
		return
	}
	path := node.path
	d.removeLocked(node)
	d.mu.Unlock()
	_ = os.Remove(path)
}

func (d *diskCache) Purge(prefix string, counted map[string]struct{}) int {
	var paths []string
	extra := 0

	d.mu.Lock()
	d.purgeGen.Add(1)
	for n := d.tail; n != nil; {
		prev := n.prev
		if keyMatchesPrefix(n.key, prefix) {
			d.removeLocked(n)
			paths = append(paths, n.path)
			if _, seen := counted[n.key]; !seen {
				extra++
			}
		}
		n = prev
	}
	d.mu.Unlock()

	for _, p := range paths {
		_ = os.Remove(p)
	}
	return extra
}

func (d *diskCache) PurgeAll(counted map[string]struct{}) int {
	var paths []string
	extra := 0

	d.mu.Lock()
	d.purgeGen.Add(1)
	paths = make([]string, 0, len(d.entries))
	for k, n := range d.entries {
		paths = append(paths, n.path)
		if _, seen := counted[k]; !seen {
			extra++
		}
	}
	d.entries = make(map[string]*diskNode)
	d.head = nil
	d.tail = nil
	d.curSize = 0
	d.mu.Unlock()

	for _, p := range paths {
		_ = os.Remove(p)
	}
	return extra
}

func (d *diskCache) EvictExpired(now time.Time) {
	var paths []string

	d.mu.Lock()
	for n := d.tail; n != nil; {
		prev := n.prev
		if !d.retainable(n.freshUntil, n.staleUntil, n.errorStaleUntil, n.hasValidator, now) {
			d.removeLocked(n)
			paths = append(paths, n.path)
		}
		n = prev
	}
	d.mu.Unlock()

	for _, p := range paths {
		_ = os.Remove(p)
	}
}

func (d *diskCache) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.entries)
}

func (d *diskCache) CurSize() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.curSize
}

func (d *diskCache) pushFrontLocked(n *diskNode) {
	n.prev = nil
	n.next = d.head
	if d.head != nil {
		d.head.prev = n
	} else {
		d.tail = n
	}
	d.head = n
}

func (d *diskCache) unlinkLocked(n *diskNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		d.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		d.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (d *diskCache) moveToFrontLocked(n *diskNode) {
	if d.head == n {
		return
	}
	d.unlinkLocked(n)
	d.pushFrontLocked(n)
}

func (d *diskCache) removeLocked(n *diskNode) {
	d.unlinkLocked(n)
	delete(d.entries, n.key)
	d.curSize -= n.size
}
