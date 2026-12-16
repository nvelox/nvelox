package sticky

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// tokenKey holds the HMAC-SHA256 key used by ServerToToken so external clients
// cannot reverse backend IP:port addresses from sticky cookie values via
// offline dictionary hashing. Initialized to 32 cryptographically random bytes
// per process; may be overridden via SetTokenKey for multi-node clusters/tests.
var tokenKey atomic.Pointer[[]byte]

func init() {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("sticky: crypto/rand failed: " + err.Error())
	}
	tokenKey.Store(&k)
}

// SetTokenKey overrides the HMAC-SHA256 key used by ServerToToken.
// An empty key is ignored.
func SetTokenKey(key []byte) {
	if len(key) == 0 {
		return
	}
	cp := append([]byte(nil), key...)
	tokenKey.Store(&cp)
}

// Store maps session keys to backend servers with TTL-based expiry.
type Store struct {
	mu       sync.RWMutex
	sessions map[string]*session
	head     *session // oldest entry in intrusive LRU/FIFO list (protected by mu write lock)
	tail     *session // newest entry in intrusive LRU/FIFO list (protected by mu write lock)
	ttl      time.Duration
	epoch    time.Time
	stopCh   chan struct{}
	stopOnce sync.Once
}

type session struct {
	key        string
	server     string       // immutable after creation so Get can return it outside RLock
	lastSeen   atomic.Int64 // monotonic nanoseconds since Store.epoch
	insertedAt int64        // monotonic nanoseconds when placed at tail (mu write lock)
	prev       *session
	next       *session
}

// NewStore creates a sticky session store with the given TTL.
func NewStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = 1 * time.Hour
	}
	s := &Store{
		sessions: make(map[string]*session),
		ttl:      ttl,
		epoch:    time.Now(),
		stopCh:   make(chan struct{}),
	}
	go s.cleanupLoop()
	return s
}

func (s *Store) nowNano() int64 {
	if s.epoch.IsZero() {
		return time.Now().UnixNano()
	}
	return time.Since(s.epoch).Nanoseconds()
}

// pushBackLocked appends sess to the tail of the list. Caller holds s.mu write lock.
func (s *Store) pushBackLocked(sess *session) {
	sess.prev = s.tail
	sess.next = nil
	if s.tail != nil {
		s.tail.next = sess
	} else {
		s.head = sess
	}
	s.tail = sess
}

// unlinkLocked removes sess from the list. Caller holds s.mu write lock.
func (s *Store) unlinkLocked(sess *session) {
	if sess.prev != nil {
		sess.prev.next = sess.next
	} else if s.head == sess {
		s.head = sess.next
	}
	if sess.next != nil {
		sess.next.prev = sess.prev
	} else if s.tail == sess {
		s.tail = sess.prev
	}
	sess.prev = nil
	sess.next = nil
}

// Get returns the sticky server for the given key, or empty string if not found/expired.
// On hits, Get acquires only RLock and refreshes lastSeen atomically without taking
// a write lock.
func (s *Store) Get(key string) string {
	s.mu.RLock()
	sess, ok := s.sessions[key]
	s.mu.RUnlock()
	if !ok {
		return ""
	}
	now := s.nowNano()
	if now-sess.lastSeen.Load() > s.ttl.Nanoseconds() {
		s.mu.Lock()
		if cur, exists := s.sessions[key]; exists && cur == sess && now-cur.lastSeen.Load() > s.ttl.Nanoseconds() {
			s.unlinkLocked(cur)
			delete(s.sessions, key)
		}
		s.mu.Unlock()
		return ""
	}
	sess.lastSeen.Store(now)
	return sess.server
}

// MaxSessions is the cap on concurrent sticky sessions. When reached, the
// oldest 10% are evicted in O(1) amortized time per entry.
const MaxSessions = 100000

// Set stores a sticky mapping. Evicts oldest entries if over MaxSessions.
func (s *Store) Set(key, server string) {
	now := s.nowNano()
	s.mu.Lock()
	if existing, ok := s.sessions[key]; ok {
		if existing.server == server {
			existing.lastSeen.Store(now)
			existing.insertedAt = now
			if existing != s.tail {
				s.unlinkLocked(existing)
				s.pushBackLocked(existing)
			}
			s.mu.Unlock()
			return
		}
		// Allocate a new session when server changes so concurrent Get readers
		// never race reading existing.server outside RLock.
		s.unlinkLocked(existing)
		delete(s.sessions, key)
	}
	if len(s.sessions) >= MaxSessions {
		s.evictOldestLocked(MaxSessions / 10)
	}
	sess := &session{
		key:        key,
		server:     server,
		insertedAt: now,
	}
	sess.lastSeen.Store(now)
	s.sessions[key] = sess
	s.pushBackLocked(sess)
	s.mu.Unlock()
}

// evictOldestLocked removes up to n oldest entries in O(1) amortized time per
// victim using the intrusive list with second-chance promotion for entries
// refreshed via Get since insertion. Must be called with s.mu held for write.
func (s *Store) evictOldestLocked(n int) {
	if n <= 0 || len(s.sessions) == 0 {
		return
	}
	now := s.nowNano()
	ttlNano := s.ttl.Nanoseconds()
	evicted := 0
	// Bound promotions to the initial list size so every entry gets at most
	// one second chance and the loop always terminates in O(n) amortized time.
	maxPromotions := len(s.sessions)
	promotions := 0

	for evicted < n && s.head != nil {
		cur := s.head
		last := cur.lastSeen.Load()
		expired := ttlNano > 0 && now-last > ttlNano
		if !expired && last > cur.insertedAt && promotions < maxPromotions {
			// Active session refreshed by Get since placement: promote to tail.
			s.unlinkLocked(cur)
			cur.insertedAt = last
			s.pushBackLocked(cur)
			promotions++
			continue
		}
		s.unlinkLocked(cur)
		delete(s.sessions, cur.key)
		evicted++
	}
}

// Stop shuts down the cleanup goroutine.
func (s *Store) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

// Len returns the number of active sessions.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

func (s *Store) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.evict()
		}
	}
}

func (s *Store) evict() {
	now := s.nowNano()
	ttlNano := s.ttl.Nanoseconds()
	s.mu.Lock()
	defer s.mu.Unlock()
	for cur := s.head; cur != nil; {
		next := cur.next
		if now-cur.lastSeen.Load() > ttlNano {
			s.unlinkLocked(cur)
			delete(s.sessions, cur.key)
		}
		cur = next
	}
}

// tokenLen is the length of a ServerToToken value: 8 bytes, hex-encoded.
const tokenLen = 16

// isToken reports whether v has the exact shape ServerToToken produces.
func isToken(v string) bool {
	if len(v) != tokenLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// KeyFromCookie returns the server token carried by the sticky cookie, or ""
// when the cookie is absent or is not a token ServerToToken could have
// produced. The value is client input: it is only ever compared against the
// tokens of the pool's own servers (ServerForToken), never stored.
func KeyFromCookie(r *http.Request, cookieName string) string {
	c, err := r.Cookie(cookieName)
	if err != nil || !isToken(c.Value) {
		return ""
	}
	return c.Value
}

// ServerForToken returns the server of servers whose ServerToToken is token,
// or "" if none is.
func ServerForToken(token string, servers []string) string {
	if !isToken(token) {
		return ""
	}
	tokBytes := []byte(token)
	for _, s := range servers {
		if subtle.ConstantTimeCompare([]byte(ServerToToken(s)), tokBytes) == 1 {
			return s
		}
	}
	return ""
}

// NewCookie builds the sticky cookie that pins a client to server: the
// server's token, HttpOnly, SameSite=Lax, Path=/, and Secure when the
// request came in over TLS.
func NewCookie(name, server string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    ServerToToken(server),
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// NewCookieWithTTL builds a sticky cookie like NewCookie and sets MaxAge when
// ttl > 0. A non-positive ttl produces a session cookie (MaxAge 0).
func NewCookieWithTTL(name, server string, secure bool, ttl time.Duration) *http.Cookie {
	c := NewCookie(name, server, secure)
	if ttl > 0 {
		secs := ttl / time.Second
		if secs < 1 {
			secs = 1
		}
		if secs > math.MaxInt32 {
			secs = math.MaxInt32
		}
		c.MaxAge = int(secs)
	}
	return c
}

// MaxHeaderKeyLen bounds the header value used as a sticky key; a longer
// value is ignored (no stickiness for that request).
const MaxHeaderKeyLen = 256

// KeyFromHeader returns the sticky key for header-based stickiness: the
// SHA-256 of the header value (hex), so a store key has a fixed size
// whatever the client sends, or "" when the header is absent or longer than
// MaxHeaderKeyLen.
func KeyFromHeader(r *http.Request, headerName string) string {
	v := r.Header.Get(headerName)
	if v == "" || len(v) > MaxHeaderKeyLen {
		return ""
	}
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// KeyFromIP returns a hash of the given client IP string for IP-hash
// stickiness (for callers that have already resolved the real client IP).
func KeyFromIP(ip string) string {
	if ip == "" {
		return ""
	}
	h := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(h[:8])
}

// KeyFromIPHash returns a hash of the client IP for IP-hash stickiness.
func KeyFromIPHash(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return KeyFromIP(host)
}

// ServerToToken encodes a server address as a short cookie-safe HMAC-SHA256 token.
func ServerToToken(server string) string {
	k := *tokenKey.Load()
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(server))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
