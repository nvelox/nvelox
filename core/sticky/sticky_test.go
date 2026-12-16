package sticky

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestStore_SetGet(t *testing.T) {
	s := NewStore(1 * time.Hour)
	defer s.Stop()

	s.Set("key1", "server1")
	if got := s.Get("key1"); got != "server1" {
		t.Errorf("expected server1, got %s", got)
	}
}

func TestStore_Missing(t *testing.T) {
	s := NewStore(1 * time.Hour)
	defer s.Stop()

	if got := s.Get("missing"); got != "" {
		t.Errorf("expected empty, got %s", got)
	}
}

func TestStore_Expiry(t *testing.T) {
	s := NewStore(100 * time.Millisecond)
	defer s.Stop()

	s.Set("key", "server")

	if s.Get("key") == "" {
		t.Error("expected session before expiry")
	}

	time.Sleep(200 * time.Millisecond)

	if s.Get("key") != "" {
		t.Error("expected empty after expiry")
	}
}

func TestStore_Refresh(t *testing.T) {
	s := NewStore(200 * time.Millisecond)
	defer s.Stop()

	s.Set("key", "server")
	time.Sleep(100 * time.Millisecond)
	s.Get("key") // refresh

	time.Sleep(150 * time.Millisecond)
	if s.Get("key") == "" {
		t.Error("expected session alive after refresh")
	}
}

func TestKeyFromCookie(t *testing.T) {
	tok := ServerToToken("10.0.0.1:80")
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "SRV", Value: tok})

	if got := KeyFromCookie(r, "SRV"); got != tok {
		t.Errorf("expected %s, got %s", tok, got)
	}
	if got := KeyFromCookie(r, "MISSING"); got != "" {
		t.Errorf("expected empty for missing cookie, got %s", got)
	}
}

func TestKeyFromIPHash(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:12345"

	key1 := KeyFromIPHash(r)
	key2 := KeyFromIPHash(r)

	if key1 == "" {
		t.Error("expected non-empty hash")
	}
	if key1 != key2 {
		t.Error("expected same hash for same IP")
	}

	r.RemoteAddr = "192.168.1.2:12345"
	key3 := KeyFromIPHash(r)
	if key1 == key3 {
		t.Error("expected different hash for different IP")
	}
}

// TestEvictOldestLocked_PrefersOldest ensures eviction removes the oldest
// entries (by insertion/access order) rather than random map-iteration order,
// and that sessions actively refreshed via Get survive eviction (second-chance).
func TestEvictOldestLocked_PrefersOldest(t *testing.T) {
	s := NewStore(1 * time.Hour)
	defer s.Stop()

	for _, k := range []string{"a", "b", "c", "d", "e"} {
		s.Set(k, "srv-"+k)
	}
	s.mu.Lock()
	s.evictOldestLocked(2)
	s.mu.Unlock()

	// a and b should be gone (oldest); c, d, e should remain.
	if s.Get("a") != "" || s.Get("b") != "" {
		t.Error("expected oldest entries (a,b) to be evicted")
	}
	if s.Get("c") == "" || s.Get("d") == "" || s.Get("e") == "" {
		t.Error("expected newer entries (c,d,e) to survive eviction")
	}
}

func TestEvictOldestLocked_RefreshedSessionSurvives(t *testing.T) {
	s := NewStore(1 * time.Hour)
	defer s.Stop()

	for _, k := range []string{"a", "b", "c", "d", "e"} {
		s.Set(k, "srv-"+k)
	}
	// Ensure monotonic timestamp advances before refreshing "a" via Get.
	time.Sleep(2 * time.Millisecond)
	if got := s.Get("a"); got != "srv-a" {
		t.Fatalf("expected srv-a, got %q", got)
	}

	s.mu.Lock()
	s.evictOldestLocked(2)
	s.mu.Unlock()

	// "a" was refreshed so "b" and "c" must be evicted instead.
	if s.Get("a") != "srv-a" {
		t.Error("expected recently-accessed entry 'a' to survive eviction")
	}
	if s.Get("b") != "" || s.Get("c") != "" {
		t.Error("expected unrefreshed oldest entries (b,c) to be evicted")
	}
	if s.Get("d") == "" || s.Get("e") == "" {
		t.Error("expected newer entries (d,e) to survive eviction")
	}
}

// TestEvictOldestLocked_EmptyAndBounds checks the edge cases.
func TestEvictOldestLocked_EmptyAndBounds(t *testing.T) {
	s := NewStore(1 * time.Hour)
	defer s.Stop()

	// Empty store: no panic.
	s.mu.Lock()
	s.evictOldestLocked(5)
	s.mu.Unlock()

	s.Set("k1", "v1")
	// n > map size: must clear the whole map, not panic.
	s.mu.Lock()
	s.evictOldestLocked(100)
	s.mu.Unlock()
	if s.Len() != 0 {
		t.Errorf("expected 0 sessions after oversized evict, got %d", s.Len())
	}

	// n <= 0: no-op.
	s.Set("k2", "v2")
	s.mu.Lock()
	s.evictOldestLocked(0)
	s.mu.Unlock()
	if s.Len() != 1 {
		t.Errorf("n=0 must be a no-op, got %d sessions", s.Len())
	}
}

func TestServerToToken(t *testing.T) {
	t1 := ServerToToken("10.0.0.1:80")
	t2 := ServerToToken("10.0.0.2:80")

	if t1 == t2 {
		t.Error("expected different tokens for different servers")
	}
	if len(t1) != 16 {
		t.Errorf("expected 16 char token, got %d", len(t1))
	}
	// Must be keyed HMAC-SHA256, NOT bare SHA-256 of the server address.
	bare := sha256.Sum256([]byte("10.0.0.1:80"))
	if t1 == hex.EncodeToString(bare[:8]) {
		t.Error("ServerToToken must use keyed HMAC-SHA256, not bare SHA-256")
	}
}

func TestSetTokenKey(t *testing.T) {
	orig := *tokenKey.Load()
	defer SetTokenKey(orig)

	SetTokenKey([]byte("cluster-shared-secret-key-123456"))
	tokA := ServerToToken("10.0.0.1:80")
	SetTokenKey([]byte("different-secret-key-65432109876"))
	tokB := ServerToToken("10.0.0.1:80")

	if tokA == tokB {
		t.Error("different HMAC keys should produce different tokens")
	}
}

func TestKeyFromIP(t *testing.T) {
	if KeyFromIP("") != "" {
		t.Error("expected empty key for empty IP")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:54321"
	if KeyFromIP("203.0.113.5") != KeyFromIPHash(r) {
		t.Error("KeyFromIP should match KeyFromIPHash for the same IP")
	}
}

func TestNewCookieWithTTL(t *testing.T) {
	c := NewCookieWithTTL("SRV", "10.0.0.1:80", true, 30*time.Minute)
	if c.MaxAge != 1800 {
		t.Errorf("expected MaxAge=1800, got %d", c.MaxAge)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Errorf("unexpected cookie attributes: %+v", c)
	}
	// Non-positive TTL stays session cookie (MaxAge 0).
	if c0 := NewCookieWithTTL("SRV", "10.0.0.1:80", false, 0); c0.MaxAge != 0 {
		t.Errorf("expected MaxAge=0 for zero TTL, got %d", c0.MaxAge)
	}
}

func TestStore_ConcurrentRaceFree(t *testing.T) {
	s := NewStore(15 * time.Millisecond)
	defer func() {
		s.Stop()
		s.Stop() // double Stop must not panic
	}()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				key := fmt.Sprintf("k-%d", i%20)
				if i%3 == 0 {
					s.Set(key, fmt.Sprintf("srv-%d", (id+i)%4))
				} else {
					_ = s.Get(key)
				}
				if i%50 == 0 {
					s.evict()
				}
			}
		}(g)
	}
	wg.Wait()
}
