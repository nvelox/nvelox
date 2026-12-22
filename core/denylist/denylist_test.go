package denylist

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDynamic_AddBlockedRemove(t *testing.T) {
	d := New()

	if _, err := d.Add("1.2.3.4", 0); err != nil {
		t.Fatalf("add bare IP: %v", err)
	}
	if !d.Blocked(net.ParseIP("1.2.3.4")) {
		t.Error("1.2.3.4 should be blocked")
	}
	if d.Blocked(net.ParseIP("1.2.3.5")) {
		t.Error("1.2.3.5 should NOT be blocked")
	}

	// CIDR range.
	if _, err := d.Add("10.0.0.0/24", 0); err != nil {
		t.Fatalf("add cidr: %v", err)
	}
	if !d.Blocked(net.ParseIP("10.0.0.77")) {
		t.Error("10.0.0.77 should be blocked by 10.0.0.0/24")
	}
	if d.Blocked(net.ParseIP("10.0.1.1")) {
		t.Error("10.0.1.1 should NOT be blocked by 10.0.0.0/24")
	}

	// /32 normalizes to an exact single-host block.
	if _, err := d.Add("9.9.9.9/32", 0); err != nil {
		t.Fatalf("add /32: %v", err)
	}
	if !d.Blocked(net.ParseIP("9.9.9.9")) {
		t.Error("9.9.9.9/32 should block 9.9.9.9")
	}

	// IPv6.
	if _, err := d.Add("2001:db8::1", 0); err != nil {
		t.Fatalf("add ipv6: %v", err)
	}
	if !d.Blocked(net.ParseIP("2001:db8::1")) {
		t.Error("2001:db8::1 should be blocked")
	}

	// Remove.
	if !d.Remove("1.2.3.4") {
		t.Error("remove 1.2.3.4 should report existed=true")
	}
	if d.Blocked(net.ParseIP("1.2.3.4")) {
		t.Error("1.2.3.4 should be unblocked after remove")
	}
	if d.Remove("1.2.3.4") {
		t.Error("removing absent IP should report existed=false")
	}
	if !d.Remove("10.0.0.0/24") {
		t.Error("remove cidr should report existed=true")
	}
	if d.Blocked(net.ParseIP("10.0.0.77")) {
		t.Error("10.0.0.77 should be unblocked after cidr remove")
	}
}

func TestDynamic_TTLExpiry(t *testing.T) {
	d := New()
	if _, err := d.Add("5.5.5.5", 30*time.Millisecond); err != nil {
		t.Fatalf("add: %v", err)
	}
	if !d.Blocked(net.ParseIP("5.5.5.5")) {
		t.Fatal("5.5.5.5 should be blocked immediately after add")
	}
	time.Sleep(50 * time.Millisecond)
	if d.Blocked(net.ParseIP("5.5.5.5")) {
		t.Error("5.5.5.5 should be expired (lazy) after TTL")
	}
	// Still physically present until swept.
	if c := d.Count(); c != 1 {
		t.Errorf("expected 1 unswept entry, got %d", c)
	}
	if removed := d.Sweep(); removed != 1 {
		t.Errorf("sweep should remove 1 expired entry, removed %d", removed)
	}
	if c := d.Count(); c != 0 {
		t.Errorf("expected 0 entries after sweep, got %d", c)
	}
}

func TestDynamic_ExpiredEntryHiddenFromList(t *testing.T) {
	d := New()
	d.Add("1.1.1.1", 0)                   // permanent
	d.Add("2.2.2.2", 10*time.Millisecond) // will expire
	time.Sleep(25 * time.Millisecond)
	list := d.List()
	if len(list) != 1 || list[0].CIDR != "1.1.1.1" {
		t.Errorf("List should only show the permanent entry, got %+v", list)
	}
	if list[0].ExpiresAt != nil {
		t.Error("permanent entry must have nil ExpiresAt")
	}
}

func TestDynamic_InvalidInput(t *testing.T) {
	d := New()
	for _, bad := range []string{"", "   ", "not-an-ip", "999.999.999.999", "1.2.3.0/99"} {
		if _, err := d.Add(bad, 0); err == nil {
			t.Errorf("Add(%q) should error", bad)
		}
	}
	if d.Blocked(nil) {
		t.Error("Blocked(nil) must be false")
	}
}

func TestDynamic_AddReplacesTTL(t *testing.T) {
	d := New()
	d.Add("8.8.8.8", 10*time.Millisecond)
	// Re-add with a long TTL before the first expires → refreshes.
	d.Add("8.8.8.8", time.Hour)
	time.Sleep(25 * time.Millisecond)
	if !d.Blocked(net.ParseIP("8.8.8.8")) {
		t.Error("re-adding with a longer TTL should keep 8.8.8.8 blocked")
	}
	if c := d.Count(); c != 1 {
		t.Errorf("re-add should not duplicate; got %d entries", c)
	}
}

// TestDynamic_RefusesTooBroadRanges: a range wider than an IPv4 /8 or an IPv6
// /16 is refused and stores nothing — including ::ffff:0:0/96, which matches
// every IPv4 client exactly like 0.0.0.0/0. Ranges at the limit still work.
func TestDynamic_RefusesTooBroadRanges(t *testing.T) {
	d := New()
	for _, c := range []string{
		"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/7",
		"::/0", "2000::/3", "2001::/15",
		"::ffff:0:0/96", "::ffff:0.0.0.0/100",
	} {
		if _, err := d.Add(c, 0); err == nil {
			t.Errorf("Add(%q) accepted a range wider than /%d (v4) or /%d (v6)", c, MinPrefixV4, MinPrefixV6)
		}
	}
	if n := d.Count(); n != 0 {
		t.Fatalf("refused ranges must store nothing, Count() = %d", n)
	}
	for _, ip := range []string{"1.2.3.4", "203.0.113.9", "2001:db8::1", "::ffff:1.2.3.4"} {
		if d.Blocked(net.ParseIP(ip)) {
			t.Errorf("%s blocked after only refused adds", ip)
		}
	}

	for _, c := range []string{"10.0.0.0/8", "2001::/16", "2001:db8::/32", "::ffff:10.0.0.0/104", "1.2.3.0/24", "1.2.3.4", "1.2.3.4/32"} {
		if _, err := d.Add(c, 0); err != nil {
			t.Errorf("Add(%q): %v", c, err)
		}
	}
	if !d.Blocked(net.ParseIP("10.200.0.1")) || !d.Blocked(net.ParseIP("2001:0:1::1")) {
		t.Error("ranges at the limit (/8 v4, /16 v6) must still block")
	}
	if d.Blocked(net.ParseIP("11.0.0.1")) {
		t.Error("11.0.0.1 is outside every accepted range")
	}
}

func TestDynamic_MaxEntriesCapAndZeroAllocLookup(t *testing.T) {
	d := New()
	d.SetMaxEntries(3)

	if _, err := d.Add("1.1.1.1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add("2.2.2.2", 15*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add("10.0.0.0/24", 0); err != nil {
		t.Fatal(err)
	}

	// Updating an existing entry at capacity must still succeed.
	if _, err := d.Add("1.1.1.1", time.Hour); err != nil {
		t.Fatalf("refreshing existing entry at cap failed: %v", err)
	}

	// Adding a 4th distinct entry while all 3 are active must fail with ErrDenylistFull.
	if _, err := d.Add("3.3.3.3", 0); !errors.Is(err, ErrDenylistFull) {
		t.Fatalf("expected ErrDenylistFull, got %v", err)
	}

	// Once 2.2.2.2 expires, Add opportunistically sweeps and admits 3.3.3.3.
	time.Sleep(30 * time.Millisecond)
	if _, err := d.Add("3.3.3.3", 0); err != nil {
		t.Fatalf("expected Add to succeed after expired entry swept: %v", err)
	}

	// IPv4-mapped IPv6 matches exact IPv4 entry.
	if !d.Blocked(net.ParseIP("::ffff:1.1.1.1")) {
		t.Error("expected ::ffff:1.1.1.1 to match exact IPv4 block 1.1.1.1")
	}

	// Exact lookup must be zero-allocation (netip.Addr key, no ip.String()).
	ip := net.ParseIP("1.1.1.1")
	allocs := testing.AllocsPerRun(100, func() {
		if !d.Blocked(ip) {
			t.Fatal("expected blocked")
		}
	})
	if allocs > 0 {
		t.Errorf("Blocked() allocated %v times per call, want 0", allocs)
	}
}

func TestDynamic_SyncAtomicReplaceAndPrune(t *testing.T) {
	d := New()
	if got := d.ETag(); got != "" {
		t.Fatalf("boot ETag = %q, want empty", got)
	}

	// Seed initial entries out-of-band.
	if _, err := d.Add("1.1.1.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add("2.2.2.2", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add("10.0.0.0/24", time.Hour); err != nil {
		t.Fatal(err)
	}

	// Sync keeps 1.1.1.1 (updated), adds 3.3.3.3 & 10.1.0.0/24, prunes 2.2.2.2 & 10.0.0.0/24.
	res, err := d.Sync([]SyncItem{
		{IP: "1.1.1.1", TTLSeconds: 300},
		{IP: "3.3.3.3/32", TTLSeconds: 0},
		{IP: "10.1.0.5/24", TTLSeconds: 600},
	}, "rev-1")
	if err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if res.Total != 3 || res.Added != 2 || res.Updated != 1 || res.Removed != 2 || res.ETag != "rev-1" {
		t.Fatalf("unexpected SyncResult: %+v", res)
	}
	if got := d.ETag(); got != "rev-1" {
		t.Fatalf("ETag() = %q, want rev-1", got)
	}
	if !d.Blocked(net.ParseIP("1.1.1.1")) || !d.Blocked(net.ParseIP("3.3.3.3")) || !d.Blocked(net.ParseIP("10.1.0.77")) {
		t.Error("expected synced entries to be blocked")
	}
	if d.Blocked(net.ParseIP("2.2.2.2")) || d.Blocked(net.ParseIP("10.0.0.77")) {
		t.Error("omitted entries must be atomically pruned")
	}

	// Sync with empty slice prunes everything and keeps maps usable.
	res2, err := d.Sync(nil, "rev-empty")
	if err != nil {
		t.Fatalf("empty Sync failed: %v", err)
	}
	if res2.Total != 0 || res2.Added != 0 || res2.Updated != 0 || res2.Removed != 3 || res2.ETag != "rev-empty" {
		t.Fatalf("unexpected empty SyncResult: %+v", res2)
	}
	if !d.Empty() || d.Count() != 0 {
		t.Fatalf("expected empty denylist, Empty=%v Count=%d", d.Empty(), d.Count())
	}
	if _, err := d.Add("4.4.4.4", time.Minute); err != nil {
		t.Fatalf("Add after empty Sync failed: %v", err)
	}
}

func TestDynamic_SyncDeduplicationAndDeterministicETag(t *testing.T) {
	d1 := New()
	res1, err := d1.Sync([]SyncItem{
		{IP: "1.2.3.4", TTLSeconds: 60},
		{IP: "1.2.3.4/32", TTLSeconds: 300},
		{IP: "::ffff:1.2.3.4", TTLSeconds: 120},
		{IP: "5.6.7.8", TTLSeconds: 60},
		{IP: "5.6.7.8", TTLSeconds: 0}, // permanent beats finite
		{IP: "5.6.7.8/32", TTLSeconds: 999},
		{IP: "10.0.0.5/24", TTLSeconds: 60},
		{IP: "10.0.0.99/24", TTLSeconds: 600},
	}, "")
	if err != nil {
		t.Fatalf("d1.Sync: %v", err)
	}
	if res1.Total != 3 || res1.Added != 3 || res1.Updated != 0 || res1.Removed != 0 {
		t.Fatalf("unexpected dedup result: %+v", res1)
	}
	if len(res1.ETag) != 32 {
		t.Fatalf("computed ETag len = %d (%q), want 32-hex", len(res1.ETag), res1.ETag)
	}

	// Check 5.6.7.8 kept permanent (nil ExpiresAt) and 1.2.3.4 kept ~300s.
	for _, e := range d1.List() {
		switch e.CIDR {
		case "5.6.7.8":
			if e.ExpiresAt != nil {
				t.Errorf("5.6.7.8 should be permanent (nil ExpiresAt), got %v", e.ExpiresAt)
			}
		case "1.2.3.4":
			if e.ExpiresAt == nil || time.Until(*e.ExpiresAt) < 200*time.Second {
				t.Errorf("1.2.3.4 should keep longest TTL (300s), got %v", e.ExpiresAt)
			}
		case "10.0.0.0/24":
			if e.ExpiresAt == nil || time.Until(*e.ExpiresAt) < 500*time.Second {
				t.Errorf("10.0.0.0/24 should keep longest TTL (600s), got %v", e.ExpiresAt)
			}
		default:
			t.Errorf("unexpected entry %+v", e)
		}
	}

	// Same canonical set in reversed order yields the exact same ETag.
	d2 := New()
	res2, err := d2.Sync([]SyncItem{
		{IP: "10.0.0.0/24", TTLSeconds: 600},
		{IP: "5.6.7.8", TTLSeconds: 0},
		{IP: "1.2.3.4", TTLSeconds: 300},
	}, "")
	if err != nil {
		t.Fatalf("d2.Sync: %v", err)
	}
	if res1.ETag != res2.ETag {
		t.Errorf("reordered Sync ETag mismatch: %q vs %q", res1.ETag, res2.ETag)
	}

	// Unsafe or oversized revisions fall back to the 32-hex SHA-256 ETag.
	for _, badRev := range []string{
		`rev"quote`,
		"rev with space",
		"rev\r\nX-Injected: 1",
		"rev\\slash",
		"café",
		strings.Repeat("a", maxRevisionLen+1),
	} {
		resBad, err := d2.Sync([]SyncItem{
			{IP: "1.2.3.4", TTLSeconds: 300},
			{IP: "5.6.7.8", TTLSeconds: 0},
			{IP: "10.0.0.0/24", TTLSeconds: 600},
		}, badRev)
		if err != nil {
			t.Fatalf("Sync with bad revision %q failed: %v", badRev, err)
		}
		if resBad.ETag != res1.ETag {
			t.Errorf("bad revision %q: ETag = %q, want SHA-256 fallback %q", badRev, resBad.ETag, res1.ETag)
		}
	}
}

func TestDynamic_SyncInvalidRejectsAtomically(t *testing.T) {
	d := New()
	d.SetMaxEntries(3)

	// Establish known baseline.
	if _, err := d.Sync([]SyncItem{
		{IP: "198.51.100.1", TTLSeconds: 300},
		{IP: "198.51.100.2", TTLSeconds: 300},
	}, "baseline-rev"); err != nil {
		t.Fatalf("baseline Sync: %v", err)
	}

	var calls atomic.Int32
	d.OnAdd(func() { calls.Add(1) })

	badBatches := []struct {
		name  string
		items []SyncItem
		full  bool
	}{
		{"invalid_ip", []SyncItem{{IP: "203.0.113.1", TTLSeconds: 60}, {IP: "not-an-ip", TTLSeconds: 60}}, false},
		{"empty_ip", []SyncItem{{IP: "203.0.113.1", TTLSeconds: 60}, {IP: "   ", TTLSeconds: 60}}, false},
		{"too_wide_v4", []SyncItem{{IP: "203.0.113.1", TTLSeconds: 60}, {IP: "0.0.0.0/0", TTLSeconds: 60}}, false},
		{"too_wide_v6", []SyncItem{{IP: "203.0.113.1", TTLSeconds: 60}, {IP: "::/0", TTLSeconds: 60}}, false},
		{"too_wide_mapped", []SyncItem{{IP: "::ffff:0:0/96", TTLSeconds: 60}}, false},
		{"negative_ttl", []SyncItem{{IP: "203.0.113.1", TTLSeconds: -1}}, false},
		{"overflow_ttl", []SyncItem{{IP: "203.0.113.1", TTLSeconds: MaxTTLSeconds + 1}}, false},
		{"exceeds_cap", []SyncItem{
			{IP: "203.0.113.1", TTLSeconds: 60},
			{IP: "203.0.113.2", TTLSeconds: 60},
			{IP: "203.0.113.3", TTLSeconds: 60},
			{IP: "203.0.113.4", TTLSeconds: 60},
		}, true},
	}

	for _, tc := range badBatches {
		_, err := d.Sync(tc.items, "should-not-apply")
		if err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
			continue
		}
		if tc.full && !errors.Is(err, ErrDenylistFull) {
			t.Errorf("%s: expected ErrDenylistFull, got %v", tc.name, err)
		}
		if got := d.ETag(); got != "baseline-rev" {
			t.Errorf("%s: ETag mutated to %q, want baseline-rev", tc.name, got)
		}
		if !d.Blocked(net.ParseIP("198.51.100.1")) || !d.Blocked(net.ParseIP("198.51.100.2")) {
			t.Errorf("%s: baseline entries lost after rejected Sync", tc.name)
		}
		if d.Blocked(net.ParseIP("203.0.113.1")) {
			t.Errorf("%s: partial mutation leaked 203.0.113.1", tc.name)
		}
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("OnAdd called %d times on rejected Syncs, want 0", got)
	}
}

func TestDynamic_ETagInvalidationOnAddRemoveSweep(t *testing.T) {
	d := New()

	// 1. Add invalidates ETag.
	if _, err := d.Sync([]SyncItem{{IP: "1.1.1.1", TTLSeconds: 300}}, "r1"); err != nil {
		t.Fatal(err)
	}
	if d.ETag() != "r1" {
		t.Fatalf("ETag = %q, want r1", d.ETag())
	}
	if _, err := d.Add("2.2.2.2", time.Minute); err != nil {
		t.Fatal(err)
	}
	if d.ETag() != "" {
		t.Errorf("Add must clear ETag, got %q", d.ETag())
	}

	// 2. Remove preserves ETag when absent, clears ETag when existed.
	if _, err := d.Sync([]SyncItem{{IP: "1.1.1.1", TTLSeconds: 300}, {IP: "10.0.0.0/24", TTLSeconds: 300}}, "r2"); err != nil {
		t.Fatal(err)
	}
	if d.Remove("9.9.9.9") {
		t.Fatal("expected absent IP remove to return false")
	}
	if d.ETag() != "r2" {
		t.Errorf("Remove of absent key must preserve ETag, got %q", d.ETag())
	}
	if !d.Remove("1.1.1.1") {
		t.Fatal("expected present IP remove to return true")
	}
	if d.ETag() != "" {
		t.Errorf("Remove of existing exact key must clear ETag, got %q", d.ETag())
	}

	// Remove of existing CIDR range also clears ETag.
	if _, err := d.Sync([]SyncItem{{IP: "10.0.0.0/24", TTLSeconds: 300}}, "r2b"); err != nil {
		t.Fatal(err)
	}
	if !d.Remove("10.0.0.0/24") {
		t.Fatal("expected present range remove to return true")
	}
	if d.ETag() != "" {
		t.Errorf("Remove of existing range key must clear ETag, got %q", d.ETag())
	}

	// 3. Sweep preserves ETag when removed == 0, clears ETag when removed > 0.
	if _, err := d.Sync([]SyncItem{{IP: "3.3.3.3", TTLSeconds: 300}}, "r3"); err != nil {
		t.Fatal(err)
	}
	if n := d.Sweep(); n != 0 {
		t.Fatalf("expected 0 swept, got %d", n)
	}
	if d.ETag() != "r3" {
		t.Errorf("Sweep with removed==0 must preserve ETag, got %q", d.ETag())
	}

	// Manually backdate an entry's expiry to test Sweep removing > 0 without waiting 1s.
	d.mu.Lock()
	addr, _ := ipToAddr(net.ParseIP("3.3.3.3"))
	e := d.exact[addr]
	e.expiresAt = time.Now().Add(-time.Second)
	d.exact[addr] = e
	d.mu.Unlock()

	if n := d.Sweep(); n != 1 {
		t.Fatalf("expected 1 swept, got %d", n)
	}
	if d.ETag() != "" {
		t.Errorf("Sweep with removed>0 must clear ETag, got %q", d.ETag())
	}
}

func TestDynamic_SyncOnAddBehavior(t *testing.T) {
	d := New()
	var calls atomic.Int32
	var sawNew atomic.Bool
	remove := d.OnAdd(func() {
		calls.Add(1)
		if d.Blocked(net.ParseIP("203.0.113.10")) && d.Blocked(net.ParseIP("203.0.113.11")) {
			sawNew.Store(true)
		}
	})
	defer remove()

	// Adding multiple new entries invokes OnAdd AT MOST ONCE, after swap.
	res, err := d.Sync([]SyncItem{
		{IP: "203.0.113.10", TTLSeconds: 300},
		{IP: "203.0.113.11", TTLSeconds: 300},
		{IP: "203.0.113.12", TTLSeconds: 300},
	}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 3 || calls.Load() != 1 || !sawNew.Load() {
		t.Fatalf("initial Sync: res=%+v calls=%d sawNew=%v; want added=3 calls=1 sawNew=true", res, calls.Load(), sawNew.Load())
	}

	// Updating existing active entries and pruning one (added == 0) invokes OnAdd 0 times.
	res, err = d.Sync([]SyncItem{
		{IP: "203.0.113.10", TTLSeconds: 600},
		{IP: "203.0.113.11", TTLSeconds: 600},
	}, "v2")
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 0 || res.Updated != 2 || res.Removed != 1 {
		t.Fatalf("update+prune Sync: unexpected res=%+v", res)
	}
	if calls.Load() != 1 {
		t.Fatalf("OnAdd must NOT fire when added==0; calls=%d", calls.Load())
	}

	// Re-adding an already-expired (unswept) entry counts as added and fires OnAdd once.
	d.mu.Lock()
	addr, _ := ipToAddr(net.ParseIP("203.0.113.10"))
	e := d.exact[addr]
	e.expiresAt = time.Now().Add(-time.Second)
	d.exact[addr] = e
	d.mu.Unlock()

	res, err = d.Sync([]SyncItem{
		{IP: "203.0.113.10", TTLSeconds: 600},
		{IP: "203.0.113.11", TTLSeconds: 600},
	}, "v3")
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 1 || res.Updated != 1 || calls.Load() != 2 {
		t.Fatalf("re-adding expired entry: res=%+v calls=%d; want added=1 updated=1 calls=2", res, calls.Load())
	}
}

func TestDynamic_SyncConcurrentRace(t *testing.T) {
	d := New()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				items := []SyncItem{
					{IP: fmt.Sprintf("198.51.100.%d", (id*20+i)%250+1), TTLSeconds: 60},
					{IP: "10.20.0.0/24", TTLSeconds: 120},
				}
				if _, err := d.Sync(items, fmt.Sprintf("r-%d-%d", id, i)); err != nil {
					t.Errorf("Sync: %v", err)
					return
				}
				_ = d.ETag()
				_ = d.Blocked(net.ParseIP("198.51.100.1"))
				_ = d.List()
			}
		}(g)
	}
	wg.Wait()
}
