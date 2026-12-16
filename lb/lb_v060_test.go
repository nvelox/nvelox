package lb

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func allSpecBalancers(specs []ServerSpec) []struct {
	name string
	b    SpecBalancer
} {
	return []struct {
		name string
		b    SpecBalancer
	}{
		{"roundrobin", NewRoundRobinSpecs(specs)},
		{"random", NewRandomSpecs(specs)},
		{"leastconn", NewLeastConnSpecs(specs)},
		{"p2c", NewP2C(specs)},
		{"consistent_hash", NewConsistentHash(specs)},
	}
}

// TestSipHash24_OfficialVector verifies our SipHash-2-4 implementation against
// the standard 15-byte test vector from Aumasson & Bernstein (2012).
func TestSipHash24_OfficialVector(t *testing.T) {
	k0 := uint64(0x0706050403020100)
	k1 := uint64(0x0f0e0d0c0b0a0908)
	msgBytes := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
	const want uint64 = 0xa129ca6149be45e5

	if got := sipHash24(string(msgBytes), k0, k1); got != want {
		t.Fatalf("sipHash24 = %#x; want %#x", got, want)
	}
	if got := sipHash24Bytes(msgBytes, k0, k1); got != want {
		t.Fatalf("sipHash24Bytes = %#x; want %#x", got, want)
	}
}

// TestSWRR_ExactSmoothnessAndRatios verifies NGINX Smooth Weighted Round-Robin:
// weights [5, 1, 1] produce the exact interleaved sequence [A, A, B, A, C, A, A]
// and exact 5:1:1 ratios over 7000 picks.
func TestSWRR_ExactSmoothnessAndRatios(t *testing.T) {
	specs := []ServerSpec{
		{Address: "A", Weight: 5},
		{Address: "B", Weight: 1},
		{Address: "C", Weight: 1},
	}
	b := NewWeightedRoundRobin(specs)

	wantCycle := []string{"A", "A", "B", "A", "C", "A", "A"}
	for cycle := 0; cycle < 3; cycle++ {
		gotCycle := make([]string, len(wantCycle))
		for i := range wantCycle {
			s, err := b.Next()
			if err != nil {
				t.Fatalf("cycle %d step %d: unexpected err: %v", cycle, i, err)
			}
			gotCycle[i] = s
		}
		if !reflect.DeepEqual(gotCycle, wantCycle) {
			t.Fatalf("cycle %d: got %v; want %v", cycle, gotCycle, wantCycle)
		}
	}

	// Exact ratios over 7000 picks.
	counts := map[string]int{}
	for i := 0; i < 7000; i++ {
		s, err := b.Next()
		if err != nil {
			t.Fatalf("Next err: %v", err)
		}
		counts[s]++
	}
	if counts["A"] != 5000 || counts["B"] != 1000 || counts["C"] != 1000 {
		t.Fatalf("unexpected counts over 7000 picks: %v (want A=5000, B=1000, C=1000)", counts)
	}
}

// TestSWRR_LargeWeightOnlineFallback exercises the mutex-protected online SWRR
// path when GCD-reduced total weight exceeds maxPrecomputedSWRR (4096).
func TestSWRR_LargeWeightOnlineFallback(t *testing.T) {
	specs := []ServerSpec{
		{Address: "A", Weight: 4001},
		{Address: "B", Weight: 1000},
		{Address: "C", Weight: 1000},
	}
	b := NewRoundRobinSpecs(specs)
	if snap := b.snap.Load(); snap.primaries.schedule != nil {
		t.Fatal("expected nil precomputed schedule when reduced total weight > 4096")
	}

	counts := map[string]int{}
	const total = 6001
	for i := 0; i < total; i++ {
		s, err := b.Next()
		if err != nil {
			t.Fatalf("Next err: %v", err)
		}
		counts[s]++
	}
	if counts["A"] != 4001 || counts["B"] != 1000 || counts["C"] != 1000 {
		t.Fatalf("online SWRR counts = %v; want A=4001 B=1000 C=1000", counts)
	}

	// NextExcluding must skip excluded server and preserve remaining proportions.
	exclCounts := map[string]int{}
	for i := 0; i < 5001; i++ {
		s, err := b.NextExcluding([]string{"B"})
		if err != nil {
			t.Fatalf("NextExcluding err: %v", err)
		}
		if s == "B" {
			t.Fatal("NextExcluding returned excluded server B")
		}
		exclCounts[s]++
	}
	ratio := float64(exclCounts["A"]) / float64(exclCounts["C"])
	if math.Abs(ratio-4.001) > 0.05 {
		t.Fatalf("online SWRR NextExcluding A/C ratio = %.3f; want ~4.001 (counts=%v)", ratio, exclCounts)
	}
}

// TestSWRR_NextExcluding_PreservesProportions verifies weighted RoundRobin
// NextExcluding skips excluded servers while preserving proportional weights.
func TestSWRR_NextExcluding_PreservesProportions(t *testing.T) {
	b := NewWeightedRoundRobin([]ServerSpec{
		{Address: "A", Weight: 5},
		{Address: "B", Weight: 5},
		{Address: "C", Weight: 1},
	})

	counts := map[string]int{}
	const n = 6600
	for i := 0; i < n; i++ {
		s, err := b.NextExcluding([]string{"B"})
		if err != nil {
			t.Fatalf("NextExcluding err: %v", err)
		}
		if s == "B" {
			t.Fatal("returned excluded server B")
		}
		counts[s]++
	}
	// Exact 5:1 ratio over 6600 calls = 5500 A, 1100 C.
	if counts["A"] != 5500 || counts["C"] != 1100 {
		t.Fatalf("NextExcluding counts = %v; want A=5500 C=1100", counts)
	}
}

// TestWeightedRandom_Ratios verifies weighted Random sampling and NextExcluding.
func TestWeightedRandom_Ratios(t *testing.T) {
	b := NewRandomSpecs([]ServerSpec{
		{Address: "A", Weight: 5},
		{Address: "B", Weight: 3},
		{Address: "C", Weight: 2},
	})
	const n = 100000
	counts := map[string]int{}
	for i := 0; i < n; i++ {
		s, err := b.Next()
		if err != nil {
			t.Fatalf("Next err: %v", err)
		}
		counts[s]++
	}
	checkShare := func(name string, got int, want float64) {
		t.Helper()
		share := float64(got) / float64(n)
		if math.Abs(share-want) > 0.015 {
			t.Fatalf("server %s share = %.4f; want %.4f (±0.015)", name, share, want)
		}
	}
	checkShare("A", counts["A"], 0.50)
	checkShare("B", counts["B"], 0.30)
	checkShare("C", counts["C"], 0.20)

	// Excluding B leaves A:5, C:2 -> 5/7 (~71.4%) and 2/7 (~28.6%).
	exclCounts := map[string]int{}
	for i := 0; i < n; i++ {
		s, err := b.NextExcluding([]string{"B"})
		if err != nil {
			t.Fatalf("NextExcluding err: %v", err)
		}
		if s == "B" {
			t.Fatal("returned excluded server B")
		}
		exclCounts[s]++
	}
	checkShare("A (excl B)", exclCounts["A"], 5.0/7.0)
	checkShare("C (excl B)", exclCounts["C"], 2.0/7.0)
}

// TestWeightedLeastConn_Ratio verifies weight 3 receives 3x connections of weight 1.
func TestWeightedLeastConn_Ratio(t *testing.T) {
	b := NewLeastConnSpecs([]ServerSpec{
		{Address: "heavy", Weight: 3},
		{Address: "light", Weight: 1},
	})

	counts := map[string]int{}
	const total = 400
	for i := 0; i < total; i++ {
		s, err := b.Next()
		if err != nil {
			t.Fatalf("Next err: %v", err)
		}
		b.OnConnect(s)
		counts[s]++
	}
	if counts["heavy"] != 300 || counts["light"] != 100 {
		t.Fatalf("weighted LeastConn counts = %v; want heavy=300 light=100", counts)
	}

	// Verify NextExcluding with weighted LeastConn.
	b2 := NewLeastConnSpecs([]ServerSpec{
		{Address: "s1", Weight: 1},
		{Address: "s2", Weight: 3},
		{Address: "s3", Weight: 1},
	})
	// s2 has 2 conns (ratio 2/3), s3 has 1 conn (ratio 1/1). Excluding s1 must pick s2!
	b2.OnConnect("s2")
	b2.OnConnect("s2")
	b2.OnConnect("s3")
	got, err := b2.NextExcluding([]string{"s1"})
	if err != nil || got != "s2" {
		t.Fatalf("NextExcluding([s1]) = %q, %v; want s2", got, err)
	}

	// Verify exact 128-bit cross-multiplication never overflows near MaxInt64.
	bigC := int64(math.MaxInt64 / 2)
	if !lessWeightedConn(bigC, 3, bigC, 2) {
		t.Fatal("expected bigC/3 < bigC/2 without overflow")
	}
	if lessWeightedConn(bigC, 2, bigC, 3) {
		t.Fatal("expected bigC/2 not < bigC/3 without overflow")
	}
}

// TestP2C_DistributionAndWeightedBalance verifies P2C balances load across
// servers, respects weights, and handles NextExcluding cleanly.
func TestP2C_DistributionAndWeightedBalance(t *testing.T) {
	// 1. Equal-weight distribution under active connections.
	specs := make([]ServerSpec, 10)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("s%d", i), Weight: 1}
	}
	b := NewP2C(specs)
	counts := map[string]int{}
	const total = 10000
	for i := 0; i < total; i++ {
		s, err := b.Next()
		if err != nil {
			t.Fatalf("Next err: %v", err)
		}
		b.OnConnect(s)
		counts[s]++
	}
	// With P2C + active conns, max load stays very tight around total/10 = 1000.
	for _, sp := range specs {
		c := counts[sp.Address]
		if c < 950 || c > 1050 {
			t.Fatalf("P2C equal-weight count for %s = %d; expected tightly balanced near 1000", sp.Address, c)
		}
	}

	// 2. Weighted P2C: heavy(3) vs light(1) -> ~3:1 ratio.
	wb := NewP2C([]ServerSpec{
		{Address: "heavy", Weight: 3},
		{Address: "light", Weight: 1},
	})
	wCounts := map[string]int{}
	for i := 0; i < 4000; i++ {
		s, err := wb.Next()
		if err != nil {
			t.Fatalf("weighted P2C Next err: %v", err)
		}
		wb.OnConnect(s)
		wCounts[s]++
	}
	ratio := float64(wCounts["heavy"]) / float64(wCounts["light"])
	if math.Abs(ratio-3.0) > 0.15 {
		t.Fatalf("weighted P2C ratio = %.3f; want ~3.0 (counts=%v)", ratio, wCounts)
	}

	// 3. NextExcluding: fast path (1 excluded) and fallback (9 of 10 excluded).
	exclMany := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"}
	for i := 0; i < 100; i++ {
		got, err := b.NextExcluding(exclMany)
		if err != nil || got != "s9" {
			t.Fatalf("NextExcluding(9 of 10) = %q, %v; want s9", got, err)
		}
	}
	allExcl := append(append([]string(nil), exclMany...), "s9")
	if _, err := b.NextExcluding(allExcl); !errors.Is(err, ErrNoServers) {
		t.Fatalf("NextExcluding(all) err = %v; want ErrNoServers", err)
	}
}

// TestP2C_HighConcurrencyRace stresses P2C under heavy concurrent reads and mutations.
func TestP2C_HighConcurrencyRace(t *testing.T) {
	specs := []ServerSpec{
		{Address: "s1", Weight: 3},
		{Address: "s2", Weight: 2},
		{Address: "s3", Weight: 1},
		{Address: "b1", Weight: 1, Backup: true},
	}
	b := NewP2C(specs)
	b.SetSlowStart(30 * time.Millisecond)

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				var (
					s   string
					err error
				)
				if i%3 == 0 {
					s, err = b.NextExcluding([]string{"s1"})
				} else {
					s, err = b.Next()
				}
				if err == nil {
					b.OnConnect(s)
					b.OnDisconnect(s)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			b.UpdateStatus("s2", i%2 == 0)
			if i%5 == 0 {
				b.Eject("s3", 5*time.Millisecond)
			}
			if i%10 == 0 {
				b.UpdateServerSpecs(specs)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
}

// TestMaglev_DeterminismAndOrderInvariance verifies Maglev produces identical
// routing across repeated calls, across fresh instances (restarts), and
// regardless of server spec slice ordering (DNS rotation resilience).
func TestMaglev_DeterminismAndOrderInvariance(t *testing.T) {
	specs1 := []ServerSpec{
		{Address: "10.0.0.1:80", Weight: 2},
		{Address: "10.0.0.2:80", Weight: 1},
		{Address: "10.0.0.3:80", Weight: 3},
		{Address: "10.0.0.4:80", Weight: 1},
	}
	specs2 := []ServerSpec{
		{Address: "10.0.0.4:80", Weight: 1},
		{Address: "10.0.0.2:80", Weight: 1},
		{Address: "10.0.0.1:80", Weight: 2},
		{Address: "10.0.0.3:80", Weight: 3},
	}
	b1 := NewConsistentHash(specs1)
	b2 := NewConsistentHash(specs2)

	for i := 0; i < 2000; i++ {
		key := fmt.Sprintf("client-192.168.%d.%d:/api/v1/items/%d", i/256, i%256, i)
		s1, err := b1.NextForKey(key)
		if err != nil {
			t.Fatalf("b1.NextForKey err: %v", err)
		}
		s1Again, err := b1.NextForKey(key)
		if err != nil || s1Again != s1 {
			t.Fatalf("non-deterministic repeat for %q: %q vs %q (%v)", key, s1, s1Again, err)
		}
		s2, err := b2.NextForKey(key)
		if err != nil || s2 != s1 {
			t.Fatalf("order-dependent mapping for %q: b1=%q b2=%q (%v)", key, s1, s2, err)
		}
	}
}

// TestMaglev_UniformityAndWeights verifies distribution across 100k keys:
// - 10 equal-weight servers within 3% of 10%
// - weighted [3, 1] within 3% of 75%/25%
// - large tier (>64 configured slots, M=65537) within 3%
func TestMaglev_UniformityAndWeights(t *testing.T) {
	const numKeys = 100000

	// 1. 10 equal-weight servers (M = 6553).
	specs10 := make([]ServerSpec, 10)
	for i := range specs10 {
		specs10[i] = ServerSpec{Address: fmt.Sprintf("srv-%02d:8080", i), Weight: 1}
	}
	b10 := NewConsistentHash(specs10)
	if gotM := len(b10.snap.Load().primaries.table); gotM != maglevSmallM {
		t.Fatalf("10-server table size = %d; want %d", gotM, maglevSmallM)
	}
	counts10 := make(map[string]int, 10)
	for i := 0; i < numKeys; i++ {
		s, err := b10.NextForKey(fmt.Sprintf("user-%d", i))
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		counts10[s]++
	}
	for _, sp := range specs10 {
		share := float64(counts10[sp.Address]) / float64(numKeys)
		if math.Abs(share-0.10) > 0.03 {
			t.Fatalf("10-server Maglev share for %s = %.4f; want 0.10 (±0.03)", sp.Address, share)
		}
	}

	// 2. Weighted [3, 1] -> 75% / 25% within 3%.
	bw := NewConsistentHash([]ServerSpec{
		{Address: "heavy:8080", Weight: 3},
		{Address: "light:8080", Weight: 1},
	})
	wCounts := map[string]int{}
	for i := 0; i < numKeys; i++ {
		s, err := bw.NextForKey(fmt.Sprintf("req-%d", i))
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		wCounts[s]++
	}
	heavyShare := float64(wCounts["heavy:8080"]) / float64(numKeys)
	lightShare := float64(wCounts["light:8080"]) / float64(numKeys)
	if math.Abs(heavyShare-0.75) > 0.03 || math.Abs(lightShare-0.25) > 0.03 {
		t.Fatalf("weighted [3,1] Maglev shares = heavy:%.4f light:%.4f; want 0.75/0.25 (±0.03)", heavyShare, lightShare)
	}

	// 3. Large tier (>64 configured slots -> M = 65537).
	specs80 := make([]ServerSpec, 80)
	for i := range specs80 {
		specs80[i] = ServerSpec{Address: fmt.Sprintf("node-%03d:80", i), Weight: 1}
	}
	b80 := NewConsistentHash(specs80)
	if gotM := len(b80.snap.Load().primaries.table); gotM != maglevLargeM {
		t.Fatalf("80-server table size = %d; want %d", gotM, maglevLargeM)
	}
	counts80 := make(map[string]int, 80)
	for i := 0; i < numKeys; i++ {
		s, err := b80.NextForKey(fmt.Sprintf("k-%d", i))
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		counts80[s]++
	}
	expected := 1.0 / 80.0
	for _, sp := range specs80 {
		share := float64(counts80[sp.Address]) / float64(numKeys)
		if math.Abs(share-expected) > 0.005 {
			t.Fatalf("80-server Maglev share for %s = %.4f; want %.4f (±0.005)", sp.Address, share, expected)
		}
	}
}

// TestMaglev_MinimalDisruption verifies removing 1 of 10 servers remaps ~10%
// (well under 15%) of keys, both via UpdateStatus(false) and UpdateServerSpecs.
func TestMaglev_MinimalDisruption(t *testing.T) {
	const numKeys = 100000
	specs := make([]ServerSpec, 10)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("backend-%02d:80", i), Weight: 1}
	}

	b := NewConsistentHash(specs)
	before := make([]string, numKeys)
	for i := 0; i < numKeys; i++ {
		s, err := b.NextForKey(fmt.Sprintf("session-%d", i))
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		before[i] = s
	}

	// Case 1: Mark 1 of 10 servers DOWN.
	b.UpdateStatus("backend-05:80", false)
	remappedDown := 0
	for i := 0; i < numKeys; i++ {
		s, err := b.NextForKey(fmt.Sprintf("session-%d", i))
		if err != nil {
			t.Fatalf("NextForKey after DOWN err: %v", err)
		}
		if s == "backend-05:80" {
			t.Fatal("routed key to DOWN backend-05:80")
		}
		if s != before[i] {
			remappedDown++
		}
	}
	pctDown := float64(remappedDown) / float64(numKeys)
	if pctDown < 0.08 || pctDown > 0.14 {
		t.Fatalf("remapped after marking 1/10 DOWN = %.2f%%; want ~10%% (<14%%)", pctDown*100)
	}

	// Case 2: Remove 1 of 10 servers via UpdateServerSpecs.
	reduced := append(append([]ServerSpec(nil), specs[:5]...), specs[6:]...)
	b.UpdateServerSpecs(reduced)
	remappedSpec := 0
	for i := 0; i < numKeys; i++ {
		s, err := b.NextForKey(fmt.Sprintf("session-%d", i))
		if err != nil {
			t.Fatalf("NextForKey after removal err: %v", err)
		}
		if s != before[i] {
			remappedSpec++
		}
	}
	pctSpec := float64(remappedSpec) / float64(numKeys)
	if pctSpec < 0.08 || pctSpec > 0.14 {
		t.Fatalf("remapped after removing 1/10 via UpdateServerSpecs = %.2f%%; want ~10%% (<14%%)", pctSpec*100)
	}
}

// TestMaglev_NextForKeyExcluding verifies deterministic exclusion probing and
// backup tier fallback.
func TestMaglev_NextForKeyExcluding(t *testing.T) {
	b := NewConsistentHash([]ServerSpec{
		{Address: "p1", Weight: 1},
		{Address: "p2", Weight: 1},
		{Address: "p3", Weight: 1},
		{Address: "b1", Weight: 1, Backup: true},
		{Address: "b2", Weight: 1, Backup: true},
	})

	for i := 0; i < 200; i++ {
		key := fmt.Sprintf("key-%d", i)
		first, err := b.NextForKey(key)
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		if first == "b1" || first == "b2" {
			t.Fatalf("picked backup %q while primaries healthy", first)
		}

		// Excluding first must deterministically pick a different primary.
		second, err := b.NextForKeyExcluding(key, []string{first})
		if err != nil {
			t.Fatalf("NextForKeyExcluding err: %v", err)
		}
		if second == first || second == "b1" || second == "b2" {
			t.Fatalf("second pick = %q (first=%q); want another primary", second, first)
		}
		secondAgain, err := b.NextForKeyExcluding(key, []string{first})
		if err != nil || secondAgain != second {
			t.Fatalf("NextForKeyExcluding not deterministic: %q vs %q (%v)", second, secondAgain, err)
		}

		// Excluding all 3 primaries must fall back to backups deterministically.
		bk, err := b.NextForKeyExcluding(key, []string{"p1", "p2", "p3"})
		if err != nil {
			t.Fatalf("NextForKeyExcluding(all primaries) err: %v", err)
		}
		if bk != "b1" && bk != "b2" {
			t.Fatalf("expected backup when all primaries excluded, got %q", bk)
		}
		bkAgain, _ := b.NextForKeyExcluding(key, []string{"p1", "p2", "p3"})
		if bkAgain != bk {
			t.Fatalf("backup NextForKeyExcluding not deterministic: %q vs %q", bk, bkAgain)
		}

		// Excluding all primaries AND all backups returns ErrNoServers.
		if _, err := b.NextForKeyExcluding(key, []string{"p1", "p2", "p3", "b1", "b2"}); !errors.Is(err, ErrNoServers) {
			t.Fatalf("expected ErrNoServers when all excluded, got %v", err)
		}
	}
}

// TestBackupServers_AllBalancers verifies primary/backup tier semantics and
// AllOut() behavior across ALL 5 balancers.
func TestBackupServers_AllBalancers(t *testing.T) {
	specs := []ServerSpec{
		{Address: "p1", Weight: 2, Backup: false},
		{Address: "p2", Weight: 1, Backup: false},
		{Address: "b1", Weight: 1, Backup: true},
	}

	for _, tc := range allSpecBalancers(specs) {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.b
			kb, isKeyed := b.(KeyedBalancer)

			pick := func(i int) (string, error) {
				if isKeyed {
					return kb.NextForKey(fmt.Sprintf("k-%d", i))
				}
				return b.Next()
			}
			pickExcl := func(i int, excl []string) (string, error) {
				if isKeyed {
					return kb.NextForKeyExcluding(fmt.Sprintf("k-%d", i), excl)
				}
				return b.NextExcluding(excl)
			}

			// 1. While primaries are healthy, backup is never picked.
			for i := 0; i < 100; i++ {
				s, err := pick(i)
				if err != nil {
					t.Fatalf("healthy primaries pick err: %v", err)
				}
				if s == "b1" {
					t.Fatal("picked backup b1 while primaries healthy")
				}
				// Also verify unkeyed Next() on ConsistentHash never picks backup.
				if s2, err := b.Next(); err != nil || s2 == "b1" {
					t.Fatalf("Next() = %q, %v while primaries healthy", s2, err)
				}
			}

			// 2. Retry excluding all primaries falls back to backup.
			for i := 0; i < 20; i++ {
				s, err := pickExcl(i, []string{"p1", "p2"})
				if err != nil || s != "b1" {
					t.Fatalf("pickExcl(all primaries) = %q, %v; want b1", s, err)
				}
				if s2, err := b.NextExcluding([]string{"p1", "p2"}); err != nil || s2 != "b1" {
					t.Fatalf("NextExcluding(all primaries) = %q, %v; want b1", s2, err)
				}
			}

			// 3. One primary DOWN: remaining primary still handles 100% traffic.
			b.UpdateStatus("p1", false)
			for i := 0; i < 50; i++ {
				s, err := pick(i)
				if err != nil || s != "p2" {
					t.Fatalf("p1 down: pick = %q, %v; want p2", s, err)
				}
			}

			// 4. All primaries active-DOWN: healthy backup serves traffic; AllOut() is false.
			b.UpdateStatus("p2", false)
			if b.AllOut() {
				t.Fatal("all primaries active-DOWN with healthy backup: AllOut() should be false")
			}
			for i := 0; i < 50; i++ {
				s, err := pick(i)
				if err != nil || s != "b1" {
					t.Fatalf("all primaries DOWN: pick = %q, %v; want b1", s, err)
				}
			}

			// 5. All servers active-DOWN -> ErrNoServers, AllOut() == false.
			b.UpdateStatus("b1", false)
			if b.AllOut() {
				t.Fatal("all servers active-DOWN: AllOut() should be false")
			}
			if _, err := pick(0); !errors.Is(err, ErrNoServers) {
				t.Fatalf("all servers DOWN: err = %v; want ErrNoServers", err)
			}

			// Restore all to UP.
			b.UpdateStatus("p1", true)
			b.UpdateStatus("p2", true)
			b.UpdateStatus("b1", true)

			// 6. All primaries passively ejected while backup is healthy:
			// healthy backup takes traffic and AllOut() stays false!
			b.Eject("p1", time.Hour)
			b.Eject("p2", time.Hour)
			if b.AllOut() {
				t.Fatal("primaries ejected with healthy backup: AllOut() should be false")
			}
			if b.IsHealthy("p1") || b.IsHealthy("p2") || !b.IsHealthy("b1") {
				t.Fatalf("unexpected health flags: p1=%v p2=%v b1=%v", b.IsHealthy("p1"), b.IsHealthy("p2"), b.IsHealthy("b1"))
			}
			for i := 0; i < 50; i++ {
				s, err := pick(i)
				if err != nil || s != "b1" {
					t.Fatalf("primaries ejected, backup healthy: pick = %q, %v; want b1", s, err)
				}
			}

			// 7. Now backup is ALSO passively ejected -> ALL up servers ejected -> AllOut() kicks in!
			// Under AllOut(), primaries are preferred first, and excluding primaries falls back to backup.
			b.Eject("b1", time.Hour)
			if !b.AllOut() {
				t.Fatal("all primaries AND backups ejected: AllOut() should be true")
			}
			if !b.IsHealthy("p1") || !b.IsHealthy("p2") || !b.IsHealthy("b1") {
				t.Fatal("under AllOut(), all up servers should report IsHealthy == true")
			}
			for i := 0; i < 50; i++ {
				s, err := pick(i)
				if err != nil || (s != "p1" && s != "p2") {
					t.Fatalf("under AllOut(): pick = %q, %v; want primary p1 or p2", s, err)
				}
			}
			if s, err := pickExcl(0, []string{"p1", "p2"}); err != nil || s != "b1" {
				t.Fatalf("under AllOut() excluding primaries: got %q, %v; want b1", s, err)
			}

			// 8. Primary recovers -> AllOut() turns false and traffic goes solely to p1.
			b.UpdateStatus("p1", true)
			if b.AllOut() {
				t.Fatal("p1 recovered: AllOut() should be false")
			}
			for i := 0; i < 50; i++ {
				s, err := pick(i)
				if err != nil || s != "p1" {
					t.Fatalf("p1 recovered while p2/b1 ejected: pick = %q, %v; want p1", s, err)
				}
			}
		})
	}
}

// TestSlowStart_AllBalancers verifies that when a weighted server recovers from
// DOWN or ejection with slow_start enabled, it initially receives a reduced
// traffic share and returns to full weight once slow_start has elapsed.
func TestSlowStart_AllBalancers(t *testing.T) {
	specs := []ServerSpec{
		{Address: "s1", Weight: 10},
		{Address: "s2", Weight: 10},
	}

	for _, tc := range allSpecBalancers(specs) {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.b
			b.SetSlowStart(180 * time.Millisecond)

			// Calling UpdateStatus(true) on an already-healthy server must NOT trigger slow-start.
			b.UpdateStatus("s1", true)

			measureShare := func(samples int) float64 {
				kb, isKeyed := b.(KeyedBalancer)
				s1Hits := 0
				// Track active connections for LeastConn/P2C during sampling, then release.
				active := make([]string, 0, samples)
				for i := 0; i < samples; i++ {
					var (
						s   string
						err error
					)
					if isKeyed {
						s, err = kb.NextForKey(fmt.Sprintf("ss-key-%d", i))
					} else {
						s, err = b.Next()
					}
					if err != nil {
						t.Fatalf("selection err: %v", err)
					}
					if tc.name == "leastconn" || tc.name == "p2c" {
						b.OnConnect(s)
						active = append(active, s)
					}
					if s == "s1" {
						s1Hits++
					}
				}
				for _, s := range active {
					b.OnDisconnect(s)
				}
				return float64(s1Hits) / float64(samples)
			}

			// Baseline before any outage: ~50%.
			baseShare := measureShare(2000)
			if math.Abs(baseShare-0.50) > 0.06 {
				t.Fatalf("baseline s1 share = %.3f; want ~0.50", baseShare)
			}

			// Mark s1 DOWN, then recover -> slow-start begins!
			b.UpdateStatus("s1", false)
			b.UpdateStatus("s1", true)

			// Immediately after recovery: effective weight of s1 is ~1 vs s2=10 -> ~9% (< 25%).
			earlyShare := measureShare(1000)
			if earlyShare >= 0.25 {
				t.Fatalf("early slow-start s1 share = %.3f; expected reduced share < 0.25", earlyShare)
			}
			if earlyShare <= 0.02 {
				t.Fatalf("early slow-start s1 share = %.3f; expected > 0.02 (effective weight >= 1)", earlyShare)
			}

			// Wait for slow_start to complete -> full weight (~50%) restored.
			time.Sleep(210 * time.Millisecond)
			fullShare := measureShare(2000)
			if math.Abs(fullShare-0.50) > 0.06 {
				t.Fatalf("post-slow-start s1 share = %.3f; want ~0.50", fullShare)
			}

			// Also verify slow-start triggers when passive ejection expires.
			b.Eject("s1", 30*time.Millisecond)
			time.Sleep(55 * time.Millisecond)
			postEjectEarly := measureShare(1000)
			if postEjectEarly >= 0.35 {
				t.Fatalf("post-ejection slow-start s1 share = %.3f; expected reduced share < 0.35", postEjectEarly)
			}
		})
	}
}

// TestUpdateServersAndSpecs_PreservesStateAllBalancers verifies UpdateServers
// retains weights, backup flags, and health/drain/ejection status for retained
// servers, and UpdateServerSpecs preserves status and cleans removed timers.
func TestUpdateServersAndSpecs_PreservesStateAllBalancers(t *testing.T) {
	initial := []ServerSpec{
		{Address: "s1", Weight: 5, Backup: false},
		{Address: "s2", Weight: 3, Backup: true},
	}

	for _, tc := range allSpecBalancers(initial) {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.b
			b.UpdateStatus("s1", false)
			b.Eject("s2", time.Hour)

			// UpdateServers keeps s1, s2 and adds s3.
			b.UpdateServers([]string{"s1", "s2", "s3"})

			gotSpecs := b.ServerSpecs()
			wantSpecs := []ServerSpec{
				{Address: "s1", Weight: 5, Backup: false},
				{Address: "s2", Weight: 3, Backup: true},
				{Address: "s3", Weight: 1, Backup: false},
			}
			if !reflect.DeepEqual(gotSpecs, wantSpecs) {
				t.Fatalf("ServerSpecs after UpdateServers = %+v; want %+v", gotSpecs, wantSpecs)
			}
			// Mutating returned slice must not affect internal state.
			gotSpecs[0].Weight = 999
			if b.ServerSpecs()[0].Weight != 5 {
				t.Fatal("ServerSpecs() exposed internal slice")
			}

			if b.IsHealthy("s1") {
				t.Fatal("UpdateServers wiped DOWN status on s1")
			}
			if b.IsHealthy("s2") {
				t.Fatal("UpdateServers wiped ejection on s2")
			}
			if !b.IsHealthy("s3") {
				t.Fatal("new server s3 should default healthy")
			}

			// UpdateServerSpecs normalizes Weight <= 0 to 1 and preserves s1 DOWN.
			b.UpdateServerSpecs([]ServerSpec{
				{Address: "s1", Weight: 0},
				{Address: "s4", Weight: -3, Backup: true},
			})
			gotSpecs2 := b.ServerSpecs()
			wantSpecs2 := []ServerSpec{
				{Address: "s1", Weight: 1, Backup: false},
				{Address: "s4", Weight: 1, Backup: true},
			}
			if !reflect.DeepEqual(gotSpecs2, wantSpecs2) {
				t.Fatalf("ServerSpecs after UpdateServerSpecs = %+v; want %+v", gotSpecs2, wantSpecs2)
			}
			if b.IsHealthy("s1") {
				t.Fatal("UpdateServerSpecs wiped DOWN status on s1")
			}
			if s, err := b.Next(); err != nil || s != "s4" {
				t.Fatalf("s1 DOWN, s4 backup UP: Next() = %q, %v; want s4", s, err)
			}
		})
	}
}

// TestNewBalancerFactory verifies algorithm dispatch in NewBalancer and NewBalancerSpecs.
func TestNewBalancerFactory(t *testing.T) {
	specs := []ServerSpec{{Address: "a", Weight: 2}, {Address: "b", Weight: 1}}
	if _, ok := NewBalancerSpecs("wrr", specs).(*RoundRobin); !ok {
		t.Fatal("wrr did not return *RoundRobin")
	}
	if _, ok := NewBalancerSpecs("leastconn", specs).(*LeastConn); !ok {
		t.Fatal("leastconn did not return *LeastConn")
	}
	if _, ok := NewBalancerSpecs("random", specs).(*Random); !ok {
		t.Fatal("random did not return *Random")
	}
	if _, ok := NewBalancerSpecs("p2c", specs).(*P2C); !ok {
		t.Fatal("p2c did not return *P2C")
	}
	if _, ok := NewBalancerSpecs("consistent_hash", specs).(*ConsistentHash); !ok {
		t.Fatal("consistent_hash did not return *ConsistentHash")
	}
	if _, ok := NewBalancer("maglev", []string{"a", "b"}).(*ConsistentHash); !ok {
		t.Fatal("NewBalancer(maglev) did not return *ConsistentHash")
	}
	if _, ok := NewBalancer("p2c", []string{"a", "b"}).(*P2C); !ok {
		t.Fatal("NewBalancer(p2c) did not return *P2C")
	}
}

// TestMaglev_ConcurrentRace exercises ConsistentHash under concurrent lookups,
// exclusions, health transitions, ejections, and slow-start refreshes.
func TestMaglev_ConcurrentRace(t *testing.T) {
	specs := []ServerSpec{
		{Address: "s1", Weight: 10},
		{Address: "s2", Weight: 10},
		{Address: "s3", Weight: 5},
		{Address: "b1", Weight: 1, Backup: true},
	}
	b := NewConsistentHash(specs)
	b.SetSlowStart(40 * time.Millisecond)

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				key := fmt.Sprintf("g%d-k%d", id, i%64)
				switch i % 4 {
				case 0:
					_, _ = b.NextForKey(key)
				case 1:
					_, _ = b.NextForKeyExcluding(key, []string{"s1"})
				case 2:
					_, _ = b.Next()
				case 3:
					_, _ = b.NextExcluding([]string{"s1", "s2"})
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			b.UpdateStatus("s1", i%2 == 0)
			if i%5 == 0 {
				b.Eject("s2", 5*time.Millisecond)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
}

// TestMaglev_LargeWeightCapping verifies huge server weights are scaled
// proportionally into <= maglevMaxSlots while preserving weight ratios.
func TestMaglev_LargeWeightCapping(t *testing.T) {
	b := NewConsistentHash([]ServerSpec{
		{Address: "a:80", Weight: 100000},
		{Address: "b:80", Weight: 50000},
	})
	const n = 20000
	aHits := 0
	for i := 0; i < n; i++ {
		s, err := b.NextForKey(fmt.Sprintf("cap-%d", i))
		if err != nil {
			t.Fatalf("NextForKey err: %v", err)
		}
		if s == "a:80" {
			aHits++
		}
	}
	share := float64(aHits) / float64(n)
	if math.Abs(share-2.0/3.0) > 0.03 {
		t.Fatalf("capped large weights share = %.4f; want ~0.6667 (±0.03)", share)
	}
}

// TestEjectTimers_SingleTrackedAllNewBalancers verifies P2C and ConsistentHash
// maintain at most one active timer per ejected server and clean up on recovery/removal.
func TestEjectTimers_SingleTrackedAllNewBalancers(t *testing.T) {
	p2c := NewP2C([]ServerSpec{{Address: "s1", Weight: 1}, {Address: "s2", Weight: 1}})
	for i := 0; i < 50; i++ {
		p2c.Eject("s1", time.Hour)
	}
	p2c.mu.RLock()
	n := len(p2c.ejectTimers)
	p2c.mu.RUnlock()
	if n != 1 {
		t.Fatalf("P2C expected 1 timer for s1, got %d", n)
	}
	p2c.UpdateStatus("s1", true)
	p2c.mu.RLock()
	n = len(p2c.ejectTimers)
	p2c.mu.RUnlock()
	if n != 0 {
		t.Fatalf("P2C UpdateStatus(true) left %d timers", n)
	}
	p2c.Eject("s2", time.Hour)
	p2c.UpdateServerSpecs([]ServerSpec{{Address: "s1", Weight: 1}})
	p2c.mu.RLock()
	n = len(p2c.ejectTimers)
	p2c.mu.RUnlock()
	if n != 0 {
		t.Fatalf("P2C UpdateServerSpecs left %d timers for removed server", n)
	}

	ch := NewConsistentHash([]ServerSpec{{Address: "s1", Weight: 1}, {Address: "s2", Weight: 1}})
	for i := 0; i < 50; i++ {
		ch.Eject("s1", time.Hour)
	}
	ch.mu.RLock()
	n = len(ch.ejectTimers)
	ch.mu.RUnlock()
	if n != 1 {
		t.Fatalf("ConsistentHash expected 1 timer for s1, got %d", n)
	}
	ch.UpdateStatus("s1", true)
	ch.mu.RLock()
	n = len(ch.ejectTimers)
	ch.mu.RUnlock()
	if n != 0 {
		t.Fatalf("ConsistentHash UpdateStatus(true) left %d timers", n)
	}
	ch.Eject("s2", time.Hour)
	ch.UpdateServerSpecs([]ServerSpec{{Address: "s1", Weight: 1}})
	ch.mu.RLock()
	n = len(ch.ejectTimers)
	ch.mu.RUnlock()
	if n != 0 {
		t.Fatalf("ConsistentHash UpdateServerSpecs left %d timers for removed server", n)
	}
}

// --- Benchmarks (verify 0 allocs/op on hot paths) ---

func BenchmarkRoundRobin_Next(b *testing.B) {
	bal := NewRoundRobin([]string{"s1:80", "s2:80", "s3:80", "s4:80"})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.Next()
	}
}

func BenchmarkWeightedRoundRobin_Next(b *testing.B) {
	bal := NewWeightedRoundRobin([]ServerSpec{
		{Address: "s1:80", Weight: 5},
		{Address: "s2:80", Weight: 3},
		{Address: "s3:80", Weight: 1},
		{Address: "s4:80", Weight: 1},
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.Next()
	}
}

func BenchmarkWeightedRoundRobin_NextExcluding(b *testing.B) {
	bal := NewWeightedRoundRobin([]ServerSpec{
		{Address: "s1:80", Weight: 5},
		{Address: "s2:80", Weight: 3},
		{Address: "s3:80", Weight: 1},
		{Address: "s4:80", Weight: 1},
	})
	excl := []string{"s2:80"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.NextExcluding(excl)
	}
}

func BenchmarkWeightedRandom_Next(b *testing.B) {
	bal := NewRandomSpecs([]ServerSpec{
		{Address: "s1:80", Weight: 5},
		{Address: "s2:80", Weight: 3},
		{Address: "s3:80", Weight: 1},
		{Address: "s4:80", Weight: 1},
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.Next()
	}
}

func BenchmarkWeightedLeastConn_Next(b *testing.B) {
	bal := NewLeastConnSpecs([]ServerSpec{
		{Address: "s1:80", Weight: 5},
		{Address: "s2:80", Weight: 3},
		{Address: "s3:80", Weight: 1},
		{Address: "s4:80", Weight: 1},
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.Next()
	}
}

func BenchmarkP2C_Next(b *testing.B) {
	specs := make([]ServerSpec, 16)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("10.0.0.%d:80", i+1), Weight: (i % 4) + 1}
	}
	bal := NewP2C(specs)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.Next()
	}
}

func BenchmarkP2C_NextExcluding(b *testing.B) {
	specs := make([]ServerSpec, 16)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("10.0.0.%d:80", i+1), Weight: (i % 4) + 1}
	}
	bal := NewP2C(specs)
	excl := []string{"10.0.0.1:80", "10.0.0.2:80"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.NextExcluding(excl)
	}
}

func BenchmarkConsistentHash_NextForKey(b *testing.B) {
	specs := make([]ServerSpec, 10)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("10.0.0.%d:80", i+1), Weight: 1}
	}
	bal := NewConsistentHash(specs)
	key := "203.0.113.42"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.NextForKey(key)
	}
}

func BenchmarkConsistentHash_NextForKeyExcluding(b *testing.B) {
	specs := make([]ServerSpec, 10)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("10.0.0.%d:80", i+1), Weight: 1}
	}
	bal := NewConsistentHash(specs)
	key := "203.0.113.42"
	first, _ := bal.NextForKey(key)
	excl := []string{first}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.NextForKeyExcluding(key, excl)
	}
}

func BenchmarkConsistentHash_NextForKey_LargeM(b *testing.B) {
	specs := make([]ServerSpec, 100)
	for i := range specs {
		specs[i] = ServerSpec{Address: fmt.Sprintf("10.0.1.%d:80", i+1), Weight: 1}
	}
	bal := NewConsistentHash(specs)
	key := "203.0.113.42"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bal.NextForKey(key)
	}
}
