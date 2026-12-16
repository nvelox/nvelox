package lb

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestUpdateServers_PreservesStatus(t *testing.T) {
	eachBalancer(t, func(t *testing.T, b Balancer) {
		b.UpdateStatus("s1", false)
		b.MarkDraining("s2")
		if b.IsHealthy("s1") || b.IsHealthy("s2") {
			t.Fatal("expected s1 and s2 unhealthy before UpdateServers")
		}

		// DNS refresh keeps s1 and s2, adds s3.
		b.UpdateServers([]string{"s1", "s2", "s3"})

		if b.IsHealthy("s1") {
			t.Fatal("UpdateServers wiped DOWN status on s1")
		}
		if b.IsHealthy("s2") {
			t.Fatal("UpdateServers wiped drained status on s2")
		}
		if !b.IsHealthy("s3") {
			t.Fatal("new server s3 should default to healthy")
		}
		for i := 0; i < 10; i++ {
			got, err := b.Next()
			if err != nil || got != "s3" {
				t.Fatalf("Next() = %q, %v; want s3", got, err)
			}
		}
	})
}

func TestNext_ReturnsErrNoServers(t *testing.T) {
	eachBalancer(t, func(t *testing.T, b Balancer) {
		b.UpdateStatus("s1", false)
		b.UpdateStatus("s2", false)
		_, err := b.Next()
		if !errors.Is(err, ErrNoServers) {
			t.Fatalf("Next() err = %v; want ErrNoServers", err)
		}
	})
}

func TestRoundRobin_NextExcluding_NoSpuriousErrUnderConcurrency(t *testing.T) {
	b := NewRoundRobin([]string{"s1", "s2", "s3", "s4"})
	exclude := []string{"s1", "s2", "s3"}
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				got, err := b.NextExcluding(exclude)
				if err != nil || got != "s4" {
					select {
					case errCh <- errors.New("spurious failure or wrong server: " + got):
					default:
					}
					return
				}
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestEject_ReplacesAndStopsTimers(t *testing.T) {
	b := NewRoundRobin([]string{"s1", "s2"})
	for i := 0; i < 50; i++ {
		b.Eject("s1", time.Hour)
	}
	b.mu.RLock()
	n := len(b.ejectTimers)
	b.mu.RUnlock()
	if n != 1 {
		t.Fatalf("expected 1 tracked timer for s1, got %d", n)
	}

	b.UpdateStatus("s1", true)
	b.mu.RLock()
	n = len(b.ejectTimers)
	b.mu.RUnlock()
	if n != 0 {
		t.Fatalf("UpdateStatus(true) did not clear ejection timer, got %d", n)
	}

	b.Eject("s2", time.Hour)
	b.UpdateServers([]string{"s1"})
	b.mu.RLock()
	n = len(b.ejectTimers)
	b.mu.RUnlock()
	if n != 0 {
		t.Fatalf("UpdateServers did not clear removed server timer, got %d", n)
	}
}

func TestLeastConn_TieBreakingDistributesEvenly(t *testing.T) {
	b := NewLeastConn([]string{"s1", "s2", "s3"})
	counts := make(map[string]int)
	for i := 0; i < 30; i++ {
		got, err := b.Next()
		if err != nil {
			t.Fatalf("Next() err: %v", err)
		}
		counts[got]++
	}
	for _, s := range []string{"s1", "s2", "s3"} {
		if counts[s] != 10 {
			t.Fatalf("expected even tie-breaking (10 each), got %v", counts)
		}
	}
}
