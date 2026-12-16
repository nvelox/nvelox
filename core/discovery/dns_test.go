package discovery

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"nvelox/core/logging"
	"nvelox/lb"
)

func init() {
	logging.Init("debug", "", "")
}

func TestDNSResolver_IPAddresses(t *testing.T) {
	// IP addresses should pass through unchanged
	var result []string
	var mu sync.Mutex

	resolver := NewDNSResolver("test", []string{"10.0.0.1:80", "10.0.0.2:80"}, 100*time.Millisecond, true, func(servers []string) {
		mu.Lock()
		result = servers
		mu.Unlock()
	})
	resolver.Start()
	defer resolver.Stop()

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(result) != 2 {
		t.Errorf("expected 2 servers, got %d", len(result))
	}
}

func TestDNSResolver_Localhost(t *testing.T) {
	// "localhost" should resolve to 127.0.0.1 or ::1
	var result []string
	var mu sync.Mutex

	resolver := NewDNSResolver("test", []string{"localhost:80"}, 100*time.Millisecond, true, func(servers []string) {
		mu.Lock()
		result = servers
		mu.Unlock()
	})
	resolver.Start()
	defer resolver.Stop()

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(result) == 0 {
		t.Error("expected at least one resolved address for localhost")
	}
}

func TestDNSResolver_NoChange_NoCallback(t *testing.T) {
	callCount := 0
	var mu sync.Mutex

	resolver := NewDNSResolver("test", []string{"10.0.0.1:80"}, 50*time.Millisecond, true, func(servers []string) {
		mu.Lock()
		callCount++
		mu.Unlock()
	})
	resolver.Start()
	defer resolver.Stop()

	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	// Should only be called once (initial resolve), not on every tick since IPs don't change
	if callCount != 1 {
		t.Errorf("expected 1 callback (no change), got %d", callCount)
	}
}

func TestIsPrivateOrLoopback(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		// Loopback
		{"127.0.0.1", true},
		{"127.255.255.254", true},
		{"::1", true},
		// RFC1918
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.1", true},
		// CGNAT (net.IP.IsPrivate misses this one)
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"100.128.0.1", false}, // outside 100.64/10
		// Link-local
		{"169.254.1.1", true},
		{"fe80::1", true},
		// Unspecified
		{"0.0.0.0", true},
		{"::", true},
		// Public
		{"8.8.8.8", false},
		{"172.32.0.1", false},     // outside 172.16/12
		{"100.63.255.255", false}, // outside CGNAT
		{"2001:4860:4860::8888", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := isPrivateOrLoopback(ip); got != c.want {
			t.Errorf("isPrivateOrLoopback(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

// TestDNSResolver_RejectPrivateIPs verifies that with allowPrivateIPs=false
// a configured private IP is dropped from the resolved set.
// DNS-rebinding scenarios (attacker-controlled hostname → 127.0.0.1)
// take the same code path.
func TestDNSResolver_RejectPrivateIPs(t *testing.T) {
	var result []string
	var mu sync.Mutex

	r := NewDNSResolver("public-backend",
		[]string{"8.8.8.8:53", "10.0.0.1:80", "127.0.0.1:80"},
		100*time.Millisecond, false,
		func(servers []string) {
			mu.Lock()
			result = servers
			mu.Unlock()
		})
	r.Start()
	defer r.Stop()

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(result) != 1 {
		t.Fatalf("expected 1 resolved (only 8.8.8.8), got %d: %v", len(result), result)
	}
	if result[0] != "8.8.8.8:53" {
		t.Errorf("expected 8.8.8.8:53 survived, got %q", result[0])
	}
}

func TestDNSResolver_AllowPrivateIPs(t *testing.T) {
	var result []string
	var mu sync.Mutex

	r := NewDNSResolver("internal",
		[]string{"10.0.0.1:80", "192.168.1.5:443"},
		100*time.Millisecond, true,
		func(servers []string) {
			mu.Lock()
			result = servers
			mu.Unlock()
		})
	r.Start()
	defer r.Stop()

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(result) != 2 {
		t.Errorf("allow_private_ips=true: expected 2 resolved, got %d: %v", len(result), result)
	}
}

func TestIsPrivateOrLoopback_ExtendedRanges(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"0.0.0.1", true},            // 0.0.0.0/8
		{"0.255.255.254", true},      // 0.0.0.0/8
		{"64:ff9b::1", true},         // NAT64 well-known
		{"64:ff9b::127.0.0.1", true}, // NAT64 wrapping loopback
		{"64:ff9b:1::1", true},       // NAT64 local-use
		{"224.0.0.1", true},          // IPv4 multicast
		{"239.255.255.250", true},    // IPv4 multicast
		{"ff02::1", true},            // IPv6 multicast
		{"ff0e::1", true},            // IPv6 global multicast
		{"198.18.0.1", true},         // benchmarking
		{"198.19.255.254", true},     // benchmarking
		{"240.0.0.1", true},          // reserved
		{"255.255.255.255", true},    // broadcast
		{"::ffff:100.64.0.1", true},  // IPv4-mapped CGNAT
		{"::ffff:0.0.0.1", true},     // IPv4-mapped 0/8
		{"198.17.255.255", false},    // public just below 198.18/15
		{"198.20.0.1", false},        // public just above 198.18/15
		{"1.1.1.1", false},           // public
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := isPrivateOrLoopback(ip); got != c.want {
			t.Errorf("isPrivateOrLoopback(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestDNSResolver_IPv6JoinHostPort(t *testing.T) {
	done := make(chan []string, 1)
	r := NewDNSResolver("ipv6-backend", []string{"dual.example:443"}, time.Hour, false, func(servers []string) {
		select {
		case done <- servers:
		default:
		}
	})
	r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("2001:4860:4860::8888")},
			{IP: net.ParseIP("8.8.8.8")},
			{IP: net.ParseIP("64:ff9b::1")}, // NAT64 must be dropped
		}, nil
	}
	r.Start()
	defer r.Stop()

	select {
	case got := <-done:
		if len(got) != 2 {
			t.Fatalf("expected 2 addresses, got %v", got)
		}
		if got[0] != "8.8.8.8:443" || got[1] != "[2001:4860:4860::8888]:443" {
			t.Errorf("unexpected resolved IPv6/IPv4 list: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for IPv6 resolve")
	}
}

func TestDNSResolver_FailureNoRawHostnameFallbackWhenPrivateDisallowed(t *testing.T) {
	done := make(chan []string, 1)
	r := NewDNSResolver("strict-backend", []string{"unresolvable.example:80"}, time.Hour, false, func(servers []string) {
		select {
		case done <- servers:
		default:
		}
	})
	r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return nil, errors.New("temporary dns failure")
	}
	r.Start()
	defer r.Stop()

	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("expected empty server list on DNS failure with allowPrivateIPs=false, got %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for initial update")
	}
}

func TestDNSResolver_StartNonBlockingAndStopCancelsLookup(t *testing.T) {
	lookupStarted := make(chan struct{})
	lookupCancelled := make(chan struct{})

	r := NewDNSResolver("slow-dns", []string{"slow.example:80"}, time.Hour, false, nil)
	r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		close(lookupStarted)
		<-ctx.Done()
		close(lookupCancelled)
		return nil, ctx.Err()
	}

	start := time.Now()
	r.Start()
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Start() blocked for %v; must not block on DNS", elapsed)
	}

	select {
	case <-lookupStarted:
	case <-time.After(time.Second):
		t.Fatal("lookup did not start")
	}

	r.Stop()
	r.Stop() // double Stop must not panic

	select {
	case <-lookupCancelled:
	case <-time.After(time.Second):
		t.Fatal("Stop() did not cancel in-flight DNS lookup")
	}
}

func TestDNSResolverSpecs_WeightAndBackupInheritanceAndIPv6(t *testing.T) {
	done := make(chan []lb.ServerSpec, 1)
	targets := []lb.ServerSpec{
		{Address: "primary.example:8443", Weight: 5, Backup: false},
		{Address: "backup.example:8443", Weight: 2, Backup: true},
		{Address: "1.1.1.1:8443", Weight: 7, Backup: false},
		{Address: "[2606:4700:4700::1111]:8443", Weight: 3, Backup: true},
		{Address: "10.0.0.5:8443", Weight: 9, Backup: false}, // private IP must be dropped
	}
	r := NewDNSResolverSpecs("weighted-be", targets, time.Hour, false, func(specs []lb.ServerSpec) {
		select {
		case done <- specs:
		default:
		}
	})
	r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "primary.example":
			return []net.IPAddr{
				{IP: net.ParseIP("8.8.8.8")},
				{IP: net.ParseIP("2001:4860:4860::8888")},
				{IP: net.ParseIP("127.0.0.1")}, // loopback must be dropped
			}, nil
		case "backup.example":
			return []net.IPAddr{
				{IP: net.ParseIP("8.8.4.4")},
				{IP: net.ParseIP("2001:4860:4860::8844")},
			}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	}
	r.Start()
	defer r.Stop()

	select {
	case got := <-done:
		want := []lb.ServerSpec{
			{Address: "1.1.1.1:8443", Weight: 7, Backup: false},
			{Address: "8.8.4.4:8443", Weight: 2, Backup: true},
			{Address: "8.8.8.8:8443", Weight: 5, Backup: false},
			{Address: "[2001:4860:4860::8844]:8443", Weight: 2, Backup: true},
			{Address: "[2001:4860:4860::8888]:8443", Weight: 5, Backup: false},
			{Address: "[2606:4700:4700::1111]:8443", Weight: 3, Backup: true},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("resolved specs mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for spec resolve")
	}
}

func TestDNSResolverSpecs_DeduplicatePreferPrimaryAndHighestWeight(t *testing.T) {
	// Test both orderings (backup before primary and primary before backup)
	// to verify deduplication is order-independent.
	cases := []struct {
		name    string
		targets []lb.ServerSpec
	}{
		{
			name: "backup-then-primary",
			targets: []lb.ServerSpec{
				{Address: "backup.example:80", Weight: 10, Backup: true},
				{Address: "primary.example:80", Weight: 4, Backup: false},
				{Address: "9.9.9.9:80", Weight: 3, Backup: true},
				{Address: "9.9.9.9:80", Weight: 6, Backup: true},
			},
		},
		{
			name: "primary-then-backup",
			targets: []lb.ServerSpec{
				{Address: "primary.example:80", Weight: 4, Backup: false},
				{Address: "backup.example:80", Weight: 10, Backup: true},
				{Address: "9.9.9.9:80", Weight: 6, Backup: true},
				{Address: "9.9.9.9:80", Weight: 3, Backup: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan []lb.ServerSpec, 1)
			r := NewDNSResolverSpecs("dedup-be", tc.targets, time.Hour, false, func(specs []lb.ServerSpec) {
				select {
				case done <- specs:
				default:
				}
			})
			r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
				// Both hostnames resolve to the same IPv4 and IPv6 addresses.
				return []net.IPAddr{
					{IP: net.ParseIP("8.8.8.8")},
					{IP: net.ParseIP("2001:4860:4860::8888")},
				}, nil
			}
			r.Start()
			defer r.Stop()

			select {
			case got := <-done:
				want := []lb.ServerSpec{
					{Address: "8.8.8.8:80", Weight: 10, Backup: false},
					{Address: "9.9.9.9:80", Weight: 6, Backup: true},
					{Address: "[2001:4860:4860::8888]:80", Weight: 10, Backup: false},
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("dedup mismatch:\ngot:  %+v\nwant: %+v", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for dedup resolve")
			}
		})
	}
}

func TestDNSResolverSpecs_DynamicChangeAndFallback(t *testing.T) {
	updates := make(chan []lb.ServerSpec, 4)
	var mu sync.Mutex
	ips := []net.IPAddr{{IP: net.ParseIP("10.0.0.1")}}

	targets := []lb.ServerSpec{
		{Address: "svc.internal:9000", Weight: 0, Backup: false}, // weight <= 0 normalized to 1
		{Address: "fail.internal:9000", Weight: 4, Backup: true},
	}
	r := NewDNSResolverSpecs("dyn-specs", targets, 30*time.Millisecond, true, func(specs []lb.ServerSpec) {
		updates <- specs
	})
	r.lookupFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "fail.internal" {
			return nil, errors.New("nxdomain")
		}
		mu.Lock()
		defer mu.Unlock()
		out := make([]net.IPAddr, len(ips))
		copy(out, ips)
		return out, nil
	}
	r.Start()
	defer r.Stop()

	select {
	case got := <-updates:
		want := []lb.ServerSpec{
			{Address: "10.0.0.1:9000", Weight: 1, Backup: false},
			{Address: "fail.internal:9000", Weight: 4, Backup: true},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("initial specs = %+v, want %+v", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for initial update")
	}

	// Mutate resolved IPs and verify second callback fires with inherited weight.
	mu.Lock()
	ips = []net.IPAddr{
		{IP: net.ParseIP("10.0.0.1")},
		{IP: net.ParseIP("10.0.0.2")},
	}
	mu.Unlock()

	select {
	case got := <-updates:
		want := []lb.ServerSpec{
			{Address: "10.0.0.1:9000", Weight: 1, Backup: false},
			{Address: "10.0.0.2:9000", Weight: 1, Backup: false},
			{Address: "fail.internal:9000", Weight: 4, Backup: true},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("updated specs = %+v, want %+v", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for second update")
	}
}
