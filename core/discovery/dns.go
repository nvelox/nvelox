package discovery

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"nvelox/core/logging"
)

const defaultLookupTimeout = 5 * time.Second

// blockedPrefixes enumerates non-public IP prefixes beyond Go's standard
// IsPrivate / IsLoopback / IsLinkLocalUnicast / IsLinkLocalMulticast /
// IsMulticast / IsUnspecified checks.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT
	netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved / broadcast
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 NAT64 local-use
	netip.MustParsePrefix("100::/64"),       // RFC 6666 discard-only
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// DNSResolver periodically resolves hostnames in backend server lists
// and calls onUpdate when the resolved IP list changes.
type DNSResolver struct {
	backendName     string
	servers         []string // original server list (may contain hostnames)
	interval        time.Duration
	lookupTimeout   time.Duration
	allowPrivateIPs bool // if false, reject resolved IPs in private/loopback/link-local ranges
	onUpdate        func(servers []string)
	lastResult      string // sorted joined list for change detection
	hasResolved     bool
	ctx             context.Context
	cancel          context.CancelFunc
	stopOnce        sync.Once
	lookupFunc      func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NewDNSResolver creates a resolver for the given backend servers.
// allowPrivateIPs: if false (default / recommended for public backends),
// resolved IPs in RFC1918, loopback (127/8, ::1), link-local (169.254/16,
// fe80::/10), CGNAT (100.64/10), NAT64, multicast, and reserved ranges are
// dropped to prevent SSRF when backend hostnames are attacker-controlled.
func NewDNSResolver(backendName string, servers []string, interval time.Duration, allowPrivateIPs bool, onUpdate func(servers []string)) *DNSResolver {
	ctx, cancel := context.WithCancel(context.Background())
	return &DNSResolver{
		backendName:     backendName,
		servers:         servers,
		interval:        interval,
		lookupTimeout:   defaultLookupTimeout,
		allowPrivateIPs: allowPrivateIPs,
		onUpdate:        onUpdate,
		ctx:             ctx,
		cancel:          cancel,
		lookupFunc:      net.DefaultResolver.LookupIPAddr,
	}
}

// isPrivateOrLoopback reports whether an IP is in a range that should not
// be reached over the public internet. The list is deliberately broad:
// loopback, RFC1918, link-local, CGNAT, unique-local IPv6, NAT64, multicast,
// 0.0.0.0/8, 198.18.0.0/15, and 240.0.0.0/4.
func isPrivateOrLoopback(ip net.IP) bool {
	if len(ip) == 0 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsPrivate() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Start begins periodic DNS resolution without blocking on DNS I/O.
func (r *DNSResolver) Start() {
	interval := r.interval
	if interval <= 0 {
		interval = 30 * time.Second
	}

	go func() {
		// Perform initial resolve asynchronously so Start never blocks
		// startup or config reloads on a slow/unresponsive DNS server.
		r.resolve()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				r.resolve()
			}
		}
	}()

	logging.Info("[DNS] Resolver started for %s (interval: %v)", r.backendName, interval)
}

// Stop halts the resolver and cancels any in-flight DNS lookup.
func (r *DNSResolver) Stop() {
	r.stopOnce.Do(func() {
		r.cancel()
	})
}

func (r *DNSResolver) resolve() {
	if r.ctx.Err() != nil {
		return
	}
	var resolved []string
	timeout := r.lookupTimeout
	if timeout <= 0 {
		timeout = defaultLookupTimeout
	}
	lookup := r.lookupFunc
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}

	for _, server := range r.servers {
		if r.ctx.Err() != nil {
			return
		}
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			// No port — try as hostname or bare IP
			host = strings.TrimSuffix(strings.TrimPrefix(server, "["), "]")
			port = ""
		}

		// Check if host is already an IP. We still enforce the private-IP
		// policy so operators can't accidentally bypass it by pre-resolving.
		if ip := net.ParseIP(host); ip != nil {
			if !r.allowPrivateIPs && isPrivateOrLoopback(ip) {
				logging.Warn("[DNS] Backend %s: rejecting configured private/loopback IP %s (set allow_private_ips to override)",
					r.backendName, ip)
				continue
			}
			resolved = append(resolved, server)
			continue
		}

		// Resolve hostname with a bounded timeout cancelled on Stop().
		ctx, cancel := context.WithTimeout(r.ctx, timeout)
		ipAddrs, err := lookup(ctx, host)
		cancel()
		if err != nil {
			if r.ctx.Err() != nil {
				return
			}
			logging.Warn("[DNS] Failed to resolve %s: %v", host, err)
			if r.allowPrivateIPs {
				resolved = append(resolved, server) // keep original only when private IPs are permitted
			}
			continue
		}

		for _, ipAddr := range ipAddrs {
			ip := ipAddr.IP
			if !r.allowPrivateIPs && isPrivateOrLoopback(ip) {
				// Possible DNS rebinding / SSRF vector — a public hostname
				// resolving to a private IP. Drop and warn.
				logging.Warn("[DNS] Backend %s: rejecting resolved private/loopback IP %s (host %s)",
					r.backendName, ip.String(), host)
				continue
			}
			ipStr := ip.String()
			if port != "" {
				resolved = append(resolved, net.JoinHostPort(ipStr, port))
			} else {
				resolved = append(resolved, ipStr)
			}
		}
	}

	if r.ctx.Err() != nil {
		return
	}

	// Sort for stable comparison
	sort.Strings(resolved)
	result := strings.Join(resolved, ",")

	if !r.hasResolved || result != r.lastResult {
		r.hasResolved = true
		r.lastResult = result
		logging.Info("[DNS] Backend %s resolved to: %v", r.backendName, resolved)
		if r.onUpdate != nil {
			r.onUpdate(resolved)
		}
	}
}
