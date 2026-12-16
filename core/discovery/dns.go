package discovery

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"nvelox/core/logging"
	"nvelox/lb"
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
	targets         []lb.ServerSpec // original target list (may contain hostnames)
	interval        time.Duration
	lookupTimeout   time.Duration
	allowPrivateIPs bool // if false, reject resolved IPs in private/loopback/link-local ranges
	onUpdate        func(servers []string)
	onUpdateSpecs   func(specs []lb.ServerSpec)
	lastResult      string // sorted joined list for change detection
	hasResolved     bool
	ctx             context.Context
	cancel          context.CancelFunc
	stopOnce        sync.Once
	lookupFunc      func(ctx context.Context, host string) ([]net.IPAddr, error)
}

func normSpecWeight(w int) int {
	if w <= 0 {
		return 1
	}
	return w
}

// NewDNSResolver creates a resolver for the given backend servers.
// allowPrivateIPs: if false (default / recommended for public backends),
// resolved IPs in RFC1918, loopback (127/8, ::1), link-local (169.254/16,
// fe80::/10), CGNAT (100.64/10), NAT64, multicast, and reserved ranges are
// dropped to prevent SSRF when backend hostnames are attacker-controlled.
func NewDNSResolver(backendName string, servers []string, interval time.Duration, allowPrivateIPs bool, onUpdate func(servers []string)) *DNSResolver {
	targets := make([]lb.ServerSpec, len(servers))
	for i, s := range servers {
		targets[i] = lb.ServerSpec{Address: s, Weight: 1}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &DNSResolver{
		backendName:     backendName,
		targets:         targets,
		interval:        interval,
		lookupTimeout:   defaultLookupTimeout,
		allowPrivateIPs: allowPrivateIPs,
		onUpdate:        onUpdate,
		ctx:             ctx,
		cancel:          cancel,
		lookupFunc:      net.DefaultResolver.LookupIPAddr,
	}
}

// NewDNSResolverSpecs creates a resolver for weighted/backup backend targets.
// Every resolved IP:port inherits its parent target's Weight and Backup flag,
// literal IPs preserve their exact Weight and Backup flag, and duplicate
// resolved addresses are deduplicated (preferring primary over backup and
// keeping the highest weight).
func NewDNSResolverSpecs(name string, targets []lb.ServerSpec, interval time.Duration, allowPrivateIPs bool, onUpdate func([]lb.ServerSpec)) *DNSResolver {
	copied := make([]lb.ServerSpec, len(targets))
	for i, t := range targets {
		copied[i] = lb.ServerSpec{
			Address: t.Address,
			Weight:  normSpecWeight(t.Weight),
			Backup:  t.Backup,
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &DNSResolver{
		backendName:     name,
		targets:         copied,
		interval:        interval,
		lookupTimeout:   defaultLookupTimeout,
		allowPrivateIPs: allowPrivateIPs,
		onUpdateSpecs:   onUpdate,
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
	timeout := r.lookupTimeout
	if timeout <= 0 {
		timeout = defaultLookupTimeout
	}
	lookup := r.lookupFunc
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}

	byAddr := make(map[string]lb.ServerSpec, len(r.targets))
	addSpec := func(sp lb.ServerSpec) {
		sp.Weight = normSpecWeight(sp.Weight)
		if existing, ok := byAddr[sp.Address]; ok {
			// Prefer primary over backup and keep highest weight.
			if existing.Backup && !sp.Backup {
				existing.Backup = false
			}
			if sp.Weight > existing.Weight {
				existing.Weight = sp.Weight
			}
			byAddr[sp.Address] = existing
			return
		}
		byAddr[sp.Address] = sp
	}

	for _, target := range r.targets {
		if r.ctx.Err() != nil {
			return
		}
		server := target.Address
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
			addSpec(target)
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
				addSpec(target) // keep original only when private IPs are permitted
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
			addr := ip.String()
			if port != "" {
				addr = net.JoinHostPort(addr, port)
			}
			addSpec(lb.ServerSpec{
				Address: addr,
				Weight:  target.Weight,
				Backup:  target.Backup,
			})
		}
	}

	if r.ctx.Err() != nil {
		return
	}

	// Sort for stable comparison and deterministic callback ordering.
	resolvedSpecs := make([]lb.ServerSpec, 0, len(byAddr))
	for _, sp := range byAddr {
		resolvedSpecs = append(resolvedSpecs, sp)
	}
	sort.Slice(resolvedSpecs, func(i, j int) bool {
		return resolvedSpecs[i].Address < resolvedSpecs[j].Address
	})

	addrs := make([]string, len(resolvedSpecs))
	var sig strings.Builder
	for i, sp := range resolvedSpecs {
		addrs[i] = sp.Address
		if i > 0 {
			sig.WriteByte(',')
		}
		sig.WriteString(sp.Address)
		sig.WriteByte('|')
		sig.WriteString(strconv.Itoa(sp.Weight))
		sig.WriteByte('|')
		if sp.Backup {
			sig.WriteByte('1')
		} else {
			sig.WriteByte('0')
		}
	}
	result := sig.String()

	if !r.hasResolved || result != r.lastResult {
		r.hasResolved = true
		r.lastResult = result
		logging.Info("[DNS] Backend %s resolved to: %v", r.backendName, addrs)
		if r.onUpdateSpecs != nil {
			r.onUpdateSpecs(resolvedSpecs)
		}
		if r.onUpdate != nil {
			r.onUpdate(addrs)
		}
	}
}
