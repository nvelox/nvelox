package httpproxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/core/servegate"
	"nvelox/core/tlsutil"

	"github.com/nvelox/ngx/web"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// BindGroup owns one listening socket and dispatches requests to one or more
// Sites. A "Site" today is an *HTTPServer — the per-listener bundle of
// routes, ACL, headers, error pages, etc.
//
// In Phase B (this commit) every BindGroup has exactly one Site, which means
// behaviour is identical to the pre-refactor single-listener world. Phase C
// adds multi-cert SNI dispatch for groups with multiple HTTPS sites. Phase D
// adds Host-header dispatch so the right Site handles each request.
type BindGroup struct {
	proxyWarned atomic.Int64 // when a refused relay connection was last logged (unix nanos)
	addr        string
	protocol    string // "http" or "https"
	httpServer  *http.Server
	http3Server *http3.Server
	http3Conn   net.PacketConn // the HTTP/3 socket Start bound
	// h3Running counts the HTTP/3 requests being served, and h3LastDone is
	// when one last finished (Unix nanoseconds): Stop lets them finish.
	h3Running  atomic.Int64
	h3LastDone atomic.Int64
	// h3Relay wraps that socket when the group trusts UDP relays
	// (accept_proxy_from): h3relay.go. nil: QUIC reads the socket itself.
	h3Relay *h3RelayConn
	// h3loops is the group's server on the event loops when it serves the
	// group's HTTP/3 too; the three fields above are then unused.
	h3loops *web.Server
	primary *HTTPServer // for shared TLS / HTTP3 config; first site

	// Site dispatch state. Lives behind an atomic.Pointer so ReplaceSites
	// (called by Engine.Reload on listener config changes) can swap the
	// site list without locking ServeHTTP. Reads via siteSet.Load().
	sites atomic.Pointer[siteSet]

	// Multi-cert SNI dispatch state. Same atomic-pointer pattern.
	// ReloadCerts swaps without disturbing in-flight handshakes.
	tlsState atomic.Pointer[tlsState]

	// caEpoch is bumped whenever client_auth policies or client CA bundles may
	// have changed (buildTLSConfig, ReplaceSites, ReloadCerts), invalidating
	// per-connection mTLS verification caches on live H1/H2/H3 connections.
	caEpoch atomic.Uint64

	// tlsBase is the group's shared server tls.Config (set by
	// buildTLSConfig). Sites with client_auth get a clone of it carrying
	// their client-certificate policy, chosen per handshake by SNI.
	tlsBase *tls.Config

	// tlsReloadMu serializes ReloadCerts / session-ticket rotation and guards
	// clientCfgCache (cached per-(site, caEpoch) handshake configs).
	tlsReloadMu    sync.Mutex
	clientCfgCache map[clientCfgCacheKey]cachedClientCfg

	// serveGate holds serving back until it opens (nil: serve at once);
	// gateDone ends the wait at shutdown (core/servegate).
	serveGate *servegate.Gate
	gateDone  <-chan struct{}

	// tunnels holds the open WebSocket tunnels of every site of the group,
	// replaced site instances included. ReplaceSites re-checks them against
	// the new sites, CloseTunnelsOf closes those of blocked clients and Stop
	// closes them all.
	tunnels tunnelSet

	// fast serves the group from the event loops (package web of the ngx module); its
	// handed-over connections go to httpServer. nil: httpServer serves the
	// socket itself.
	fast *web.Server

	// bound is the address Start bound (the port chosen for ":0").
	bound net.Addr

	// clientBackends lists net/http's connections that hold backend
	// connections of their own (send_proxy_v2, proxysend.go): net.Conn ->
	// *clientBackends, until the connection closes.
	clientBackends sync.Map

	// h2cActive records whether Start enabled cleartext HTTP/2 (h2c) on this
	// bind group's listener.
	h2cActive bool
}

// BoundAddr returns the address the group's TCP socket is bound to (nil
// before Start).
func (g *BindGroup) BoundAddr() net.Addr { return g.bound }

// siteSet is the immutable snapshot of sites the bind group dispatches to.
// Pre-computed exact / wildcard / default lookup tables so pickSite is one
// map probe in the common case.
type siteSet struct {
	all             []*HTTPServer                    // for iteration (cert reload etc.)
	exact           map[string]*HTTPServer           // lowercased exact server_name → site
	wildcard        []*HTTPServer                    // sites with leftmost-wildcard names
	wildcardEntries []tlsutil.SiteEntry[*HTTPServer] // pre-built for tlsutil.MatchSite
	defaultSite     *HTTPServer                      // explicit default_server, else first site
}

type clientCfgCacheKey struct {
	site  string
	epoch uint64
}

type cachedClientCfg struct {
	ca  *tlsutil.ClientAuth
	cfg *tls.Config
}

// tlsState is the immutable snapshot of every site's loaded cert for
// SNI dispatch. ReloadCerts builds a fresh tlsState and atomic-stores it;
// the old one stays alive until the last in-flight handshake using it
// completes, then it's GC'd.
type tlsState struct {
	certs       []siteCert
	exact       map[string]*siteCert           // lowercased exact server_name → siteCert
	certEntries []tlsutil.SiteEntry[*siteCert] // pre-built for wildcard tlsutil.MatchSite
	defaultCert *siteCert
}

// mtlsConnCache caches the last successful client-certificate verification on
// a persistent H1/H2/H3 connection so steady-state requests avoid full X.509
// chain verification, while CA rotation (caEpoch / caPool change) or cert
// expiration (notBefore/notAfter) revokes the connection immediately.
type mtlsConnCache struct {
	mu        sync.Mutex
	valid     bool
	epoch     uint64
	caPool    *x509.CertPool
	leaf      *x509.Certificate
	notBefore time.Time
	notAfter  time.Time
}

type mtlsCacheKey struct{}

func withMTLSCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, mtlsCacheKey{}, &mtlsConnCache{})
}

func mtlsCacheOf(ctx context.Context) *mtlsConnCache {
	mc, _ := ctx.Value(mtlsCacheKey{}).(*mtlsConnCache)
	return mc
}

// Addr returns the bind address the group is listening on. Used by
// Engine.Reload to index its BindGroups slice by bind for site swaps.
func (g *BindGroup) Addr() string { return g.addr }

// NewBindGroup creates a group bound to addr. Use AddSite to attach one or
// more *HTTPServer instances before calling Start.
func NewBindGroup(addr, protocol string) *BindGroup {
	g := &BindGroup{
		addr:     addr,
		protocol: protocol,
	}
	g.tunnels.recheck = g.recheckTunnel
	return g
}

// SetServeGate makes Start bind but serve nothing until gate opens; done
// (closed at shutdown) ends the wait. Call before Start.
func (g *BindGroup) SetServeGate(gate *servegate.Gate, done <-chan struct{}) {
	g.serveGate, g.gateDone = gate, done
}

// AddSite attaches a Site to this group. Idempotent during initial
// construction (before Start); the first site becomes the primary and
// drives the shared TLS/HTTP3 config. After Start, prefer ReplaceSites
// for any modification — it does the atomic swap correctly.
func (g *BindGroup) AddSite(s *HTTPServer) {
	if g.primary == nil {
		g.primary = s
	}
	g.tunnels.mu.Lock()
	gen := g.tunnels.gen
	g.tunnels.mu.Unlock()
	s.setTunnelSet(&g.tunnels, gen)
	current := g.sites.Load()
	var all []*HTTPServer
	if current != nil {
		all = append([]*HTTPServer{}, current.all...)
	}
	all = append(all, s)
	g.sites.Store(buildSiteSet(all))
}

// siteList returns a snapshot of the currently-published sites. Returns
// an empty slice if Start hasn't been called (shouldn't happen in
// practice, but defensive against caller bugs in tests).
func (g *BindGroup) siteList() []*HTTPServer {
	ss := g.sites.Load()
	if ss == nil {
		return nil
	}
	return ss.all
}

// Sites returns a copy of the currently active sites in this bind group.
func (g *BindGroup) Sites() []*HTTPServer {
	ss := g.sites.Load()
	if ss == nil || len(ss.all) == 0 {
		return nil
	}
	out := make([]*HTTPServer, len(ss.all))
	copy(out, ss.all)
	return out
}

// PurgeCache purges cached responses across this bind group's sites (or only
// the named listener when listener != ""). If all is true or prefix == "",
// every entry in matching caches is purged; otherwise only entries matching
// prefix are removed. found reports whether a matching site was found.
func (g *BindGroup) PurgeCache(listener, prefix string, all bool) (purged int, found bool) {
	for _, s := range g.Sites() {
		if listener != "" {
			if s.Listener == nil || s.Listener.Name != listener {
				continue
			}
			found = true
		} else {
			found = true
		}
		if c := s.getCache(); c != nil {
			if all || prefix == "" {
				purged += c.PurgeAll()
			} else {
				purged += c.Purge(prefix)
			}
		}
	}
	return purged, found
}

// anyH2C reports whether this plaintext HTTP bind group has at least one site
// with cleartext HTTP/2 (h2c) enabled.
func (g *BindGroup) anyH2C() bool {
	if g.protocol != "http" && g.protocol != "" {
		return false
	}
	if g.primary != nil && g.primary.Listener != nil && g.primary.Listener.TLS != nil {
		return false
	}
	ss := g.sites.Load()
	if ss == nil {
		return false
	}
	for _, s := range ss.all {
		if s.Listener != nil && s.Listener.H2C {
			return true
		}
	}
	return false
}

// buildSiteSet pre-computes the exact-name lookup map, the wildcard
// candidate list, and the default site. Called every time the site list
// is modified; cheap (one pass).
func buildSiteSet(all []*HTTPServer) *siteSet {
	ss := &siteSet{
		all:   all,
		exact: make(map[string]*HTTPServer),
	}
	for _, s := range all {
		hasWildcard := false
		for _, name := range s.Listener.ServerNames {
			ln := strings.ToLower(strings.TrimSuffix(name, "."))
			if strings.HasPrefix(ln, "*.") {
				hasWildcard = true
			} else if ln != "" {
				if _, exists := ss.exact[ln]; !exists {
					ss.exact[ln] = s
				}
			}
		}
		if hasWildcard {
			ss.wildcard = append(ss.wildcard, s)
			ss.wildcardEntries = append(ss.wildcardEntries, tlsutil.SiteEntry[*HTTPServer]{
				Patterns: s.Listener.ServerNames,
				Payload:  s,
			})
		}
		if s.Listener.DefaultServer {
			ss.defaultSite = s
		}
	}
	// Implicit default: first site if none marked default_server. Preserves
	// today's single-site behaviour.
	if ss.defaultSite == nil && len(all) > 0 {
		ss.defaultSite = all[0]
	}
	return ss
}

// Defaults when a listener doesn't configure timeouts. Read and write are the
// stall limits of stall.go: how long the client may stall sending its body or
// taking the response.
const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultReadTimeout       = 60 * time.Second
	defaultWriteTimeout      = 60 * time.Second
	defaultIdleTimeout       = 120 * time.Second
)

// http3MaxHeaderBytes is the largest header section of an HTTP/3 request
// where server.http3.max_header_size names none; a larger one is answered
// 431. quic-go reserves the length a HEADERS frame announces before the
// frame's bytes arrive, so this is also the memory one request stream can
// hold by sending a few bytes. Under net/http's default of 1 MiB, which
// HTTP/1.1 and HTTP/2 keep, the 100 request streams of one connection held
// 100 MiB that way. (The event loops set nothing aside for what a frame
// announces, and have the same default.)
const http3MaxHeaderBytes = config.DefaultHTTP3MaxHeaderSize

// ServeHTTP picks the Site that owns r.Host and delegates. Single-site
// bind groups skip the lookup entirely (zero overhead for the common case).
// The site applies its own read/write limits (stall.go), so two sites
// sharing the same bind port can carry different values.
func (g *BindGroup) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 3 && g.h3loops == nil && g.proxyTrust().Enabled() {
		// A request that came through a trusted UDP relay is its client's
		// (h3relay.go); a relay's connection that names no client is not
		// served. (HTTP/3 on the event loops names the client itself.)
		if remote, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			client, ok := g.h3Client(remote)
			if !ok {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			r.RemoteAddr = client.String()
		}
	}
	if r.TLS == nil {
		// A TLS connection the fast path handed over carries its state in
		// the context (web.HandoffContext).
		r.TLS = web.TLSState(r)
	}
	ss := g.sites.Load()
	if ss == nil || len(ss.all) == 0 {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Host != "" {
		if _, ok := parseValidHostHeader(r.Host); !ok {
			if ss.defaultSite != nil {
				ss.defaultSite.serveError(w, http.StatusBadRequest)
			} else {
				http.Error(w, "Bad Request", http.StatusBadRequest)
			}
			return
		}
	}
	site := g.siteFor(ss, r)
	if !g.clientAuthOK(ss, site, r) {
		site.serveError(w, http.StatusMisdirectedRequest)
		return
	}
	site.ServeHTTP(w, r)
}

// siteFor is the site of ss (not empty) that serves r: the only one, else
// the one r.Host names (pickSite).
func (g *BindGroup) siteFor(ss *siteSet, r *http.Request) *HTTPServer {
	return g.siteForHost(ss, r.Host)
}

// siteForHost is the site of ss (not empty) that serves a request for host
// (a Host header value).
func (g *BindGroup) siteForHost(ss *siteSet, host string) *HTTPServer {
	if len(ss.all) == 1 {
		return ss.all[0]
	}
	parsed, ok := parseValidHostHeader(host)
	if !ok {
		return ss.defaultSite
	}
	return g.pickSite(ss, parsed)
}

// clientAuthOK enforces a site's client_auth on the request, not only on the
// handshake. The certificate check ran under the policy of the site the
// connection's SNI selected; a request whose Host names a site with
// client_auth must therefore have come in on a connection whose SNI selected
// that same site — otherwise a client could handshake as a site without
// client_auth and then ask for the mTLS site by Host (answered 421 Misdirected
// Request, which tells a browser to retry on a new connection). For
// "require" the connection must also carry a verified client certificate that
// is still valid against the site's current CA pool and validity window.
func (g *BindGroup) clientAuthOK(ss *siteSet, site *HTTPServer, r *http.Request) bool {
	ca, configured := g.clientAuthOf(site)
	if configured {
		// Fail closed whenever client_auth is configured and either the policy
		// failed to load, the request did not arrive over TLS, or the TLS
		// handshake has not completed.
		if ca == nil || r.TLS == nil || !r.TLS.HandshakeComplete {
			return false
		}
	}
	if ca == nil || r.TLS == nil {
		return true
	}
	if g.pickSite(ss, r.TLS.ServerName) != site {
		return false
	}
	if ca.Requires() && (len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0) {
		return false
	}
	return g.clientCertValid(ca, r)
}

// clientCertValid verifies that r's client certificate is still valid against
// ca's current CA pool and within its validity window. Uses the per-connection
// mtlsConnCache (keyed by caEpoch, ca.CAs pointer, leaf cert, and chain
// NotBefore/NotAfter) so steady-state requests on persistent H1/H2/H3
// connections skip full X.509 verification while CA rotation or cert expiry
// takes effect immediately.
func (g *BindGroup) clientCertValid(ca *tlsutil.ClientAuth, r *http.Request) bool {
	cs := r.TLS
	if ca == nil || ca.CAs == nil || cs == nil || len(cs.PeerCertificates) == 0 {
		return true
	}
	if ca.Mode != tls.VerifyClientCertIfGiven && ca.Mode != tls.RequireAndVerifyClientCert {
		return true
	}
	leaf := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	epoch := g.caEpoch.Load()
	mc := mtlsCacheOf(r.Context())
	if mc != nil {
		mc.mu.Lock()
		if mc.valid && mc.epoch == epoch && mc.caPool == ca.CAs && mc.leaf == leaf &&
			!now.Before(mc.notBefore) && now.Before(mc.notAfter) {
			mc.mu.Unlock()
			return true
		}
		mc.mu.Unlock()
	}
	chains, ok := verifyClientCert(ca, cs)
	if !ok {
		if mc != nil {
			mc.mu.Lock()
			mc.valid = false
			mc.mu.Unlock()
		}
		return false
	}
	if mc != nil {
		notBefore, notAfter := leaf.NotBefore, leaf.NotAfter
		if len(chains) > 0 {
			for _, cert := range chains[0] {
				if cert.NotBefore.After(notBefore) {
					notBefore = cert.NotBefore
				}
				if cert.NotAfter.Before(notAfter) {
					notAfter = cert.NotAfter
				}
			}
		}
		mc.mu.Lock()
		mc.valid = true
		mc.epoch = epoch
		mc.caPool = ca.CAs
		mc.leaf = leaf
		mc.notBefore = notBefore
		mc.notAfter = notAfter
		mc.mu.Unlock()
	}
	return true
}

// clientAuthOf is site's client-certificate policy: its parsed
// Listener.ClientAuth, else for a site not built by the engine the one in the
// TLS snapshot. configured: client_auth is on, so a nil policy means it was
// not found (callers refuse).
func (g *BindGroup) clientAuthOf(site *HTTPServer) (ca *tlsutil.ClientAuth, configured bool) {
	if site.Listener.ClientAuth != nil {
		return site.Listener.ClientAuth, true
	}
	if site.Listener.TLS != nil && clientAuthConfigured(site.Listener.TLS.ClientAuth) {
		return g.siteClientAuth(site), true
	}
	return nil, false
}

// clientCertCurrent reports whether a connection's client certificate still
// verifies against the policy's CA pool, now: a reload may have replaced the
// pool, and the certificate may have expired since the handshake. True when
// the policy verifies no certificate or the connection presented none
// (clientAuthOK decides whether one is required).
func clientCertCurrent(ca *tlsutil.ClientAuth, cs *tls.ConnectionState) bool {
	_, ok := verifyClientCert(ca, cs)
	return ok
}

func verifyClientCert(ca *tlsutil.ClientAuth, cs *tls.ConnectionState) ([][]*x509.Certificate, bool) {
	if ca == nil || ca.CAs == nil || cs == nil || len(cs.PeerCertificates) == 0 {
		return nil, true
	}
	if ca.Mode != tls.VerifyClientCertIfGiven && ca.Mode != tls.RequireAndVerifyClientCert {
		return nil, true
	}
	intermediates := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	chains, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots:         ca.CAs,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return chains, err == nil
}

// clientAuthConfigured reports whether a tls.client_auth value turns client
// authentication on.
func clientAuthConfigured(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return false
	}
	return true
}

// siteClientAuth returns the client-certificate policy of a site whose
// Listener.ClientAuth was left nil (sites not built by the engine), from the
// current TLS snapshot.
func (g *BindGroup) siteClientAuth(site *HTTPServer) *tlsutil.ClientAuth {
	state := g.tlsState.Load()
	if state == nil {
		return nil
	}
	for i := range state.certs {
		if state.certs[i].site == site {
			return state.certs[i].clientAuth
		}
	}
	return nil
}

// resolveHeaderAndIdleTimeouts derives the http.Server-level timeouts that
// must be shared across all sites on this bind. Read-header is the slowloris
// guard for header parsing — one http.Server has a single ReadHeaderTimeout
// slot, so we take the max across sites (any site that needs more leeway
// pulls the bind up); listeners that don't configure it inherit the 10s
// default. Idle is the same shape. Both honour explicit "0" → unlimited.
func (g *BindGroup) resolveHeaderAndIdleTimeouts() (readHeader, idle time.Duration) {
	readHeader = defaultReadHeaderTimeout
	idle = defaultIdleTimeout
	anyHeader, anyIdle := false, false
	for _, s := range g.siteList() {
		if s.Listener.Timeouts.ReadHeader != "" {
			d := s.Listener.Timeouts.ParseReadHeader()
			if !anyHeader || d == 0 || (readHeader != 0 && d > readHeader) {
				readHeader = d
				anyHeader = true
			}
		}
		if s.Listener.Timeouts.Idle != "" {
			d := s.Listener.Timeouts.ParseIdle()
			if !anyIdle || d == 0 || (idle != 0 && d > idle) {
				idle = d
				anyIdle = true
			}
		}
	}
	return readHeader, idle
}

// pickSite resolves a hostname to the owning Site against the supplied
// snapshot. Precedence: exact > leftmost-wildcard > defaultSite.
// O(1) exact lookup, O(wildcards) fallback.
func (g *BindGroup) pickSite(ss *siteSet, host string) *HTTPServer {
	if host != "" {
		norm := strings.ToLower(strings.TrimSuffix(host, "."))
		if site, ok := ss.exact[norm]; ok {
			return site
		}
		if len(ss.wildcardEntries) > 0 {
			if site, ok := tlsutil.MatchSite(norm, ss.wildcardEntries); ok {
				return site
			}
		}
	}
	return ss.defaultSite
}

func altSvcForSite(s *HTTPServer) string {
	if s.Listener == nil || !s.Listener.HTTP3 {
		return ""
	}
	return fmt.Sprintf(`h3=":%d"; ma=86400`, s.Listener.Port)
}

// ReplaceSites atomically swaps the bind group's site list. Used by
// Engine.Reload to apply per-listener config changes (routes, ACL,
// headers, error pages, etc.) without dropping in-flight connections.
//
// In-flight requests that already entered an old site's ServeHTTP
// captured that pointer and run to completion. New requests see the
// new siteSet via atomic.Load.
//
// Every old site instance that is not in the new list — a dropped site,
// and the old instance of a site that is rebuilt under the same name — has
// Close() called on it: that stops its cleanup goroutines (ResponseCache,
// IPRateLimiter). Note: Close is called immediately — a plain request
// currently inside an old site still holds references to those
// collaborators, but neither cache eviction nor IP-rate-limit pruning is
// critical for an in-flight request to finish, so stopping their tickers is
// safe.
//
// Upgraded (WebSocket) connections are re-checked against the new sites
// (recheckTunnel): one the new configuration would still admit keeps
// running, the others are closed. An upgrade still in flight on an old
// instance is re-checked when its tunnel starts.
//
// ReplaceSites also rebuilds the TLS cert snapshot, in case site
// server_names or cert paths changed. Failures during cert load follow
// the same partial-success policy as ReloadCerts (keep prev cert).
func (g *BindGroup) ReplaceSites(newSites []*HTTPServer) error {
	_, _, err := g.ReplaceSitesWithCerts(newSites)
	return err
}

// ReplaceSitesWithCerts atomically swaps the site set and refreshes TLS
// certificates once, returning the number of rotated certificates and any
// missing-certificate error alongside a structural swap error.
func (g *BindGroup) ReplaceSitesWithCerts(newSites []*HTTPServer) (rotated int, certErr error, err error) {
	if len(newSites) == 0 {
		return 0, nil, fmt.Errorf("bind group %s: ReplaceSites called with empty site list", g.addr)
	}
	oldSet := g.sites.Load()

	// Preserve HTTP/3 Alt-Svc advertisement across SIGHUP reloads whenever
	// HTTP/3 is running on this BindGroup. Written on newly-constructed sites
	// before g.sites.Store so both net/http and the ngx fast path (fs.AltSvc)
	// observe it without racing in-flight requests on kept sites.
	if g.h3loops != nil || g.http3Server != nil {
		var oldSites map[*HTTPServer]struct{}
		if oldSet != nil {
			oldSites = make(map[*HTTPServer]struct{}, len(oldSet.all))
			for _, old := range oldSet.all {
				oldSites[old] = struct{}{}
			}
		}
		for _, s := range newSites {
			if _, kept := oldSites[s]; !kept {
				s.altSvcHeader = altSvcForSite(s)
				s.fastCfg.Store(nil)
			}
		}
	}

	// Publish the new site set BEFORE closing dropped sites — in-flight
	// requests should see the new set, and dropped sites' Close stops
	// background tickers but doesn't interrupt running handlers.
	gen := g.tunnels.nextGen()
	for _, s := range newSites {
		s.setTunnelSet(&g.tunnels, gen)
	}
	g.sites.Store(buildSiteSet(newSites))
	if !g.ServesTLS() {
		g.caEpoch.Add(1)
	}
	g.warnH3RelayNeedsRestart()
	if g.httpServer != nil && g.anyH2C() != g.h2cActive {
		logging.Warn("[HTTP] bind group %s: h2c setting changed on reload (%v -> %v); restart required for listener protocol change",
			g.addr, g.h2cActive, g.anyH2C())
	}

	// Primary tracks the first site; update so subsequent ReloadCerts
	// / Stop pick up the right reference for shared-TLS-profile lookups.
	g.primary = newSites[0]

	// Refresh TLS state once. Per-site failures keep previous cert.
	if g.ServesTLS() {
		rotated, certErr = g.ReloadCerts()
	}

	// Keep only the tunnels the new sites admit (after the cert refresh:
	// a site's client-certificate policy lives in the TLS state).
	for _, t := range g.tunnels.startGen(gen) {
		g.recheckTunnel(t)
	}

	// Close every old instance that is not part of the new list, and evict
	// any replaced fast-path *web.Site instances from ngx/web loop pools so
	// idle upstream connections and replaced site graphs are freed immediately.
	if oldSet != nil {
		kept := make(map[*HTTPServer]struct{}, len(newSites))
		for _, s := range newSites {
			kept[s] = struct{}{}
		}
		var evicted []*web.Site
		for _, old := range oldSet.all {
			if _, ok := kept[old]; !ok {
				if fs := old.fastCfg.Load(); fs != nil {
					evicted = append(evicted, fs)
				}
				old.Close()
			}
		}
		if g.fast != nil && len(evicted) > 0 {
			g.fast.EvictSites(evicted)
		}
	}
	return rotated, certErr, nil
}

// recheckTunnel closes tunnel t unless the group's current sites would admit
// its upgrade request again (tunnelRefusal); a tunnel that stays takes its
// site's current idle timeout. Closing runs in the background: a TLS close
// can wait for a stalled client.
func (g *BindGroup) recheckTunnel(t *tunnelConn) {
	site, client, why := g.tunnelSite(g.sites.Load(), t)
	if site == nil {
		logging.Info("[WS] closing tunnel %s after a reload: %s", t.Conn.RemoteAddr(), why)
		go t.Close()
		return
	}
	if client != nil {
		t.client.Store(&client)
	}
	t.setIdle(site.tunnelIdleTimeout())
}

// tunnelSite returns the site of ss that admits tunnel t's upgrade request
// and the client it resolves, or nil and why none does: the site the request
// reaches must accept the connection's client certificate (clientAuthOK,
// and the certificate must verify against the site's current CAs) and pass
// the request (tunnelRefusal).
func (g *BindGroup) tunnelSite(ss *siteSet, t *tunnelConn) (*HTTPServer, net.IP, string) {
	a := t.adm
	switch {
	case a == nil:
		return nil, nil, "nothing to check it against"
	case a.rerouted:
		return nil, nil, "try_files moved its request"
	case ss == nil || len(ss.all) == 0:
		return nil, nil, "no site"
	}
	site := g.siteFor(ss, a.req)
	if !g.clientAuthOK(ss, site, a.req) {
		return nil, nil, "its site's client-certificate policy refuses it"
	}
	if ca, _ := g.clientAuthOf(site); !clientCertCurrent(ca, a.req.TLS) {
		return nil, nil, "its client certificate does not verify against the site's current client CAs"
	}
	why, client := site.tunnelRefusal(a)
	if why != "" {
		return nil, nil, why
	}
	return site, client, ""
}

// CloseTunnelsOf closes the group's tunnels whose client blocked reports (a
// client the dynamic denylist has just blocked) and returns how many. The
// closes run in the background.
func (g *BindGroup) CloseTunnelsOf(blocked func(net.IP) bool) int {
	n := 0
	for _, t := range g.tunnels.open() {
		if ip := t.client.Load(); ip != nil && blocked(*ip) {
			go t.Close()
			n++
		}
	}
	return n
}

// Start opens the listening socket and builds a TLS config that supports
// SNI-based cert selection across all sites in the group.
func (g *BindGroup) Start() error {
	if g.primary == nil {
		return fmt.Errorf("bind group %s has no sites", g.addr)
	}

	// http.Server has only one slot for ReadHeaderTimeout / IdleTimeout per
	// bind, so those are derived from the site set (max across sites, with
	// defaults). ReadTimeout / WriteTimeout are deliberately 0 here: they
	// would bound the whole request and response. The site's read and write
	// limits bound only the time a transfer is stuck (stall.go).
	// ReadHeaderTimeout remains the slowloris guard for the pre-routing
	// header-parse phase.
	readHeaderTO, idleTO := g.resolveHeaderAndIdleTimeouts()
	g.httpServer = &http.Server{
		Addr:              g.addr,
		Handler:           g,
		ReadHeaderTimeout: readHeaderTO,
		IdleTimeout:       idleTO,
		ConnContext:       g.connContext,
		ConnState:         g.connState,
	}
	g.h2cActive = g.anyH2C()
	if g.h2cActive {
		p := new(http.Protocols)
		p.SetHTTP1(true)
		p.SetUnencryptedHTTP2(true)
		g.httpServer.Protocols = p
	}

	primary := g.primary

	if primary.Listener.TLS != nil {
		tlsCfg, err := g.buildTLSConfig()
		if err != nil {
			return err
		}
		// net/http's server gets a copy of its own: Go 1.26's Serve sets
		// fields of its TLS config when it starts serving, while the
		// handshakes read the group's (tlsCfg, here and on the event
		// loops) and a reload clones it (siteClientConfig).
		g.httpServer.TLSConfig = tlsCfg.Clone()

		// Start HTTP/3 (QUIC) if ANY site in the group enables it. The
		// shared QUIC listener uses the same multi-cert tls.Config — its
		// GetCertificate already routes by SNI. Each site that opted into
		// HTTP/3 gets its own altSvcHeader populated so its own responses
		// carry the right Alt-Svc value (sites without http3:true don't
		// advertise it).
		//
		// altSvcHeader values are written BEFORE the goroutine spawn so
		// the goroutine-create happens-before relationship covers the
		// field's first read in HTTPServer.ServeHTTP (race-detector clean).
		var anyH3 bool
		for _, s := range g.siteList() {
			if alt := altSvcForSite(s); alt != "" {
				s.altSvcHeader = alt
				anyH3 = true
			}
		}
		// Bind before returning: a port that cannot be bound fails Start
		// (it used to fail in a goroutine, logged, while nvelox ran on
		// without it), and once Start returns every socket is held, so the
		// process may give up root (server.user). The fast path does the
		// handshakes itself.
		fast := fastPathEnabled()
		var ln net.Listener
		ln, err = net.Listen("tcp", g.addr)
		if err == nil && !fast {
			// net/http accepts: a trusted relay's PROXY header is read
			// under the TLS handshake.
			ln = tls.NewListener(&proxyListener{Listener: ln, g: g, timeout: readHeaderTO}, tlsCfg)
		}
		if err != nil {
			return fmt.Errorf("listen %s: %w", g.addr, err)
		}
		g.bound = ln.Addr()
		h3Loops := false
		if fast {
			if err := g.newFast(ln, readHeaderTO, idleTO); err != nil {
				ln.Close()
				return err
			}
		}
		if anyH3 && fast && h3OnLoops {
			// HTTP/3 on the event loops is part of the group's server
			// there.
			if err = g.fast.BindHTTP3(g.addr, tlsCfg, idleTO); err != nil {
				g.dropFast()
				ln.Close()
				return fmt.Errorf("listen %s/udp (HTTP/3): %w", g.addr, err)
			}
			h3Loops = true
			g.h3loops = g.fast
			logging.Info("[HTTP3] QUIC listener started on %s (event loops)", g.addr)
		}
		if anyH3 && !h3Loops {
			pc, err := net.ListenPacket("udp", g.addr)
			if err != nil {
				g.dropFast()
				ln.Close()
				return fmt.Errorf("listen %s/udp (HTTP/3): %w", g.addr, err)
			}
			g.http3Conn = pc
			// With trusted relays the socket is read through the layer
			// that checks and takes off their PROXY header (h3relay.go).
			var quicConn net.PacketConn = pc
			if uc, ok := pc.(*net.UDPConn); ok && g.proxyTrust().Enabled() {
				g.h3Relay = newH3RelayConn(uc, g)
				quicConn = g.h3Relay
			}
			// The limits of server.http3 that the quic-go server has:
			// they are this server's from here on.
			lim := http3Limits()
			g.http3Server = &http3.Server{
				Addr:      g.addr,
				Handler:   h3Handler{g},
				TLSConfig: http3.ConfigureTLSConfig(tlsCfg.Clone()),
				// 0-RTT stays off. Given no QUIC config, quic-go accepts
				// it, and a request that arrives as early data can be
				// replayed: whoever captured a client's first flight could
				// have it served again for as long as the session ticket is
				// valid. Without it, the first request of a resumed
				// connection waits for the handshake. How far the receive
				// windows grow is the configuration's (by default the
				// numbers quic-go has itself). Every other field stays
				// zero, which quic-go fills with the defaults it uses when
				// it is given no config.
				QUICConfig: &quic.Config{
					Allow0RTT:                  false,
					MaxStreamReceiveWindow:     uint64(lim.MaxStreamReceiveWindow),
					MaxConnectionReceiveWindow: uint64(lim.MaxConnectionReceiveWindow),
				},
				MaxHeaderBytes: int(lim.MaxHeaderSize),
				// A QUIC connection's requests to send_proxy_v2 backends
				// go over backend connections of its own (proxysend.go),
				// closed with it.
				ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
					// The client is the one a trusted relay named, when the
					// connection came through one.
					cb := &clientBackends{live: func() (net.Addr, net.Addr) { return g.h3ClientAddr(c.RemoteAddr()), c.LocalAddr() }}
					context.AfterFunc(c.Context(), cb.close)
					return withMTLSCache(withClientBackends(ctx, cb))
				},
			}
			go func() {
				if !g.serveGate.Wait(g.gateDone) {
					pc.Close()
					return
				}
				if err := g.http3Server.Serve(quicConn); err != nil && err != http.ErrServerClosed {
					logging.Error("[HTTP3] Server error: %v", err)
				}
			}()
			logging.Info("[HTTP3] QUIC listener started on %s", g.addr)
		}
		if fast {
			g.serveFast()
			return nil
		}
		go func() {
			if !g.serveGate.Wait(g.gateDone) {
				ln.Close()
				return
			}
			if err := g.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
				logging.Error("[HTTP] Server error: %v", err)
			}
		}()
	} else {
		ln, err := net.Listen("tcp", g.addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", g.addr, err)
		}
		g.bound = ln.Addr()
		if fastPathEnabled() {
			if err := g.newFast(ln, readHeaderTO, idleTO); err != nil {
				ln.Close()
				return err
			}
			g.serveFast()
			return nil
		}
		go func() {
			if !g.serveGate.Wait(g.gateDone) {
				ln.Close()
				return
			}
			if err := g.httpServer.Serve(&proxyListener{Listener: ln, g: g, timeout: readHeaderTO}); err != nil && err != http.ErrServerClosed {
				logging.Error("[HTTP] Server error: %v", err)
			}
		}()
	}

	return nil
}

// siteCert pairs one loaded TLS certificate with the server_names patterns
// the owning Site claims. Built once at Start time; consulted on every
// ClientHello via the GetCertificate callback.
type siteCert struct {
	patterns []string
	cert     *tls.Certificate
	site     *HTTPServer
	// clientAuth / clientCfg: the site's client-certificate policy and the
	// handshake config carrying it (a clone of the group's tlsBase), served
	// by GetConfigForClient when the SNI selects this site. nil = no client
	// certificate requested (the shared config is used).
	clientAuth *tlsutil.ClientAuth
	clientCfg  *tls.Config
	isDefault  bool
}

// clientAuthEqual reports whether two client-certificate policies have the
// same verification mode and identical CA root sets.
func clientAuthEqual(a, b *tlsutil.ClientAuth) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.Mode != b.Mode {
		return false
	}
	if a.CAs == nil && b.CAs == nil {
		return true
	}
	if a.CAs == nil || b.CAs == nil {
		return false
	}
	return a.CAs.Equal(b.CAs)
}

// rotateSessionTicketKeys replaces the TLS session ticket encryption keys on
// the bind group's TLS configs with a fresh random 32-byte key so pre-reload
// session tickets and 0-RTT resumptions cannot bypass updated mTLS rules.
func (g *BindGroup) rotateSessionTicketKeys() {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		logging.Error("[TLS] bind group %s: failed to generate session ticket key: %v", g.addr, err)
		return
	}
	keys := [][32]byte{key}
	if g.tlsBase != nil {
		g.tlsBase.SetSessionTicketKeys(keys)
	}
	if g.httpServer != nil && g.httpServer.TLSConfig != nil {
		g.httpServer.TLSConfig.SetSessionTicketKeys(keys)
	}
	if g.http3Server != nil && g.http3Server.TLSConfig != nil {
		g.http3Server.TLSConfig.SetSessionTicketKeys(keys)
	}
}

// buildTLSConfig constructs the shared *tls.Config for the group and
// publishes the initial cert snapshot via tlsState.Store. Subsequent
// reloads can swap the snapshot atomically without rebuilding tls.Config.
//
// GetCertificate uses tlsState.Load — lock-free on the handshake hot path.
// GetConfigForClient hands a site with client_auth its own config (the
// shared one plus that site's client-certificate policy), chosen by SNI like
// the certificate; other sites use the shared config (no client cert asked).
// MinVersion / MaxVersion / CipherSuites come from the PRIMARY site
// (same TLS profile across sites in a group). NextProtos forces h2 +
// http/1.1 ALPN on every site.
func (g *BindGroup) buildTLSConfig() (*tls.Config, error) {
	tlsCfg := &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return g.pickCert(chi.ServerName), nil
		},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if sc := g.pickSiteCert(chi.ServerName); sc != nil && sc.clientCfg != nil {
				return sc.clientCfg, nil
			}
			return nil, nil
		},
	}
	if err := tlsutil.ApplyTLSVersionAndCiphers(tlsCfg, *g.primary.Listener.TLS); err != nil {
		return nil, fmt.Errorf("TLS bind group %s: %v", g.addr, err)
	}
	g.tlsReloadMu.Lock()
	g.tlsBase = tlsCfg
	g.clientCfgCache = nil
	epoch := g.caEpoch.Add(1)
	state, err := g.loadCertStateLocked(epoch)
	g.tlsReloadMu.Unlock()
	if err != nil {
		return nil, err
	}
	g.tlsState.Store(state)
	// Set Certificates to a single-element slice so callers/tooling that
	// inspect c.Certificates see something sensible. The actual cert
	// served at handshake time comes from GetCertificate.
	tlsCfg.Certificates = []tls.Certificate{*state.defaultCert.cert}
	return tlsCfg, nil
}

// siteClientConfig returns the handshake config for a site with client
// authentication: a clone of the group's shared config carrying the site's
// policy (nil when the site has none).
func (g *BindGroup) siteClientConfig(ca *tlsutil.ClientAuth) *tls.Config {
	if ca == nil || g.tlsBase == nil {
		return nil
	}
	c := g.tlsBase.Clone()
	c.GetConfigForClient = nil
	c.Certificates = nil // always pick by SNI (GetCertificate), like the site
	ca.Apply(c)
	return c
}

// cachedSiteClientConfigLocked returns a pre-cached per-(site, caEpoch) client
// handshake config when available and matching ca, avoiding repeated
// tls.Config.Clone calls on reloads where client_auth did not change.
// Caller holds g.tlsReloadMu.
func (g *BindGroup) cachedSiteClientConfigLocked(siteName string, ca *tlsutil.ClientAuth, epoch uint64) *tls.Config {
	if ca == nil || g.tlsBase == nil {
		return nil
	}
	key := clientCfgCacheKey{site: siteName, epoch: epoch}
	if g.clientCfgCache != nil {
		if entry, ok := g.clientCfgCache[key]; ok && entry.cfg != nil && clientAuthEqual(entry.ca, ca) {
			return entry.cfg
		}
	} else {
		g.clientCfgCache = make(map[clientCfgCacheKey]cachedClientCfg)
	}
	c := g.siteClientConfig(ca)
	g.clientCfgCache[key] = cachedClientCfg{ca: ca, cfg: c}
	return c
}

// loadSiteClientAuth returns a site's client-certificate policy: the one the
// engine parsed (Listener.ClientAuth), else parsed here from its TLS config.
func loadSiteClientAuth(s *HTTPServer) (*tlsutil.ClientAuth, error) {
	if s.Listener.ClientAuth != nil || s.Listener.TLS == nil {
		return s.Listener.ClientAuth, nil
	}
	return tlsutil.LoadClientAuth(*s.Listener.TLS)
}

// failClosedClientAuth is used for a site whose client CA could not be
// loaded on a reload: every certificate is refused (empty CA pool) rather
// than the site being served without its client check.
var failClosedClientAuth = &tlsutil.ClientAuth{Mode: tls.RequireAndVerifyClientCert, CAs: x509.NewCertPool()}

// loadCertStateLocked walks the group's sites and reads each TLS cert/key from
// disk. Returns a fresh tlsState ready to publish, or an error if any
// site's cert fails to load. Caller holds g.tlsReloadMu.
//
// Note: all-or-nothing during initial Start — if any cert is broken at
// startup we refuse to listen. ReloadCerts handles partial failure
// differently (keeps the prior cert for that site).
func (g *BindGroup) loadCertStateLocked(epoch uint64) (*tlsState, error) {
	sites := g.siteList()
	if len(sites) == 0 {
		return nil, fmt.Errorf("bind group %s: no sites", g.addr)
	}
	certs := make([]siteCert, 0, len(sites))
	var defaultCert *siteCert
	for _, s := range sites {
		if s.Listener.TLS == nil || s.Listener.TLS.Cert == "" {
			continue
		}
		warnIfKeyWorldReadable(s.Listener.TLS.Key)
		cert, err := config.LoadKeyPair(s.Listener.TLS.Cert, s.Listener.TLS.Key)
		if err != nil {
			return nil, fmt.Errorf("site %s: failed to load TLS cert/key: %v", s.Listener.Name, err)
		}
		ca, err := loadSiteClientAuth(s)
		if err != nil {
			return nil, fmt.Errorf("site %s: tls client_auth: %v", s.Listener.Name, err)
		}
		certs = append(certs, siteCert{
			patterns:   s.Listener.ServerNames,
			cert:       &cert,
			site:       s,
			clientAuth: ca,
			clientCfg:  g.cachedSiteClientConfigLocked(s.Listener.Name, ca, epoch),
			isDefault:  s.Listener.DefaultServer,
		})
		if s.Listener.DefaultServer || defaultCert == nil {
			c := certs[len(certs)-1]
			defaultCert = &c
		}
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("bind group %s: no TLS-enabled sites", g.addr)
	}
	return buildTLSState(certs, defaultCert), nil
}

// buildTLSState pre-computes exact-name lookup and wildcard SiteEntry tables
// once at cert load / reload so pickSiteCert performs zero allocations per
// TLS handshake.
func buildTLSState(certs []siteCert, defaultCert *siteCert) *tlsState {
	exact := make(map[string]*siteCert, len(certs))
	var certEntries []tlsutil.SiteEntry[*siteCert]
	for i := range certs {
		sc := &certs[i]
		hasWildcard := false
		for _, name := range sc.patterns {
			ln := strings.ToLower(strings.TrimSuffix(name, "."))
			if strings.HasPrefix(ln, "*.") {
				hasWildcard = true
			} else if ln != "" {
				if _, exists := exact[ln]; !exists {
					exact[ln] = sc
				}
			}
		}
		if hasWildcard {
			certEntries = append(certEntries, tlsutil.SiteEntry[*siteCert]{
				Patterns: sc.patterns,
				Payload:  sc,
			})
		}
	}
	return &tlsState{
		certs:       certs,
		exact:       exact,
		certEntries: certEntries,
		defaultCert: defaultCert,
	}
}

// ReloadCerts re-reads every site's TLS cert from disk and atomically
// publishes a new tlsState. The TLS handshake hot path is unaffected:
// in-flight handshakes complete against the old snapshot, new handshakes
// see the new one.
//
// Per-site failure is isolated. If a single cert fails to load (file
// missing, expired, corrupt), that site keeps its previous cert from
// the current snapshot and we log the failure. Operators get a partial
// reload rather than nothing.
//
// A site that has no previous cert to keep (it is new, or has a new name)
// is left without one, and the error names it: the snapshot is published
// all the same, so the other sites of the address get their certificates
// and their client-certificate policies. (ReloadCerts used to return at
// such a site, before it published anything: a client CA the same reload
// took away from another site went on being accepted.) Until its
// certificate loads, that site's names are answered with the default
// certificate, and where it asks for client certificates its requests are
// refused (clientAuthOK).
//
// Returns the number of certs that were actually rotated (i.e. their
// raw bytes changed). Zero means no-op; logging.Info can show the count.
func (g *BindGroup) ReloadCerts() (int, error) {
	g.tlsReloadMu.Lock()
	defer g.tlsReloadMu.Unlock()

	prev := g.tlsState.Load()
	if prev == nil {
		// No initial snapshot — bind group never started. Caller bug.
		return 0, fmt.Errorf("bind group %s: ReloadCerts before Start", g.addr)
	}

	// Index the previous state by site name for fallback on per-site failure.
	prevByName := make(map[string]siteCert, len(prev.certs))
	for _, c := range prev.certs {
		if c.site != nil {
			prevByName[c.site.Listener.Name] = c
		}
	}

	sites := g.siteList()
	certs := make([]siteCert, 0, len(sites))
	seenNames := make(map[string]struct{}, len(sites))
	var without []error // the sites left without a certificate
	rotated := 0
	caChanged := false
	for _, s := range sites {
		if s.Listener.TLS == nil || s.Listener.TLS.Cert == "" {
			continue
		}
		warnIfKeyWorldReadable(s.Listener.TLS.Key)
		// The site's client-certificate policy always follows its NEW config,
		// even when its cert falls back to the previous one. A policy that
		// cannot be loaded fails closed (no certificate verifies).
		ca, caErr := loadSiteClientAuth(s)
		if caErr != nil {
			logging.Error("[TLS] site %s: client_auth reload failed, refusing every client certificate until fixed: %v",
				s.Listener.Name, caErr)
			ca = failClosedClientAuth
		}
		old, hasOld := prevByName[s.Listener.Name]
		cert, err := config.LoadKeyPair(s.Listener.TLS.Cert, s.Listener.TLS.Key)
		var loadedCert *tls.Certificate
		if err != nil {
			if !hasOld {
				without = append(without, fmt.Errorf("site %s: cert reload failed and no previous cert to fall back to: %v",
					s.Listener.Name, err))
				continue
			}
			logging.Warn("[TLS] site %s: cert reload failed, keeping previous cert: %v",
				s.Listener.Name, err)
			loadedCert = old.cert
		} else {
			if hasOld && !certBytesEqual(old.cert, &cert) {
				rotated++
			} else if !hasOld {
				rotated++ // new site since last load
			}
			loadedCert = &cert
		}
		seenNames[s.Listener.Name] = struct{}{}
		if !hasOld {
			if ca != nil {
				caChanged = true
			}
		} else {
			if !clientAuthEqual(old.clientAuth, ca) {
				caChanged = true
			} else if (old.clientAuth != nil || ca != nil) &&
				(!slices.Equal(old.patterns, s.Listener.ServerNames) || old.isDefault != s.Listener.DefaultServer) {
				caChanged = true
			}
		}
		certs = append(certs, siteCert{
			patterns:   s.Listener.ServerNames,
			cert:       loadedCert,
			site:       s,
			clientAuth: ca,
			isDefault:  s.Listener.DefaultServer,
		})
	}
	if len(certs) == 0 {
		return 0, errors.Join(append(without, fmt.Errorf("bind group %s: no TLS-enabled sites after reload", g.addr))...)
	}
	if !caChanged {
		for _, c := range prev.certs {
			if c.site == nil || c.clientAuth == nil {
				continue
			}
			if _, ok := seenNames[c.site.Listener.Name]; !ok {
				caChanged = true
				break
			}
		}
	}

	epoch := g.caEpoch.Load()
	if caChanged {
		epoch = g.caEpoch.Add(1)
		g.rotateSessionTicketKeys()
		g.clientCfgCache = nil
	}

	var defaultCert *siteCert
	for i := range certs {
		certs[i].clientCfg = g.cachedSiteClientConfigLocked(certs[i].site.Listener.Name, certs[i].clientAuth, epoch)
		if certs[i].isDefault || defaultCert == nil {
			c := certs[i]
			defaultCert = &c
		}
	}

	g.tlsState.Store(buildTLSState(certs, defaultCert))
	return rotated, errors.Join(without...)
}

// ServesTLS reports whether the bind address has a TLS state (its sites'
// certificates and client-certificate policies), which ReloadCerts renews.
func (g *BindGroup) ServesTLS() bool { return g.tlsState.Load() != nil }

// certBytesEqual reports whether two loaded certs carry the same DER bytes.
// Used by ReloadCerts to count actual rotations vs. no-ops. Comparing the
// raw Certificate slice (the chain) is sufficient — if any byte changed,
// the cert changed.
func certBytesEqual(a, b *tls.Certificate) bool {
	if a == nil || b == nil || len(a.Certificate) != len(b.Certificate) {
		return false
	}
	for i := range a.Certificate {
		if len(a.Certificate[i]) != len(b.Certificate[i]) {
			return false
		}
		for j := range a.Certificate[i] {
			if a.Certificate[i][j] != b.Certificate[i][j] {
				return false
			}
		}
	}
	return true
}

// pickCert resolves an SNI hostname to the cert that should be served.
// Exact match > wildcard > default site's cert. If sni is empty (e.g.
// IP-only TLS connect with no SNI), we still return the default — same
// as nginx and any L7 proxy.
func (g *BindGroup) pickCert(sni string) *tls.Certificate {
	if sc := g.pickSiteCert(sni); sc != nil {
		return sc.cert
	}
	return nil
}

// pickSiteCert resolves an SNI hostname to the site entry (cert and
// client-certificate policy) that handles the handshake: exact match >
// wildcard > the default site.
func (g *BindGroup) pickSiteCert(sni string) *siteCert {
	state := g.tlsState.Load()
	if state == nil {
		return nil
	}
	if sni == "" {
		return state.defaultCert
	}
	norm := strings.ToLower(strings.TrimSuffix(sni, "."))
	if sc, ok := state.exact[norm]; ok {
		return sc
	}
	if len(state.certEntries) > 0 {
		if sc, ok := tlsutil.MatchSite(norm, state.certEntries); ok {
			return sc
		}
	}
	return state.defaultCert
}

// h3Handler serves the group's HTTP/3 requests, counted while they run.
type h3Handler struct{ g *BindGroup }

func (h h3Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.g.h3Running.Add(1)
	defer func() {
		// The time first: whoever sees no request running sees it.
		h.g.h3LastDone.Store(time.Now().UnixNano())
		h.g.h3Running.Add(-1)
	}()
	h.g.ServeHTTP(w, r)
}

// Stop gives the clients h3StopLinger after the last HTTP/3 request was
// answered to take what is still on its way to them, looking every
// h3StopPoll.
const (
	h3StopLinger = time.Second
	h3StopPoll   = 10 * time.Millisecond
)

// stopHTTP3 ends the group's HTTP/3 server: every connection is told to
// send no new request (GOAWAY; one that arrives all the same is refused
// as not processed), the requests in flight finish, and what is left when
// ctx ends is closed.
//
// The server's own Shutdown waits until every client has closed its
// connection, which an idle client may not do and one that is gone never
// does: on a busy listener it would run to ctx's end every time. Waited
// for here are the requests. A response is on its way for a moment after
// its handler has returned (its last packets, or ones to be sent again),
// and closing a QUIC connection drops what it has not delivered, so the
// connections stay until h3StopLinger after the last request was answered;
// the ones whose clients close them sooner, as a client told to go away
// does, are not waited for, and a listener whose clients are all idle
// stops at once.
func (g *BindGroup) stopHTTP3(ctx context.Context) {
	if g.http3Server != nil {
		wait, done := context.WithCancel(ctx)
		go func() {
			defer done()
			for g.h3Running.Load() > 0 || time.Since(time.Unix(0, g.h3LastDone.Load())) < h3StopLinger {
				select {
				case <-wait.Done():
					return
				case <-time.After(h3StopPoll):
				}
			}
		}()
		// Returns when every connection is closed or wait has ended, and
		// closes the ones still open then.
		g.http3Server.Shutdown(wait)
		done()
	}
	if g.http3Conn != nil {
		g.http3Conn.Close() // Serve does not close a socket it was handed
	}
}

// Stop gracefully shuts the group's HTTP and HTTP/3 listeners (no new
// connections, the requests in flight finish, what is left at ctx's end is
// closed), closes its sites, then closes every WebSocket tunnel of the
// group (replaced site instances included): http.Server.Shutdown neither
// waits for nor closes hijacked connections.
func (g *BindGroup) Stop(ctx context.Context) error {
	// HTTP/3 stops as the TCP side does, and at the same time.
	h3Stopped := make(chan struct{})
	go func() {
		defer close(h3Stopped)
		g.stopHTTP3(ctx)
	}()
	var err error
	if g.httpServer != nil {
		if g.fast != nil {
			drained := make(chan bool, 1)
			go func() { drained <- g.fast.Shutdown(ctx.Done()) }()
			err = g.httpServer.Shutdown(ctx)
			if !<-drained && err == nil {
				err = ctx.Err()
			}
		} else {
			err = g.httpServer.Shutdown(ctx)
		}
	}
	<-h3Stopped
	if g.fast != nil {
		g.fast.StopHTTP3()
	}
	for _, s := range g.siteList() {
		s.Close()
	}
	g.tunnels.closeAll()
	return err
}
