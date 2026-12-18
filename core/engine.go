package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/config"
	"nvelox/core/admin"
	"nvelox/core/circuitbreaker"
	"nvelox/core/denylist"
	"nvelox/core/discovery"
	"nvelox/core/health"
	"nvelox/core/httpproxy"
	"nvelox/core/logging"
	"nvelox/core/metrics"
	"nvelox/core/middleware"
	"nvelox/core/replaystate"
	"nvelox/core/servegate"
	"nvelox/core/sni"
	"nvelox/core/sticky"
	"nvelox/core/tlsutil"
	"nvelox/lb"
	"nvelox/proxy"
)

type Engine struct {
	// udpSocks are the udp listener sockets where the event loops do not
	// serve them (udpsock.go): the listeners' own sockets and the
	// interface-bound ones of accept_proxy_interfaces (udpdevice.go).
	udpSocks        []*udpListenSock
	Listeners       []*ListenerConfig
	Config          *config.Config
	Balancers       map[string]lb.Balancer
	Backends        map[string]*config.Backend
	BackendTLS      map[string]*tls.Config // keyed by backend name (for L4 TCP upstream TLS & health checks)
	Checkers        map[string]*health.Checker
	RateLimiters    map[string]*RateLimiter // keyed by listener name
	rateLimiters    atomic.Pointer[map[string]*RateLimiter]
	ConnLimiters    map[string]*ConnLimiter            // keyed by backend name
	PassiveHealth   map[string]*PassiveHealthTracker   // keyed by backend name
	StickyStores    map[string]*sticky.Store           // keyed by backend name
	CircuitBreakers map[string]*circuitbreaker.Breaker // keyed by backend name
	Metrics         *metrics.Registry
	DNSResolvers    map[string]*discovery.DNSResolver // keyed by backend name
	AdminServer     *admin.Server
	metricsServer   *http.Server
	metricsListener net.Listener
	UDPPool         *UDPPool                    // UDP session affinity pool
	HTTPServers     []*httpproxy.HTTPServer     // L7 HTTP sites (per listener config)
	BindGroups      []*httpproxy.BindGroup      // socket-owning groups (one per bind addr)
	ActiveConns     sync.WaitGroup              // tracks in-flight connections for graceful drain
	DrainTimeout    time.Duration               // max wait on shutdown (default 30s)
	shutdownTimeout atomic.Int64                // server.shutdown_timeout of the config in use (ShutdownTimeout)
	tlsListeners    []net.Listener              // TLS listeners to close on shutdown
	proxyRefusals   proxyRefusals               // refused relay connections (proxytrust.go)
	tcpListeners    []tcpListener               // plain L4 TCP listeners (std accept loop + relayL4)
	l4Fast          []*l4FastServer             // plain L4 TCP listeners served by the event loops (l4fast.go)
	udpFast         *udpFast                    // the udp listeners on the event loops (udpfast.go); nil where udpSocks serve them
	acceptWG        sync.WaitGroup              // L4 TCP/TLS accept loops; waited on before closing live conns
	l4Conns         sync.Map                    // live L4 TCP/TLS client conns (net.Conn or loop session -> *l4Client), closed on shutdown
	runCtx          context.Context             // Start's ctx: cancels in-flight L4 backend dials on shutdown
	reloadMu        sync.Mutex                  // serializes concurrent SIGHUPs and shutdown
	stopping        bool                        // set under reloadMu when shutdown begins; rejects Reload()
	view            atomic.Pointer[backendView] // what request paths read (backendview.go)
	ready           chan struct{}               // closed once Start holds every listening socket
	serveGate       *servegate.Gate             // HoldServing: sockets serve nothing until Serve
	// l4Running: the L4 (tcp, udp) listener configs Start began serving,
	// keyed by protocol, name and address. A reload does not rebuild them;
	// it only swaps their PROXY signing keys (rotation).
	l4Running  map[string]*ListenerConfig
	configPath string // path for reload
	// started is when Start began, by the system's clock: what a relay
	// signed before that may be a copy of a datagram the process before
	// this one took, whose counters this one does not hold, and is refused
	// for as long as this one runs (proxy.Trust.SetStart). A reload keeps
	// it.
	started time.Time
	// notes is the open server.state_dir (replaynotes.go); nil when it is
	// not set, and before openState.
	notes *replayNotes
	// h3Addrs are the addresses that have had http3 set since the engine
	// started. A reload neither starts nor stops HTTP/3 on an address:
	// one that had it may serve it, whatever the configuration in force
	// says (relayTrusts).
	h3Addrs map[string]bool

	// UDP session limits (see udpsession.go). Set from code constants in
	// NewEngine — deliberately not configurable; tests lower them.
	udpMaxSessions      int
	udpMaxSessionsPerIP int
	udpNoReplyTimeout   time.Duration
	// udpClientReadTimeout ends a session of a listener socket whose client
	// has sent nothing for this long (udpsock.go).
	udpClientReadTimeout time.Duration
	// tcpIdleDefault is a tcp listener's timeouts.idle when it sets none,
	// with tls or without (defaultL4IdleTimeout; tests lower it).
	tcpIdleDefault time.Duration
	l4Handler      *ProxyEventHandler // set by Start (under reloadMu)
}

type ListenerConfig struct {
	Name            string
	Addr            string
	Protocol        string
	ZeroCopy        bool
	Backend         string
	SendProxyV2     bool // Send PROXY protocol v2 to backend
	Port            int
	RateLimit       config.RateLimitConfig
	Timeouts        config.TimeoutConfig
	TLS             *config.TLSConfig
	HTTP3           bool
	H2C             bool
	SNIRoutes       []config.SNIRoute
	Routes          []config.RouteConfig
	Headers         config.HeadersConfig
	IPAllowlist     []string
	IPDenylist      []string
	MaxBodySize     string
	IPRateLimit     config.IPRateLimitConfig
	ACL             []config.ACLRule
	TrustedProxies  []string
	AcceptProxyFrom []string
	proxyTrust      *proxyTrust // parsed once from AcceptProxyFrom (inbound PROXY-v2 trust)
	proxyInterfaces []string    // accept_proxy_interfaces (udp): trust only datagrams that arrived on them
	ServerNames     []string
	DefaultServer   bool
	Compression     config.CompressionConfig
	ErrorPages      map[int]string
	Buffering       config.BufferingConfig
	Cache           config.CacheConfig
	RequestID       config.RequestIDConfig

	// accessLogOff: the listener writes no access-log lines. Shared by the
	// listeners one config entry expands to; a reload sets it again under
	// running TCP and UDP listeners (Reload).
	accessLogOff *atomic.Bool

	// Derived by prepare(): the parsed L4 access policy (tcp/udp) and the
	// client-certificate policy (tls). prepared marks them built.
	// rangeSize is how many ports the listener's bind covers (1 for a single
	// port) and rangeIndex this listener's place among them: a udp range
	// with at least as many ports as event loops gets one socket per port.
	rangeSize, rangeIndex int

	access     *l4Access
	clientAuth *tlsutil.ClientAuth
	prepared   bool
	// tlsConfigPtr holds the live *tls.Config for a running L4 TCP-TLS
	// listener so SIGHUP can swap certificates / ClientCA atomically.
	tlsConfigPtr *atomic.Pointer[tls.Config]
	// tlsConns tracks active L4 TCP-TLS connections and their verified client
	// certificates so SIGHUP can close connections that fail reloaded client_auth.
	tlsConns *l4TLSConns
	// sniRouter holds the live L4 SNI passthrough router when SNIRoutes is set,
	// swapped atomically on SIGHUP reload.
	sniRouter atomic.Pointer[sni.Router]
	// udpRefusals: the sources whose UDP sessions the listener refused
	// lately (udpsession.go), shared by its sockets.
	udpRefusals *udpRefusals
}

// l4TLSConns tracks active L4 TCP-TLS connections and their peer certificates
// alongside the listener's current ClientAuth policy so Reload can re-verify
// live connections race-free without missing handshakes completing concurrently.
type l4TLSConns struct {
	mu         sync.Mutex
	clientAuth *tlsutil.ClientAuth
	conns      map[net.Conn][]*x509.Certificate
}

func newL4TLSConns(ca *tlsutil.ClientAuth) *l4TLSConns {
	return &l4TLSConns{
		clientAuth: ca,
		conns:      make(map[net.Conn][]*x509.Certificate),
	}
}

func (t *l4TLSConns) register(c net.Conn, peerCerts []*x509.Certificate) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !l4ClientCertOK(t.clientAuth, peerCerts) {
		return false
	}
	t.conns[c] = peerCerts
	return true
}

func (t *l4TLSConns) unregister(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

func (t *l4TLSConns) reverify(newCA *tlsutil.ClientAuth) int {
	t.mu.Lock()
	t.clientAuth = newCA
	var toClose []net.Conn
	for c, certs := range t.conns {
		if !l4ClientCertOK(newCA, certs) {
			toClose = append(toClose, c)
			delete(t.conns, c)
		}
	}
	t.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

func l4ClientCertOK(ca *tlsutil.ClientAuth, peerCerts []*x509.Certificate) bool {
	if ca == nil {
		return true
	}
	if len(peerCerts) == 0 {
		return !ca.Requires()
	}
	if ca.Mode != tls.VerifyClientCertIfGiven && ca.Mode != tls.RequireAndVerifyClientCert {
		return true
	}
	if ca.CAs == nil {
		return false
	}
	leaf := peerCerts[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         ca.CAs,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// joinTargetPort appends port to target when target does not already carry one,
// properly bracketing bare IPv6 literals via net.JoinHostPort.
func joinTargetPort(target string, port int) string {
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target
	}
	host := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// l4Key identifies an L4 listener across a reload.
func l4Key(l *ListenerConfig) string { return l.Protocol + "|" + l.Name + "|" + l.Addr }

// Ready is closed once Start has bound every listening socket (HTTP, HTTPS
// and HTTP/3, TCP, UDP, admin API, metrics). main switches to server.user /
// server.group only then.
func (e *Engine) Ready() <-chan struct{} { return e.ready }

// HoldServing makes Start bind every socket but serve nothing until Serve:
// main switches to server.user in between, so nothing is answered with root
// rights. Call it before Start. Connections wait in the kernel's accept
// queue meanwhile; a UDP datagram's session waits in OnOpen.
func (e *Engine) HoldServing() { e.serveGate = servegate.New() }

// Serve lets the sockets Start bound serve (after HoldServing). Before it
// does, it opens server.state_dir: as the user nvelox serves as, and before
// a datagram is taken. An error means nothing is served.
func (e *Engine) Serve() error {
	e.reloadMu.Lock()
	err := e.openState()
	e.reloadMu.Unlock()
	if err != nil {
		return fmt.Errorf("server.state_dir: %w", err)
	}
	e.serveGate.Open()
	return nil
}

// runDone is closed when Start's context ends (nil before Start).
func (e *Engine) runDone() <-chan struct{} {
	if e.runCtx == nil {
		return nil
	}
	return e.runCtx.Done()
}

func NewEngine(cfg *config.Config) *Engine {
	e := &Engine{
		ready:           make(chan struct{}),
		Listeners:       make([]*ListenerConfig, 0),
		Config:          cfg,
		Balancers:       make(map[string]lb.Balancer),
		Backends:        make(map[string]*config.Backend),
		BackendTLS:      make(map[string]*tls.Config),
		Checkers:        make(map[string]*health.Checker),
		RateLimiters:    make(map[string]*RateLimiter),
		ConnLimiters:    make(map[string]*ConnLimiter),
		PassiveHealth:   make(map[string]*PassiveHealthTracker),
		StickyStores:    make(map[string]*sticky.Store),
		CircuitBreakers: make(map[string]*circuitbreaker.Breaker),
		DNSResolvers:    make(map[string]*discovery.DNSResolver),
		Metrics:         metrics.Default,

		udpMaxSessions:       maxUDPSessions,
		udpMaxSessionsPerIP:  maxUDPSessionsPerIP,
		udpNoReplyTimeout:    udpNoReplyTimeout,
		udpClientReadTimeout: udpClientReadTimeout,
		tcpIdleDefault:       defaultL4IdleTimeout,
	}
	if cfg != nil {
		e.shutdownTimeout.Store(int64(cfg.Server.ResolveShutdownTimeout()))
	}
	return e
}

// beginTrust sets the start of the engine as the start of every listener's
// PROXY trust (proxy.Trust.SetStart), and remembers the addresses that
// have http3 set (h3Addrs). Where the trusts note what is to outlive the
// process is given by noteTrusts.
func (e *Engine) beginTrust(listeners []*ListenerConfig) {
	if e.h3Addrs == nil {
		e.h3Addrs = make(map[string]bool)
	}
	for _, l := range listeners {
		if l.Protocol == "https" && l.HTTP3 {
			e.h3Addrs[l.Addr] = true
		}
		if t := l.proxyTrust.shared(); t != nil {
			t.SetStart(e.started)
		}
	}
}

// rateLimiter returns the listener's rate limiter from the published atomic
// snapshot (with fallback to e.RateLimiters for tests that populate the map
// directly without calling Start).
func (e *Engine) rateLimiter(name string) *RateLimiter {
	if m := e.rateLimiters.Load(); m != nil {
		return (*m)[name]
	}
	return e.RateLimiters[name]
}

// reconcileRateLimiters updates e.RateLimiters for listeners and publishes an
// immutable snapshot via e.rateLimiters so L4 hot paths never race reloads and
// newly added/updated L7 listeners see their limiters. Caller holds reloadMu.
func (e *Engine) reconcileRateLimiters(listeners []*ListenerConfig) {
	next := make(map[string]*RateLimiter)
	for _, l := range listeners {
		if l.RateLimit.ConnectionsPerSecond <= 0 {
			continue
		}
		b := float64(l.RateLimit.Burst)
		if b < 1 {
			b = 1
		}
		if cur, ok := e.RateLimiters[l.Name]; ok && cur != nil && cur.rate == l.RateLimit.ConnectionsPerSecond && cur.burst == b {
			next[l.Name] = cur
			continue
		}
		next[l.Name] = NewRateLimiter(l.RateLimit.ConnectionsPerSecond, l.RateLimit.Burst)
		logging.Info("Rate limiter for %s: %.0f conn/s, burst %d", l.Name, l.RateLimit.ConnectionsPerSecond, l.RateLimit.Burst)
	}
	e.RateLimiters = next
	snap := make(map[string]*RateLimiter, len(next))
	for k, v := range next {
		snap[k] = v
	}
	e.rateLimiters.Store(&snap)
}

// preflight checks what Start and Reload must refuse before touching any
// state: every listener's derived state (access lists, client CA, SNI router)
// builds, every TLS version/cipher configuration is valid (and when
// checkKeyPairs is true, every TLS certificate/key pair loads), every
// backend_tls config builds (no plaintext fallback), udp listeners never use
// backend_tls, sni_routes is never combined with TLS termination, and
// backend_tls.server_name "$sni" is only paired with TLS-terminating tcp
// listeners.
func preflight(listeners []*ListenerConfig, backends []config.Backend, checkKeyPairs bool) error {
	for _, l := range listeners {
		if err := l.prepare(); err != nil {
			return err
		}
		if len(l.SNIRoutes) > 0 && l.TLS != nil {
			return fmt.Errorf("listener %s: sni_routes (TLS passthrough) cannot be combined with tls termination", l.Name)
		}
		if l.TLS != nil {
			if err := tlsutil.ApplyTLSVersionAndCiphers(&tls.Config{}, *l.TLS); err != nil {
				return fmt.Errorf("listener %s: tls: %v", l.Name, err)
			}
			if checkKeyPairs {
				if _, err := config.LoadKeyPair(l.TLS.Cert, l.TLS.Key); err != nil {
					return fmt.Errorf("listener %s: tls cert/key: %v", l.Name, err)
				}
			}
		}
	}
	tlsBackends := make(map[string]bool)
	tlsSNIBackends := make(map[string]bool)
	for i := range backends {
		be := &backends[i]
		if !be.BackendTLS.Enabled {
			continue
		}
		tlsBackends[be.Name] = true
		if be.BackendTLS.ServerName == "$sni" {
			tlsSNIBackends[be.Name] = true
		}
		if _, err := buildBackendTLSConfig(be.BackendTLS); err != nil {
			return fmt.Errorf("backend %s: backend_tls: %v", be.Name, err)
		}
	}
	for _, l := range listeners {
		if l.Protocol == "udp" && tlsBackends[l.Backend] {
			return fmt.Errorf("listener %s: backend %s has backend_tls enabled, which is not implemented for udp listeners", l.Name, l.Backend)
		}
		if l.Protocol == "tcp" && l.TLS == nil {
			if l.Backend != "" && tlsSNIBackends[l.Backend] {
				return fmt.Errorf("listener %s: backend %s uses backend_tls.server_name \"$sni\", which requires a TLS-terminating tcp listener", l.Name, l.Backend)
			}
			for _, r := range l.SNIRoutes {
				if tlsSNIBackends[r.Backend] {
					return fmt.Errorf("listener %s: backend %s uses backend_tls.server_name \"$sni\", which requires a TLS-terminating tcp listener", l.Name, r.Backend)
				}
			}
		}
		if l.Protocol == "http" || l.Protocol == "https" {
			if l.Backend != "" && tlsSNIBackends[l.Backend] {
				return fmt.Errorf("listener %s: backend %s uses backend_tls.server_name \"$sni\", which is only supported on TLS-terminating tcp listeners", l.Name, l.Backend)
			}
			for _, r := range l.Routes {
				if r.Backend != "" && tlsSNIBackends[r.Backend] {
					return fmt.Errorf("listener %s: backend %s uses backend_tls.server_name \"$sni\", which is only supported on TLS-terminating tcp listeners", l.Name, r.Backend)
				}
			}
		}
	}
	return nil
}

// Check runs, on a loaded config, what Start refuses before it touches any
// socket: the port ranges expand, every listener's derived state builds,
// every TLS keypair and cipher configuration validates, and every backend_tls
// config builds. `nvelox --check` calls it after config.Load, so a config it
// accepts is one a start would not refuse for what is written in it (a port
// that is taken shows only at the start).
func Check(cfg *config.Config) error {
	listeners, err := ExpandListeners(cfg.Listeners)
	if err != nil {
		return fmt.Errorf("listener expansion: %w", err)
	}
	if err := preflight(listeners, cfg.Backends, true); err != nil {
		return err
	}
	return lookAtStateDir(cfg)
}

// lookAtStateDir says what can be said of server.state_dir before it is
// taken: it is there, a directory, and its notes can be read. (Whose it
// is, and that no other nvelox holds it, shows when it is opened, by the
// user nvelox serves as.)
func lookAtStateDir(cfg *config.Config) error {
	if cfg == nil || cfg.Server.StateDir == "" {
		return nil
	}
	if err := replaystate.Look(cfg.Server.StateDir); err != nil {
		return fmt.Errorf("server.state_dir: %w", err)
	}
	return nil
}

// warnInsecureBackendTLS logs, once per start / reload, every backend that
// skips certificate verification (backend_tls.insecure).
func warnInsecureBackendTLS(backends []config.Backend) {
	for _, be := range backends {
		if be.BackendTLS.Enabled && be.BackendTLS.Insecure {
			logging.Warn("[HTTP] backend %s: backend_tls.insecure=true — certificate verification DISABLED", be.Name)
		}
	}
}

// ShutdownTimeout returns how long a stop lets the HTTP requests in flight
// finish before it closes what is left: server.shutdown_timeout of the
// config in use (a reload's included).
func (e *Engine) ShutdownTimeout() time.Duration {
	if d := time.Duration(e.shutdownTimeout.Load()); d > 0 {
		return d
	}
	return config.DefaultShutdownTimeout
}

func (e *Engine) Start(ctx context.Context) error {
	// Engine.Reload (SIGHUP) rewrites Listeners, BindGroups, HTTPServers and
	// the backend maps under reloadMu. Hold it for the whole startup so a
	// reload that arrives early waits for a fully started engine instead of
	// racing it (the race detector caught Start's listener loop reading
	// e.Listeners while a SIGHUP reload replaced it). Released before blocking
	// on ctx; the shutdown path snapshots BindGroups under it again.
	e.reloadMu.Lock()
	startupLocked := true
	e.runCtx = ctx
	defer func() {
		if startupLocked {
			e.reloadMu.Unlock()
		}
	}()

	// Before any socket is bound: every datagram this process reads was
	// sent after this moment.
	e.started = time.Now().Round(0)
	e.beginTrust(e.Listeners)
	// server.state_dir: opened here when nothing holds the serving back;
	// otherwise by Serve, as the user nvelox serves as. A start that
	// fails gives the directory up again.
	if e.serveGate == nil {
		if err := e.openState(); err != nil {
			return fmt.Errorf("server.state_dir: %w", err)
		}
	} else if err := lookAtStateDir(e.Config); err != nil {
		// Before a port is bound: a directory that is not there, or notes
		// that cannot be read.
		return err
	}
	bound := false
	defer func() {
		// Clean up every partially started resource if Start returns an error
		// before reaching the ready state. (Start still holds reloadMu here.)
		if bound {
			return
		}
		e.stopping = true
		if n := e.notes; n != nil {
			e.notes = nil
			n.close()
		}
		if e.AdminServer != nil {
			sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
			e.AdminServer.Stop(sctx)
			scancel()
		}
		if e.metricsListener != nil {
			e.metricsListener.Close()
		}
		if e.metricsServer != nil {
			e.metricsServer.Close()
		}
		for _, bg := range e.BindGroups {
			sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
			bg.Stop(sctx)
			scancel()
		}
		e.closeTCPListeners()
		for _, s := range e.udpSocks {
			s.stop()
		}
		if e.udpFast != nil {
			e.udpFast.stop()
		}
		if e.UDPPool != nil {
			e.UDPPool.Stop()
		}
		for _, c := range e.Checkers {
			c.Stop()
		}
		for _, s := range e.StickyStores {
			s.Stop()
		}
		for _, r := range e.DNSResolvers {
			r.Stop()
		}
	}()

	// 0. Refuse to start on anything that would fail open: an unparseable
	// access list or client CA, invalid TLS cert/key or ciphers, a backend_tls
	// config that cannot be built, a tcp/udp listener on a backend_tls backend.
	if err := preflight(e.Listeners, e.Config.Backends, true); err != nil {
		return err
	}
	warnInsecureBackendTLS(e.Config.Backends)
	e.l4Running = make(map[string]*ListenerConfig)
	for _, l := range e.Listeners {
		if l.Protocol == "tcp" || l.Protocol == "udp" {
			e.l4Running[l4Key(l)] = l
		}
	}

	// 1. Initialize Backends & Health Checkers
	e.initBackends()
	e.publishBackends()

	// 1b. Initialize Rate Limiters (published atomically)
	e.reconcileRateLimiters(e.Listeners)

	// 1c. Initialize UDP Pool
	e.UDPPool = NewUDPPool(60 * time.Second)

	// 1e. Start admin API
	if e.Config.Admin.Enabled {
		e.AdminServer = admin.NewServer(e.Config.Admin.Bind, e.Config.Admin.APIKey, nil, denylist.Default)
		e.AdminServer.SetBalancerSource(func() map[string]lb.Balancer { return e.backends().Balancers })
		e.AdminServer.SetCachePurger(e.purgeCaches)
		e.AdminServer.SetServeGate(e.serveGate, ctx.Done())
		if err := e.AdminServer.Start(); err != nil {
			return err
		}
		// Evict expired dynamic-denylist entries periodically (admin API is the
		// only mutator, so the sweeper only matters when admin is enabled).
		denylist.Default.StartSweeper(time.Minute)
	}

	// 1f. Start metrics server
	if e.Config.Metrics.Enabled {
		metricsPath := e.Config.Metrics.Path
		if metricsPath == "" {
			metricsPath = "/metrics"
		}
		mux := http.NewServeMux()
		mux.Handle(metricsPath, e.Metrics.Handler())
		e.metricsServer = newMetricsServer(e.Config.Metrics.Bind, mux)
		// Bound here, like every listener, before Start reports ready.
		mln, err := net.Listen("tcp", e.metricsServer.Addr)
		if err != nil {
			return fmt.Errorf("metrics endpoint: %w", err)
		}
		e.metricsListener = mln
		go func() {
			if !e.serveGate.Wait(ctx.Done()) {
				mln.Close()
				return
			}
			if err := e.metricsServer.Serve(mln); err != nil && err != http.ErrServerClosed {
				logging.Error("[METRICS] Server error: %v", err)
			}
		}()
		logging.Info("Metrics endpoint started on %s%s", e.metricsServer.Addr, metricsPath)
	}

	// server.http3: the limits of the HTTP/3 connections, before the first
	// of them can open. A reload gives them again (Reload).
	httpproxy.SetHTTP3Limits(e.Config.Server.HTTP3.Resolve())

	// 1d. Start HTTP/HTTPS listeners (L7), grouped by bind address.
	//
	// Multiple listeners may share a bind: address (nginx-style multi-server-
	// per-port). For each unique addr we open exactly one socket and attach
	// every site (HTTPServer) that shares it. The BindGroup dispatches by
	// SNI (TLS) and Host header (HTTP) to pick the right site per request.
	type siteSpec struct {
		listener *ListenerConfig
		site     *httpproxy.HTTPServer
	}
	bindGroups := make(map[string][]siteSpec) // addr → sites in order
	bindOrder := make([]string, 0)            // preserve config order for stable startup logging
	for _, l := range e.Listeners {
		if l.Protocol != "http" && l.Protocol != "https" {
			continue
		}
		site := e.buildL7Site(l)
		e.HTTPServers = append(e.HTTPServers, site)

		if _, seen := bindGroups[l.Addr]; !seen {
			bindOrder = append(bindOrder, l.Addr)
		}
		bindGroups[l.Addr] = append(bindGroups[l.Addr], siteSpec{listener: l, site: site})
	}

	for _, addr := range bindOrder {
		group := bindGroups[addr]
		bg := httpproxy.NewBindGroup(addr, group[0].listener.Protocol)
		bg.SetServeGate(e.serveGate, ctx.Done())
		for _, s := range group {
			bg.AddSite(s.site)
		}
		if err := bg.Start(); err != nil {
			return fmt.Errorf("HTTP bind group %s start failed: %v", addr, err)
		}
		e.BindGroups = append(e.BindGroups, bg)
		if len(group) == 1 {
			l := group[0].listener
			logging.Info("HTTP listener %s started on %s (protocol: %s)", l.Name, l.Addr, l.Protocol)
		} else {
			names := make([]string, 0, len(group))
			for _, s := range group {
				names = append(names, s.listener.Name)
			}
			logging.Info("HTTP bind group %s started with %d sites (%s)", addr, len(group), strings.Join(names, ", "))
		}
	}

	// 2. Setup Handler
	handler := NewProxyEventHandler(e)
	e.l4Handler = handler

	// 3. L4 TCP listeners. Plain (non-TLS) listeners run a std accept loop
	// with one relayL4 goroutine pair per connection; TLS-terminating
	// listeners use their own accept loop and the same relay (relay.go: an
	// L4 relay has to half-close and to flush before it closes). Bind
	// everything first so a bind failure leaves no accept loop running.
	for _, l := range e.Listeners {
		if l.Protocol != "tcp" || l.TLS != nil {
			continue
		}
		ln, err := net.Listen("tcp", l.Addr)
		if err != nil {
			e.closeTCPListeners()
			return fmt.Errorf("TCP listener %s start failed: %v", l.Name, err)
		}
		logging.Info("Registering listener %s on %s", l.Name, l.Addr)
		e.tcpListeners = append(e.tcpListeners, tcpListener{ln: ln, l: l})
	}
	for _, tl := range e.tcpListeners {
		l := tl.l
		if l4FastEnabled() {
			if err := e.startL4Fast(tl.ln, l, handler); err != nil {
				e.closeTCPListeners()
				return err
			}
			continue
		}
		e.startAcceptLoop(tl.ln, l.Name, func(c net.Conn) { handler.serveTCP(c, l) })
	}
	if len(e.tcpListeners) > 0 {
		logging.Info("L4 TCP started on %d listeners", len(e.tcpListeners))
	}
	for _, tlsL := range e.getTLSListeners() {
		if err := e.startTLSListener(tlsL, handler); err != nil {
			e.closeTCPListeners()
			return fmt.Errorf("TLS listener %s start failed: %v", tlsL.Name, err)
		}
	}

	// 4. Setup UDP Engine
	plan, err := e.planUDPInterfaces()
	if err != nil {
		return err
	}
	if udpFastEnabled() {
		// On the event loops (udpfast.go).
		if err := e.startUDPFast(plan, handler); err != nil {
			return fmt.Errorf("UDP Engine start failed: %v", err)
		}
	} else if err := e.startUDPSockets(plan, handler); err != nil {
		return err
	}

	// 5. Every socket is bound: report ready, then wait for the context.
	// Reloads may run from here on. A dynamic denylist add also ends what
	// the blocked client has open (denyclose.go).
	startupLocked = false
	bound = true
	e.reloadMu.Unlock()
	stopDenyClose := denylist.Default.OnAdd(e.closeDenylisted)
	defer stopDenyClose()
	close(e.ready)
	<-ctx.Done()

	logging.Info("Stopping Engines...")

	// Mark stopping and snapshot the bind groups under reloadMu: once
	// stopping is true, Reload() rejects concurrent SIGHUPs so nothing new
	// can be started after shutdown begins.
	e.reloadMu.Lock()
	e.stopping = true
	stopGroups := append([]*httpproxy.BindGroup(nil), e.BindGroups...)
	e.reloadMu.Unlock()

	// Stop admin API
	if e.AdminServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		e.AdminServer.Stop(shutdownCtx)
		cancel()
	}
	// Stop metrics server
	if e.metricsServer != nil {
		e.metricsServer.Close()
	}

	// Stop HTTP bind groups (each owns the socket; HTTPServers are sites
	// within them and have nothing to shut down on their own). A group
	// stops accepting, lets its requests in flight finish and closes what
	// is left when the limit (server.shutdown_timeout) is reached. All of
	// them at the same time, under that one limit: one after the other, a
	// group would go on accepting while the one before it waits for its
	// requests, and the limits would add up.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), e.ShutdownTimeout())
	var stopping sync.WaitGroup
	for _, bg := range stopGroups {
		stopping.Go(func() { bg.Stop(shutdownCtx) })
	}
	stopping.Wait()
	cancel()

	// Stop accepting new L4 TCP/TLS connections, wait for the accept loops to
	// exit (no further ActiveConns.Add), then close the live L4 TCP sessions.
	e.closeTCPListeners()
	e.acceptWG.Wait()
	e.closeL4Conns()

	// Stop the UDP listeners: their sockets close and their sessions end.
	for _, s := range e.udpSocks {
		s.stop()
	}
	if e.udpFast != nil {
		e.udpFast.stop()
	}
	// No datagram is taken any more: server.state_dir gets the times as
	// they are.
	e.closeState()

	// Drain active L4 connections
	drainTimeout := e.DrainTimeout
	if drainTimeout == 0 {
		drainTimeout = 30 * time.Second
	}
	drainDone := make(chan struct{})
	go func() {
		e.ActiveConns.Wait()
		close(drainDone)
	}()
	select {
	case <-drainDone:
		logging.Info("All connections drained")
	case <-time.After(drainTimeout):
		logging.Warn("Drain timeout reached (%v), forcing shutdown", drainTimeout)
	}

	if e.UDPPool != nil {
		e.UDPPool.Stop()
	}
	e.reloadMu.Lock()
	for _, c := range e.Checkers {
		c.Stop()
	}
	for _, s := range e.StickyStores {
		s.Stop()
	}
	for _, r := range e.DNSResolvers {
		r.Stop()
	}
	e.reloadMu.Unlock()

	return nil
}

// startUDPSockets serves the udp listeners with one reading goroutine per
// socket (udpsock.go): where event loops are not supported, and in tests
// that compare the two paths. Every socket is bound before any is read, so
// a bind failure leaves nothing running.
func (e *Engine) startUDPSockets(plan *udpInterfacePlan, handler *ProxyEventHandler) error {
	var socks []*udpListenSock
	bind := func(addr string, listen func(string, *net.UDPAddr) (*net.UDPConn, error), viaInterface bool) error {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		pc, err := listen("udp", ua)
		if err != nil {
			return err
		}
		dests := false
		if l := handler.findListenerForAddr(pc.LocalAddr()); l != nil {
			dests = l.proxyTrust.enabled()
		}
		socks = append(socks, newUDPListenSock(pc, handler, viaInterface, dests))
		return nil
	}
	closeAll := func() {
		for _, s := range socks {
			_ = s.pc.Close()
		}
	}
	own := 0
	for _, a := range e.getAddrs("udp") {
		if plan.onDevice[a] {
			continue
		}
		if err := bind(a, plan.listenShared, false); err != nil {
			closeAll()
			return fmt.Errorf("UDP Engine start failed: %v", err)
		}
		own++
	}
	// Every session of these sockets arrived on a listed interface.
	for _, a := range plan.deviceAddrs {
		if err := bind(a, plan.listenDevice, true); err != nil {
			closeAll()
			return fmt.Errorf("UDP interface engine start failed: %v", err)
		}
	}
	e.udpSocks = socks
	for _, s := range socks {
		s.start()
	}
	if own > 0 {
		logging.Info("UDP Engine Started on %d listeners", own)
	}
	if len(plan.deviceAddrs) > 0 {
		logging.Info("UDP accept_proxy_interfaces sockets started on %v", plan.deviceAddrs)
	}
	return nil
}

// Reload applies a new config to a running engine. Handles:
//   - Backend reconciliation by name (kept / added / removed), preserving
//     balancer state, sticky stores, circuit breakers, and DNS resolvers
//     across renames-of-server-list-only. Goroutines for removed
//     backends are stopped.
//   - Per-site config swap on every existing HTTPS/HTTP bind group:
//     routes / ACL / headers / error pages / compression / cache all
//     hot-swapped via atomic.Pointer. In-flight requests keep their
//     old site reference; new requests see the new config.
//   - Bind-group composition changes: new bind addrs start a fresh
//     BindGroup, removed addrs gracefully drain.
//   - TLS certs hot-swapped on every BindGroup via atomic.Pointer
//     (operators can rotate Let's Encrypt certs without restart).
//
// All-or-nothing: every NEW bind addr is probed via net.Listen BEFORE
// any mutation. If any probe fails (port in use, missing perms), Reload
// returns the error and no state changes — operators keep their last
// good config running.
//
// Concurrency: serialized by reloadMu. Two SIGHUPs in quick succession
// queue; the second waits for the first to complete. Metrics are
// emitted via the engine's Metrics registry.
func (e *Engine) Reload(cfg *config.Config) error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	if e.stopping {
		return fmt.Errorf("reload: engine is shutting down")
	}

	logging.Info("Reloading config...")
	start := time.Now()

	// Pre-flight 1: listener expansion must succeed (it also parses every
	// listener's access lists and client CA), TLS version/cipher settings
	// must be valid, and every backend_tls config must build: a reload
	// never downgrades a backend to plaintext.
	expanded, err := ExpandListeners(cfg.Listeners)
	if err != nil {
		e.recordReload("fail", start)
		return fmt.Errorf("reload: listener expansion: %w", err)
	}
	if err := preflight(expanded, cfg.Backends, false); err != nil {
		e.recordReload("fail", start)
		return fmt.Errorf("reload: %w", err)
	}

	// Pre-flight 2: reject protocol changes (http <-> https) on existing
	// bind addresses, validate TLS keypairs for any NEW HTTPS bind groups,
	// and verify every NEW L7 bind addr (TCP, plus UDP when http3 is enabled)
	// is bindable RIGHT NOW before mutating any engine state.
	bgByAddr := make(map[string]*httpproxy.BindGroup, len(e.BindGroups))
	for _, bg := range e.BindGroups {
		bgByAddr[bg.Addr()] = bg
	}
	type newAddrProbe struct {
		http3 bool
	}
	newProbes := make(map[string]*newAddrProbe)
	for _, l := range expanded {
		if l.Protocol != "http" && l.Protocol != "https" {
			continue
		}
		if bg, kept := bgByAddr[l.Addr]; kept {
			if bg.ServesTLS() != (l.Protocol == "https") {
				e.recordReload("fail", start)
				return fmt.Errorf("reload: bind %s cannot change protocol on reload (running tls=%t, new protocol=%s); restart nvelox to apply it",
					l.Addr, bg.ServesTLS(), l.Protocol)
			}
			continue
		}
		if l.TLS != nil {
			if _, err := config.LoadKeyPair(l.TLS.Cert, l.TLS.Key); err != nil {
				e.recordReload("fail", start)
				return fmt.Errorf("reload: listener %s: tls cert/key: %w", l.Name, err)
			}
		}
		p, ok := newProbes[l.Addr]
		if !ok {
			p = &newAddrProbe{}
			newProbes[l.Addr] = p
		}
		if l.HTTP3 {
			p.http3 = true
		}
	}
	for addr, p := range newProbes {
		probe, perr := net.Listen("tcp", addr)
		if perr != nil {
			e.recordReload("fail", start)
			return fmt.Errorf("reload: cannot bind new addr %s: %w", addr, perr)
		}
		probe.Close()
		if p.http3 {
			uprobe, uerr := net.ListenPacket("udp", addr)
			if uerr != nil {
				e.recordReload("fail", start)
				return fmt.Errorf("reload: cannot bind UDP for new HTTP/3 addr %s: %w", addr, uerr)
			}
			uprobe.Close()
		}
	}

	// Pre-flight passed — apply mutations.
	// The listeners of a reload began when the engine did.
	e.beginTrust(expanded)
	// L4 listeners keep running as configured at start, except for:
	//   - access_log switch,
	//   - PROXY signing keys / replay window / clock skew (while trust CIDRs
	//     and interfaces are unchanged),
	//   - TLS cert/key/ClientCA/ciphers on existing L4 TCP-TLS listeners
	//     (swapped atomically via tlsConfigPtr),
	//   - listener rate limits (reconciled via atomic snapshot).
	// Any other L4 listener change (added, removed, backend, timeouts, ACL,
	// IP lists, or adding/removing TLS) logs a clear restart warning.
	totalRotated := 0
	var withoutCert []error
	seenL4 := make(map[string]bool, len(e.l4Running))
	for _, l := range expanded {
		if l.Protocol != "tcp" && l.Protocol != "udp" {
			continue
		}
		key := l4Key(l)
		running := e.l4Running[key]
		if running == nil {
			if len(e.l4Running) > 0 || e.l4Handler != nil {
				logging.Warn("[RELOAD] L4 listener %s (%s %s) added: restart nvelox to start it", l.Name, l.Protocol, l.Addr)
			}
			continue
		}
		seenL4[key] = true
		if running.accessLogOff != nil && l.accessLogOff != nil {
			running.accessLogOff.Store(l.accessLogOff.Load())
		}
		if running.Protocol == "tcp" && running.tlsConfigPtr != nil {
			if l.TLS == nil {
				logging.Warn("[RELOAD] L4 TLS listener %s: removing tls requires a restart to apply", l.Name)
			} else if nextTLS, err := buildL4TLSConfig(l); err != nil {
				logging.Error("[RELOAD] L4 TLS listener %s: failed to reload cert/key (keeping current): %v", l.Name, err)
				withoutCert = append(withoutCert, fmt.Errorf("L4 TLS listener %s: %w", l.Name, err))
			} else {
				running.tlsConfigPtr.Store(nextTLS)
				if running.tlsConns != nil {
					if closed := running.tlsConns.reverify(l.clientAuth); closed > 0 {
						logging.Info("[RELOAD] L4 TLS listener %s: closed %d active connection(s) failing reloaded client_auth policy", l.Name, closed)
					}
				}
				totalRotated++
			}
		} else if running.Protocol == "tcp" && running.TLS == nil && l.TLS != nil {
			logging.Warn("[RELOAD] L4 listener %s: enabling tls on a running tcp listener requires a restart to apply", l.Name)
		}
		if running.Protocol == "tcp" && running.TLS == nil && l.TLS == nil {
			if !sniRoutesEqual(running.SNIRoutes, l.SNIRoutes) {
				hadSNI := len(running.SNIRoutes) > 0
				hasSNI := len(l.SNIRoutes) > 0
				if hasSNI {
					running.sniRouter.Store(sni.NewRouter(l.SNIRoutes))
					if !hadSNI {
						logging.Warn("[RELOAD] L4 listener %s: enabled sni_routes live (restart nvelox to run SNI inspection on the epoll fast path)", l.Name)
					} else {
						logging.Info("[RELOAD] L4 listener %s: updated sni_routes (%d -> %d routes)", l.Name, len(running.SNIRoutes), len(l.SNIRoutes))
					}
				} else {
					running.sniRouter.Store(nil)
					logging.Warn("[RELOAD] L4 listener %s: disabled sni_routes live (restart nvelox to return to the epoll fast path)", l.Name)
				}
				running.SNIRoutes = slices.Clone(l.SNIRoutes)
			}
		}
		if unapplied := diffUnappliedL4(running, l); len(unapplied) > 0 {
			logging.Warn("[RELOAD] L4 listener %s: changes to %s require a restart to apply", l.Name, strings.Join(unapplied, ", "))
		}
		if running.proxyTrust == nil || l.proxyTrust == nil {
			continue
		}
		if !slices.Equal(running.AcceptProxyFrom, l.AcceptProxyFrom) || !slices.Equal(running.proxyInterfaces, l.proxyInterfaces) {
			logging.Warn("[RELOAD] listener %s: accept_proxy_from or accept_proxy_interfaces changed; restart nvelox to apply that (until then it keeps its current PROXY trust, keys, replay window and clock skew)", l.Name)
			continue
		}
		keys := l.proxyTrust.shared().Keys()
		if len(keys) == 0 && len(running.proxyTrust.shared().Keys()) > 0 {
			logging.Warn("[RELOAD] listener %s: accept_proxy_key_file was removed; restart nvelox to apply that (until then PROXY headers must be signed with its current keys)", l.Name)
			continue
		}
		running.proxyTrust.setKeys(keys)
		running.proxyTrust.shared().SetReplayWindow(l.proxyTrust.shared().ReplayWindowRequired())
		running.proxyTrust.shared().SetClockSkew(l.proxyTrust.shared().ClockSkew())
	}
	for key, running := range e.l4Running {
		if !seenL4[key] {
			logging.Warn("[RELOAD] L4 listener %s (%s %s) removed: restart nvelox to stop it", running.Name, running.Protocol, running.Addr)
		}
	}
	// server.state_dir: the running listeners have their keys now. The
	// trusts of this configuration note, and the keys it took out are
	// noted no further.
	e.noteTrusts(expanded)
	warnInsecureBackendTLS(cfg.Backends)
	e.Config = cfg
	e.shutdownTimeout.Store(int64(cfg.Server.ResolveShutdownTimeout()))
	// server.http3: the totals from now on, the rest for the HTTP/3
	// connections opened from now on.
	httpproxy.SetHTTP3Limits(cfg.Server.HTTP3.Resolve())
	beAdded, beRemoved, beUpdated := e.reconcileBackends(cfg)
	e.publishBackends()
	e.reconcileRateLimiters(expanded)
	sitesSwapped, bgAdded, bgRemoved, swappedRotated, swappedCertErrs, l7Err := e.reloadL7Sites(expanded)
	if l7Err != nil {
		e.recordReload("fail", start)
		return fmt.Errorf("reload: %w", l7Err)
	}
	totalRotated += swappedRotated
	withoutCert = append(withoutCert, swappedCertErrs...)
	logging.Info("Reload complete: backends +%d/-%d/~%d, bind groups +%d/-%d, %d sites swapped, %d TLS certs rotated",
		beAdded, beRemoved, beUpdated, bgAdded, bgRemoved, sitesSwapped, totalRotated)
	if len(withoutCert) > 0 {
		// The configuration is applied, and a site of it cannot be served
		// over TLS: that is said, and the reload is not counted as one
		// that did what it was asked.
		for _, err := range withoutCert {
			logging.Error("[RELOAD] no certificate: %v", err)
		}
		e.recordReload("fail", start)
		return nil
	}
	e.recordReload("ok", start)
	return nil
}

// diffUnappliedL4 returns the names of non-reloadable L4 listener fields that
// changed between running and next.
func diffUnappliedL4(running, next *ListenerConfig) []string {
	var out []string
	if running.Backend != next.Backend {
		out = append(out, "backend")
	}
	if running.Timeouts != next.Timeouts {
		out = append(out, "timeouts")
	}
	if !slices.Equal(running.IPAllowlist, next.IPAllowlist) {
		out = append(out, "ip_allowlist")
	}
	if !slices.Equal(running.IPDenylist, next.IPDenylist) {
		out = append(out, "ip_denylist")
	}
	if !aclRulesEqual(running.ACL, next.ACL) {
		out = append(out, "acl")
	}
	return out
}

// purgeCaches evicts cached HTTP responses across active L7 bind groups.
// When listener is non-empty, only sites matching that listener name are
// purged, and admin.ErrListenerNotFound is returned if no active site matches.
func (e *Engine) purgeCaches(listener, prefix string, all bool) (int, error) {
	e.reloadMu.Lock()
	groups := append([]*httpproxy.BindGroup(nil), e.BindGroups...)
	e.reloadMu.Unlock()

	total := 0
	found := false
	for _, bg := range groups {
		n, ok := bg.PurgeCache(listener, prefix, all)
		total += n
		if ok {
			found = true
		}
	}
	if listener != "" && !found {
		return 0, admin.ErrListenerNotFound
	}
	return total, nil
}

func sniRoutesEqual(a, b []config.SNIRoute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func aclRulesEqual(a, b []config.ACLRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Action != b[i].Action || a[i].Status != b[i].Status ||
			!slices.Equal(a[i].Match.SourceIP, b[i].Match.SourceIP) ||
			a[i].Match.PathPrefix != b[i].Match.PathPrefix ||
			a[i].Match.PathRegex != b[i].Match.PathRegex ||
			!slices.Equal(a[i].Match.Method, b[i].Match.Method) {
			return false
		}
	}
	return true
}

// recordReload emits the reload outcome to the metrics registry.
// nvelox_reload_total{result="ok|fail"} counts total reloads; the
// duration histogram tracks how long each Reload took (operators can
// alert on slow reloads which usually indicate slow drains).
func (e *Engine) recordReload(result string, start time.Time) {
	if e.Metrics == nil {
		return
	}
	e.Metrics.GetCounter("nvelox_reload_total", map[string]string{"result": result}).Inc()
	e.Metrics.GetHistogram("nvelox_reload_duration_seconds").Observe(time.Since(start).Seconds())
}

// reloadL7Sites reconciles the L7 (HTTP/HTTPS) listener set against the
// new config:
//   - bind addrs in BOTH old and new: ReplaceSites atomic swap.
//   - bind addrs only in NEW: start a fresh BindGroup, append to engine.
//   - bind addrs only in OLD: graceful Stop (10s drain) in background.
//
// All-or-nothing: pre-flight every NEW addr by attempting to bind a
// socket. If any port is unavailable we abort the entire L7 reload
// before mutating any engine state — operators get a clear "reload
// failed, keeping current state" outcome rather than a half-applied mess.
// Pre-existing bind groups are left running on failure.
//
// Returns the counts (sites swapped on existing groups, bind groups
// added, bind groups removed). expanded is the new config's listener set as
// Reload expanded (and pre-flighted) it.
func (e *Engine) reloadL7Sites(expanded []*ListenerConfig) (swapped, added, removed, rotated int, certErrs []error, err error) {
	bgByAddr := make(map[string]*httpproxy.BindGroup, len(e.BindGroups))
	for _, bg := range e.BindGroups {
		bgByAddr[bg.Addr()] = bg
	}

	type group struct {
		protocol string
		http3    bool
		sites    []*httpproxy.HTTPServer
		l7l      []*ListenerConfig // matching listener configs for the group
	}
	newGroups := make(map[string]*group)
	for _, l := range expanded {
		if l.Protocol != "http" && l.Protocol != "https" {
			continue
		}
		g, ok := newGroups[l.Addr]
		if !ok {
			g = &group{protocol: l.Protocol}
			newGroups[l.Addr] = g
		}
		if l.HTTP3 {
			g.http3 = true
		}
		g.l7l = append(g.l7l, l)
	}

	// Verify no kept bind group changes protocol (http <-> https) before
	// building replacement sites or detaching live caches.
	for addr, g := range newGroups {
		if bg, kept := bgByAddr[addr]; kept {
			if bg.ServesTLS() != (g.protocol == "https") {
				return 0, 0, 0, 0, nil, fmt.Errorf("bind %s cannot change protocol on reload (running tls=%t, new protocol=%s)",
					addr, bg.ServesTLS(), g.protocol)
			}
		}
	}

	// Pre-flight: every NEW addr must be bindable RIGHT NOW (TCP, and UDP if
	// HTTP/3 is enabled). Done before building sites or detaching live caches
	// so a failed reload leaves existing caches completely untouched.
	var newAddrs []string
	for addr := range newGroups {
		if _, kept := bgByAddr[addr]; kept {
			continue
		}
		newAddrs = append(newAddrs, addr)
	}
	for _, addr := range newAddrs {
		probe, perr := net.Listen("tcp", addr)
		if perr != nil {
			logging.Error("[RELOAD] cannot bind new addr %s (%v) — aborting L7 reload, keeping current state", addr, perr)
			return 0, 0, 0, 0, nil, fmt.Errorf("cannot bind new addr %s: %w", addr, perr)
		}
		probe.Close()
		if newGroups[addr].http3 {
			uprobe, uerr := net.ListenPacket("udp", addr)
			if uerr != nil {
				logging.Error("[RELOAD] cannot bind UDP for new HTTP/3 addr %s (%v) — aborting L7 reload, keeping current state", addr, uerr)
				return 0, 0, 0, 0, nil, fmt.Errorf("cannot bind UDP for new HTTP/3 addr %s: %w", addr, uerr)
			}
			uprobe.Close()
		}
	}

	// Mutations from this point. Collect any runtime error rather than
	// swallowing it so Reload() accurately reports failure.
	var firstErr error

	// 1. ReplaceSites on bind groups present in BOTH old and new, transferring
	// live ResponseCache instances across reload when CacheConfig is unchanged.
	for addr, g := range newGroups {
		bg, kept := bgByAddr[addr]
		if !kept {
			continue
		}
		oldSites := bg.Sites()
		oldSiteByName := make(map[string]*httpproxy.HTTPServer, len(oldSites))
		for _, os := range oldSites {
			if os != nil && os.Listener != nil {
				oldSiteByName[os.Listener.Name] = os
			}
		}
		g.sites = make([]*httpproxy.HTTPServer, 0, len(g.l7l))
		for _, l := range g.l7l {
			var existingCache *httpproxy.Cache
			var existingIPRL *middleware.IPRateLimiter
			if oldSite, ok := oldSiteByName[l.Name]; ok {
				if l.Cache.Enabled && reflect.DeepEqual(oldSite.CacheConfig(), l.Cache) {
					existingCache = oldSite.DetachCache()
				}
				if l.IPRateLimit.RequestsPerSecond > 0 && oldSite.IPRateLimitConfig() == l.IPRateLimit {
					existingIPRL = oldSite.DetachIPRateLimiter()
				}
			}
			site := e.buildL7SiteWithPreserved(l, existingCache, existingIPRL)
			g.sites = append(g.sites, site)
		}
		rot, cerr, rerr := bg.ReplaceSitesWithCerts(g.sites)
		if rerr != nil {
			logging.Error("[RELOAD] bind group %s ReplaceSites: %v", addr, rerr)
			for _, s := range g.sites {
				s.Close()
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("bind group %s ReplaceSites: %w", addr, rerr)
			}
			continue
		}
		rotated += rot
		if cerr != nil {
			certErrs = append(certErrs, cerr)
		}
		swapped++
	}

	// 2. Start fresh BindGroup for NEW addrs.
	for _, addr := range newAddrs {
		g := newGroups[addr]
		g.sites = make([]*httpproxy.HTTPServer, 0, len(g.l7l))
		for _, l := range g.l7l {
			g.sites = append(g.sites, e.buildL7Site(l))
		}
		bg := httpproxy.NewBindGroup(addr, g.protocol)
		bg.SetServeGate(e.serveGate, e.runDone())
		for _, s := range g.sites {
			bg.AddSite(s)
		}
		if serr := bg.Start(); serr != nil {
			logging.Error("[RELOAD] bind group %s Start: %v", addr, serr)
			for _, s := range g.sites {
				s.Close()
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("bind group %s Start: %w", addr, serr)
			}
			continue
		}
		e.BindGroups = append(e.BindGroups, bg)
		added++
		logging.Info("[RELOAD] Added bind group %s with %d site(s)", addr, len(g.sites))
	}

	// 3. Graceful Stop of bind groups present in OLD but not NEW. Shutdown
	// drains in-flight requests using the engine's configured ShutdownTimeout
	// in a background goroutine so SIGHUP itself doesn't block on slow clients.
	drainTimeout := e.ShutdownTimeout()
	survivors := e.BindGroups[:0]
	for _, bg := range e.BindGroups {
		if _, kept := newGroups[bg.Addr()]; kept {
			survivors = append(survivors, bg)
			continue
		}
		addr := bg.Addr()
		removed++
		go func(bg *httpproxy.BindGroup, addr string, timeout time.Duration) {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			if err := bg.Stop(ctx); err != nil {
				logging.Warn("[RELOAD] bind group %s graceful Stop: %v", addr, err)
			} else {
				logging.Info("[RELOAD] Removed bind group %s (drained)", addr)
			}
		}(bg, addr, drainTimeout)
	}
	e.BindGroups = survivors

	// 4. Refresh engine.Listeners and engine.HTTPServers so operators
	// looking at engine state see the up-to-date list.
	e.Listeners = expanded
	e.HTTPServers = e.HTTPServers[:0]
	for _, bg := range e.BindGroups {
		if g, ok := newGroups[bg.Addr()]; ok {
			e.HTTPServers = append(e.HTTPServers, g.sites...)
		}
	}
	return swapped, added, removed, rotated, certErrs, firstErr
}

func (e *Engine) initBackends() {
	for i := range e.Config.Backends {
		e.initBackend(&e.Config.Backends[i])
	}
}

// logsAccess reports whether the listener writes access-log lines now: a
// reload can turn them off or on under a running TCP or UDP listener.
// A session that has no listener (nil) logs as before.
func (l *ListenerConfig) logsAccess() bool {
	return l == nil || l.accessLogOff == nil || !l.accessLogOff.Load()
}

// ExpandListeners takes the raw []config.Listener (as loaded from YAML)
// and produces the engine-side []*ListenerConfig with port ranges
// expanded into individual single-port entries.
//
// Used at startup by main.go and at SIGHUP reload by Engine.Reload so
// the two paths can't drift. A bind like ":2000-2025" produces 26
// listeners with Port set, each carrying the same per-listener config.
// Each listener's derived state (access lists, client CA) is built here, once
// per config entry, so a bad value fails the expansion.
func ExpandListeners(listeners []config.Listener) ([]*ListenerConfig, error) {
	expanded := make([]*ListenerConfig, 0, len(listeners))
	for _, l := range listeners {
		host, portStr, err := net.SplitHostPort(l.Bind)
		if err != nil {
			return nil, fmt.Errorf("listener %s: invalid bind %q: %v", l.Name, l.Bind, err)
		}
		var tlsCfg *config.TLSConfig
		if l.TLS.Cert != "" {
			tlsCfgCopy := l.TLS
			tlsCfg = &tlsCfgCopy
		}

		base := ListenerConfig{
			Name:            l.Name,
			Protocol:        l.Protocol,
			ZeroCopy:        l.ZeroCopy,
			Backend:         l.Backend,
			RateLimit:       l.RateLimit,
			Timeouts:        l.Timeouts,
			TLS:             tlsCfg,
			HTTP3:           l.HTTP3,
			H2C:             l.H2C,
			SNIRoutes:       slices.Clone(l.SNIRoutes),
			Routes:          l.Routes,
			Headers:         l.Headers,
			IPAllowlist:     l.IPAllowlist,
			IPDenylist:      l.IPDenylist,
			MaxBodySize:     l.MaxBodySize,
			IPRateLimit:     l.IPRateLimit,
			ACL:             l.ACL,
			TrustedProxies:  l.TrustedProxies,
			AcceptProxyFrom: l.AcceptProxyFrom,
			proxyTrust:      newProxyTrust(l.AcceptProxyFrom, l.AcceptProxyKeys, l.ReplayWindowRequired(), l.ClockSkew()),
			proxyInterfaces: l.AcceptProxyInterfaces,
			accessLogOff:    new(atomic.Bool),
			ServerNames:     l.ServerNames,
			DefaultServer:   l.DefaultServer,
			Compression:     l.Compression,
			ErrorPages:      l.ErrorPages,
			Buffering:       l.Buffering,
			Cache:           l.Cache,
			RequestID:       l.RequestID,
		}
		base.accessLogOff.Store(!l.AccessLogOn())
		if err := base.prepare(); err != nil {
			return nil, err
		}

		// Copy fields explicitly instead of assigning the struct by value so
		// base.sniRouter (an atomic.Pointer) is never copied by value.
		mk := func(name, addr string, port int) *ListenerConfig {
			lc := &ListenerConfig{
				Name:            name,
				Addr:            addr,
				Port:            port,
				Protocol:        base.Protocol,
				ZeroCopy:        base.ZeroCopy,
				Backend:         base.Backend,
				SendProxyV2:     base.SendProxyV2,
				RateLimit:       base.RateLimit,
				Timeouts:        base.Timeouts,
				TLS:             base.TLS,
				HTTP3:           base.HTTP3,
				H2C:             base.H2C,
				SNIRoutes:       slices.Clone(base.SNIRoutes),
				Routes:          base.Routes,
				Headers:         base.Headers,
				IPAllowlist:     base.IPAllowlist,
				IPDenylist:      base.IPDenylist,
				MaxBodySize:     base.MaxBodySize,
				IPRateLimit:     base.IPRateLimit,
				ACL:             base.ACL,
				TrustedProxies:  base.TrustedProxies,
				AcceptProxyFrom: base.AcceptProxyFrom,
				proxyTrust:      base.proxyTrust,
				proxyInterfaces: base.proxyInterfaces,
				ServerNames:     base.ServerNames,
				DefaultServer:   base.DefaultServer,
				Compression:     base.Compression,
				ErrorPages:      base.ErrorPages,
				Buffering:       base.Buffering,
				Cache:           base.Cache,
				RequestID:       base.RequestID,
				accessLogOff:    base.accessLogOff,
				access:          base.access,
				clientAuth:      base.clientAuth,
				prepared:        base.prepared,
				udpRefusals:     base.udpRefusals,
			}
			if r := base.sniRouter.Load(); r != nil {
				lc.sniRouter.Store(r)
			}
			return lc
		}

		if strings.Contains(portStr, "-") {
			parts := strings.Split(portStr, "-")
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("listener %s: invalid port range %q", l.Name, portStr)
			}
			for p := start; p <= end; p++ {
				lc := mk(fmt.Sprintf("%s-%d", l.Name, p), net.JoinHostPort(host, strconv.Itoa(p)), p)
				lc.rangeSize, lc.rangeIndex = end-start+1, p-start
				expanded = append(expanded, lc)
			}
		} else {
			p, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, fmt.Errorf("listener %s: invalid port %q: %v", l.Name, portStr, err)
			}
			lc := mk(l.Name, l.Bind, p)
			lc.rangeSize = 1
			expanded = append(expanded, lc)
		}
	}
	return expanded, nil
}

// buildL7Site constructs a fresh httpproxy.HTTPServer (Site) from a
// core.ListenerConfig. Used at startup by Engine.Start and at SIGHUP
// reload by Engine.reloadL7Sites to swap per-site config without
// disturbing in-flight connections.
//
// Always builds against the engine's CURRENT balancers/backends maps —
// so a reload that adds/changes backends sees the new state.
func (e *Engine) buildL7Site(l *ListenerConfig) *httpproxy.HTTPServer {
	return e.buildL7SiteWithPreserved(l, nil, nil)
}

func (e *Engine) buildL7SiteWithCache(l *ListenerConfig, existingCache *httpproxy.Cache) *httpproxy.HTTPServer {
	return e.buildL7SiteWithPreserved(l, existingCache, nil)
}

func (e *Engine) buildL7SiteWithPreserved(l *ListenerConfig, existingCache *httpproxy.Cache, existingIPRL *middleware.IPRateLimiter) *httpproxy.HTTPServer {
	var rl interface{ Allow() bool }
	if limiter := e.rateLimiter(l.Name); limiter != nil {
		rl = limiter
	}
	httpL := &httpproxy.ListenerConfig{
		ProxyTrust:            l.proxyTrust.shared(),
		Name:                  l.Name,
		Addr:                  l.Addr,
		Protocol:              l.Protocol,
		Backend:               l.Backend,
		Port:                  l.Port,
		TLS:                   l.TLS,
		HTTP3:                 l.HTTP3,
		H2C:                   l.H2C,
		Routes:                l.Routes,
		Headers:               l.Headers,
		IPAllowlist:           l.IPAllowlist,
		IPDenylist:            l.IPDenylist,
		MaxBodySize:           l.MaxBodySize,
		IPRateLimit:           l.IPRateLimit,
		ACL:                   l.ACL,
		TrustedProxies:        l.TrustedProxies,
		ServerNames:           l.ServerNames,
		DefaultServer:         l.DefaultServer,
		Compression:           l.Compression,
		ErrorPages:            l.ErrorPages,
		Buffering:             l.Buffering,
		Cache:                 l.Cache,
		ExistingCache:         existingCache,
		ExistingIPRateLimiter: existingIPRL,
		RequestID:             l.RequestID,
		Timeouts:              l.Timeouts,
		ClientAuth:            l.clientAuth,
		AccessLogOff:          !l.logsAccess(),
	}
	connLimiters := make(map[string]httpproxy.ConnLimiterI)
	for k, v := range e.ConnLimiters {
		connLimiters[k] = v
	}
	passiveHealth := make(map[string]httpproxy.PassiveHealthI)
	for k, v := range e.PassiveHealth {
		passiveHealth[k] = v
	}
	cbs := make(map[string]httpproxy.CircuitBreakerI)
	for k, v := range e.CircuitBreakers {
		cbs[k] = v
	}
	v := e.backends()
	return httpproxy.NewHTTPServer(httpL, v.Balancers, v.Backends, rl, connLimiters, passiveHealth, v.StickyStores, cbs)
}

// backendSpecs converts a backend's resolved server entries into weighted /
// backup lb.ServerSpecs.
func backendSpecs(be config.Backend) []lb.ServerSpec {
	entries := be.ResolvedServers()
	specs := make([]lb.ServerSpec, len(entries))
	for i, ent := range entries {
		w := ent.Weight
		if w <= 0 {
			w = 1
		}
		specs[i] = lb.ServerSpec{
			Address: ent.Address,
			Weight:  w,
			Backup:  ent.Backup,
		}
	}
	return specs
}

func addrsFromSpecs(specs []lb.ServerSpec) []string {
	addrs := make([]string, len(specs))
	for i, sp := range specs {
		addrs[i] = sp.Address
	}
	return addrs
}

// buildBackendTLSConfig builds a backend_tls client *tls.Config (CA pool,
// optional mTLS client cert/key, Insecure, ServerName, TLS >= 1.2).
func buildBackendTLSConfig(cfg config.BackendTLSConfig) (*tls.Config, error) {
	return httpproxy.BuildBackendTLSConfig(cfg)
}

func commonServerHost(entries []config.ServerEntry) (string, bool) {
	host := ""
	for _, ent := range entries {
		s := ent.Address
		h := s
		if sh, _, err := net.SplitHostPort(s); err == nil {
			h = sh
		}
		h = strings.Trim(h, "[]")
		if h == "" || net.ParseIP(h) != nil || (host != "" && !strings.EqualFold(h, host)) {
			return "", false
		}
		if host == "" {
			host = h
		}
	}
	return host, host != ""
}

func buildL4BackendTLS(be *config.Backend) (*tls.Config, error) {
	tlsCfg, err := buildBackendTLSConfig(be.BackendTLS)
	if err != nil {
		return nil, err
	}
	if tlsCfg.ServerName == "" && be.ResolveInterval != "" {
		if host, ok := commonServerHost(be.ResolvedServers()); ok {
			tlsCfg.ServerName = host
		}
	}
	return tlsCfg, nil
}

// initBackend wires one backend's balancer, TLS config, conn limiter, passive
// health, sticky store, circuit breaker, DNS resolver, and active health
// checker. Used by initBackends at startup and by reconcileBackends for added
// backends on SIGHUP reload.
func (e *Engine) initBackend(be *config.Backend) {
	specs := backendSpecs(*be)
	balancer := lb.NewBalancerSpecs(be.Balance, specs)
	if ss := be.ResolveSlowStart(); ss > 0 {
		if sb, ok := balancer.(lb.SpecBalancer); ok {
			sb.SetSlowStart(ss)
		}
	}
	e.Balancers[be.Name] = balancer
	e.Backends[be.Name] = be
	logging.Info("Initialized backend %s with %s balancing", be.Name, normalizeBalance(be.Balance))

	if e.BackendTLS == nil {
		e.BackendTLS = make(map[string]*tls.Config)
	}
	if be.BackendTLS.Enabled {
		if tlsCfg, err := buildL4BackendTLS(be); err != nil {
			logging.Error("[TLS] backend %s: backend_tls invalid: %v — L4 connections to it will be refused (never plaintext)", be.Name, err)
			delete(e.BackendTLS, be.Name)
		} else {
			e.BackendTLS[be.Name] = tlsCfg
		}
	}

	if be.MaxConnections > 0 {
		e.ConnLimiters[be.Name] = NewConnLimiter(be.MaxConnections)
		logging.Info("Connection limiter for %s: max %d", be.Name, be.MaxConnections)
	}

	if be.HealthCheck.Passive.MaxFails > 0 {
		e.PassiveHealth[be.Name] = NewPassiveHealthTracker(be.Name, be.HealthCheck.Passive.MaxFails, balancer)
		logging.Info("Passive health for %s: max_fails=%d", be.Name, be.HealthCheck.Passive.MaxFails)
	}

	if be.StickySession.Type == "header" || be.StickySession.Type == "ip_hash" {
		ttl := 1 * time.Hour
		if be.StickySession.TTL != "" {
			if d, err := time.ParseDuration(be.StickySession.TTL); err == nil {
				ttl = d
			}
		}
		e.StickyStores[be.Name] = sticky.NewStore(ttl)
		logging.Info("Sticky session for %s: type=%s, ttl=%v", be.Name, be.StickySession.Type, ttl)
	} else if be.StickySession.Type == "cookie" {
		logging.Info("Sticky session for %s: type=cookie", be.Name)
	}

	if be.CircuitBreaker.Enabled {
		cbTimeout := 30 * time.Second
		if be.CircuitBreaker.Timeout != "" {
			if d, err := time.ParseDuration(be.CircuitBreaker.Timeout); err == nil {
				cbTimeout = d
			}
		}
		e.CircuitBreakers[be.Name] = circuitbreaker.New(
			be.CircuitBreaker.Threshold,
			cbTimeout,
			be.CircuitBreaker.HalfOpenMax,
		)
		logging.Info("Circuit breaker for %s: threshold=%d, timeout=%v", be.Name, be.CircuitBreaker.Threshold, cbTimeout)
	}

	e.startBackendResolver(be, balancer)
	e.startBackendChecker(be, balancer)
}

// teardownBackend stops every goroutine and releases every resource
// associated with a backend name. Used by reconcileBackends when a
// backend is removed from the config on reload.
//
// In-flight requests that captured the old balancer via closure
// (httpproxy.ReverseProxy.Director) continue to run against it — Go's
// GC keeps it alive until those requests complete. Memory is reclaimed
// naturally; no leak.
func (e *Engine) teardownBackend(name string) {
	if c, ok := e.Checkers[name]; ok {
		c.Stop()
		delete(e.Checkers, name)
	}
	if r, ok := e.DNSResolvers[name]; ok {
		r.Stop()
		delete(e.DNSResolvers, name)
	}
	if s, ok := e.StickyStores[name]; ok {
		s.Stop()
		delete(e.StickyStores, name)
	}
	delete(e.Balancers, name)
	delete(e.Backends, name)
	delete(e.BackendTLS, name)
	delete(e.ConnLimiters, name)
	delete(e.PassiveHealth, name)
	delete(e.CircuitBreakers, name)
}

func normalizeBalance(algo string) string {
	switch algo {
	case "", "roundrobin", "round_robin", "wrr", "weighted":
		return "roundrobin"
	case "leastconn", "least_conn":
		return "leastconn"
	case "random":
		return "random"
	case "p2c", "power_of_two":
		return "p2c"
	case "consistent_hash", "maglev", "hash", "ip_hash":
		return "consistent_hash"
	default:
		return algo
	}
}

func (e *Engine) startBackendResolver(be *config.Backend, balancer lb.Balancer) {
	if be.ResolveInterval == "" {
		return
	}
	interval, err := time.ParseDuration(be.ResolveInterval)
	if err == nil && interval > 0 {
		specs := backendSpecs(*be)
		resolver := discovery.NewDNSResolverSpecs(be.Name, specs, interval, be.AllowPrivateIPs, func(resolved []lb.ServerSpec) {
			if sb, ok := balancer.(lb.SpecBalancer); ok {
				sb.UpdateServerSpecs(resolved)
				return
			}
			balancer.UpdateServers(addrsFromSpecs(resolved))
		})
		resolver.Start()
		e.DNSResolvers[be.Name] = resolver
	}
}

func (e *Engine) startBackendChecker(be *config.Backend, balancer lb.Balancer) {
	if be.HealthCheck.Active.Interval == "" {
		return
	}
	checker := health.NewChecker(be.HealthCheck, be)
	checker.SetServersFunc(balancer.Servers)
	hcType := strings.ToLower(be.HealthCheck.Active.Type)
	if be.BackendTLS.Enabled && (hcType == "https" || hcType == "http" || hcType == "grpc") {
		if tlsCfg := e.BackendTLS[be.Name]; tlsCfg != nil {
			checker.SetTLSConfig(tlsCfg.Clone())
		}
	}
	checker.OnStatusChange = func(server string, healthy bool) {
		log.Printf("Health status change for backend %s, server %s: healthy=%t", be.Name, server, healthy)
		balancer.UpdateStatus(server, healthy)
	}
	e.Checkers[be.Name] = checker
	checker.Start()
}

// reconcileBackends diffs the running config against newCfg and applies
// the minimum change set:
//
//   - Backends still present (KEPT): preserve balancer (when Balance is
//     unchanged), sticky store (when StickySession type/TTL are unchanged),
//     and circuit breaker (when CBConfig is unchanged); update ServerSpecs
//     and SlowStart in place; rebuild or restart Balancers, BackendTLS,
//     ConnLimiters, PassiveHealth, StickyStores, CircuitBreakers,
//     DNSResolvers, and active health Checkers whenever their configuration
//     changes (and always reload BackendTLS cert/CA files when enabled so
//     in-place rotation takes effect on SIGHUP).
//   - New backends (ADDED): init from scratch via initBackend.
//   - Backends gone from new config (REMOVED): teardownBackend stops
//     all goroutines (health checker, DNS resolver, sticky cleanup)
//     and drops the maps. No goroutine leaks.
//
// Returns counts (added, removed, updated) for logging.
func (e *Engine) reconcileBackends(newCfg *config.Config) (added, removed, updated int) {
	if e.BackendTLS == nil {
		e.BackendTLS = make(map[string]*tls.Config)
	}
	newByName := make(map[string]*config.Backend, len(newCfg.Backends))
	for i := range newCfg.Backends {
		newByName[newCfg.Backends[i].Name] = &newCfg.Backends[i]
	}

	// Phase 1: tear down REMOVED backends. Collect names first so we
	// don't mutate maps while iterating.
	toRemove := make([]string, 0)
	for name := range e.Balancers {
		if _, kept := newByName[name]; !kept {
			toRemove = append(toRemove, name)
		}
	}
	for _, name := range toRemove {
		e.teardownBackend(name)
		removed++
		logging.Info("[RELOAD] Removed backend: %s", name)
	}

	// Phase 2: update KEPT backends; add NEW ones.
	for name, be := range newByName {
		if bal, kept := e.Balancers[name]; kept {
			// Refresh the cached *config.Backend pointer so per-request reads
			// (Backend.Retry, Backend.Timeouts.*, Backend.HashKey, etc.) see the new values.
			old := e.Backends[name]
			e.Backends[name] = be
			changed := false

			oldSpecs := backendSpecs(*old)
			newSpecs := backendSpecs(*be)
			serversChanged := !slices.Equal(oldSpecs, newSpecs)
			balanceChanged := normalizeBalance(old.Balance) != normalizeBalance(be.Balance)
			slowStartChanged := old.ResolveSlowStart() != be.ResolveSlowStart()
			if balanceChanged {
				bal = lb.NewBalancerSpecs(be.Balance, newSpecs)
				if ss := be.ResolveSlowStart(); ss > 0 {
					if sb, ok := bal.(lb.SpecBalancer); ok {
						sb.SetSlowStart(ss)
					}
				}
				e.Balancers[name] = bal
				changed = true
				logging.Info("[RELOAD] Rebuilt backend %s balancer (%s → %s)", name, normalizeBalance(old.Balance), normalizeBalance(be.Balance))
			} else {
				if serversChanged {
					if sb, ok := bal.(lb.SpecBalancer); ok {
						sb.UpdateServerSpecs(newSpecs)
					} else {
						bal.UpdateServers(addrsFromSpecs(newSpecs))
					}
					changed = true
					logging.Info("[RELOAD] Updated backend %s server specs (%d → %d servers)",
						name, len(oldSpecs), len(newSpecs))
				}
				if slowStartChanged {
					if sb, ok := bal.(lb.SpecBalancer); ok {
						sb.SetSlowStart(be.ResolveSlowStart())
					}
					changed = true
					logging.Info("[RELOAD] Updated backend %s slow_start (%v → %v)",
						name, old.ResolveSlowStart(), be.ResolveSlowStart())
				}
				if old.Balance != be.Balance || old.SlowStart != be.SlowStart {
					changed = true
				}
			}

			if old.HashKey != be.HashKey || old.ResolvedProtocol() != be.ResolvedProtocol() {
				changed = true
			}

			// BackendTLS (always rebuild from disk when enabled so SIGHUP picks
			// up in-place CA / client cert rotations; fail closed on error).
			tlsConfigChanged := be.BackendTLS != old.BackendTLS
			if be.BackendTLS.Enabled {
				if tlsCfg, err := buildL4BackendTLS(be); err != nil {
					logging.Error("[RELOAD] backend %s: backend_tls invalid: %v — refusing L4 connections (never plaintext)", name, err)
					delete(e.BackendTLS, name)
				} else {
					e.BackendTLS[name] = tlsCfg
				}
			} else {
				delete(e.BackendTLS, name)
			}
			if tlsConfigChanged {
				changed = true
			}

			// ConnLimiters
			if be.MaxConnections != old.MaxConnections {
				if be.MaxConnections > 0 {
					e.ConnLimiters[name] = NewConnLimiter(be.MaxConnections)
				} else {
					delete(e.ConnLimiters, name)
				}
				changed = true
			}

			// PassiveHealth
			if be.HealthCheck.Passive.MaxFails != old.HealthCheck.Passive.MaxFails || balanceChanged {
				if be.HealthCheck.Passive.MaxFails > 0 {
					e.PassiveHealth[name] = NewPassiveHealthTracker(name, be.HealthCheck.Passive.MaxFails, bal)
				} else {
					delete(e.PassiveHealth, name)
				}
				changed = true
			}

			// StickyStores (preserve instance when type and TTL are unchanged)
			if be.StickySession.Type != old.StickySession.Type || be.StickySession.TTL != old.StickySession.TTL {
				if s, ok := e.StickyStores[name]; ok {
					s.Stop()
					delete(e.StickyStores, name)
				}
				if be.StickySession.Type == "header" || be.StickySession.Type == "ip_hash" {
					ttl := 1 * time.Hour
					if be.StickySession.TTL != "" {
						if d, err := time.ParseDuration(be.StickySession.TTL); err == nil {
							ttl = d
						}
					}
					e.StickyStores[name] = sticky.NewStore(ttl)
				}
				changed = true
			}

			// CircuitBreakers
			if be.CircuitBreaker != old.CircuitBreaker {
				if be.CircuitBreaker.Enabled {
					cbTimeout := 30 * time.Second
					if be.CircuitBreaker.Timeout != "" {
						if d, err := time.ParseDuration(be.CircuitBreaker.Timeout); err == nil {
							cbTimeout = d
						}
					}
					e.CircuitBreakers[name] = circuitbreaker.New(
						be.CircuitBreaker.Threshold,
						cbTimeout,
						be.CircuitBreaker.HalfOpenMax,
					)
				} else {
					delete(e.CircuitBreakers, name)
				}
				changed = true
			}

			// DNSResolvers
			if serversChanged || balanceChanged || be.ResolveInterval != old.ResolveInterval || be.AllowPrivateIPs != old.AllowPrivateIPs {
				if r, ok := e.DNSResolvers[name]; ok {
					r.Stop()
					delete(e.DNSResolvers, name)
				}
				e.startBackendResolver(be, bal)
				changed = true
			}

			// Active Health Checkers (also restart when BackendTLS is enabled so
			// in-place CA / client cert rotation propagates to HTTPS/gRPC probes).
			checkerConfigChanged := serversChanged || balanceChanged || be.HealthCheck.Active != old.HealthCheck.Active ||
				be.SendProxyV2 != old.SendProxyV2 || !bytes.Equal(be.SendProxyKey, old.SendProxyKey) || tlsConfigChanged
			if checkerConfigChanged || (be.BackendTLS.Enabled && e.Checkers[name] != nil) {
				if c, ok := e.Checkers[name]; ok {
					c.Stop()
					delete(e.Checkers, name)
				}
				e.startBackendChecker(be, bal)
				if checkerConfigChanged {
					changed = true
				}
			}

			if changed {
				updated++
			}
		} else {
			e.initBackend(be)
			added++
			logging.Info("[RELOAD] Added backend: %s", name)
		}
	}
	return added, removed, updated
}

// getAddrs returns the bind addresses of the listeners of proto without
// TLS (UDP; plain TCP runs its own accept loops — see l4tcp.go).
func (e *Engine) getAddrs(proto string) []string {
	addrs := make([]string, 0)
	for _, l := range e.Listeners {
		// Skip HTTP/HTTPS listeners (handled by HTTPServer) and TLS TCP listeners
		if l.Protocol == "http" || l.Protocol == "https" {
			continue
		}
		if l.Protocol == proto && l.TLS == nil {
			addrs = append(addrs, l.Addr)
			logging.Info("Registering listener %s on %s", l.Name, l.Addr)
		}
	}
	return addrs
}

// closeTCPListeners closes the plain L4 TCP and TLS listeners (idempotent:
// a second Close just returns an error) so their accept loops exit.
func (e *Engine) closeTCPListeners() {
	for _, f := range e.l4Fast {
		f.stop()
	}
	for _, tl := range e.tcpListeners {
		tl.ln.Close()
	}
	for _, l := range e.tlsListeners {
		l.Close()
	}
}

func (e *Engine) getTLSListeners() []*ListenerConfig {
	var result []*ListenerConfig
	for _, l := range e.Listeners {
		if l.Protocol == "tcp" && l.TLS != nil {
			result = append(result, l)
		}
	}
	return result
}

// warnIfKeyWorldReadable logs a WARN if a private-key file on disk has
// group or world permission bits set. Doesn't refuse the load (operators
// sometimes can't change perms in containerized / mounted-secret setups),
// but surfaces the issue at startup so it isn't silent.
func warnIfKeyWorldReadable(keyPath string) {
	if keyPath == "" {
		return
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		return
	}
	// Refuse if any of group/other bits are set.
	if fi.Mode().Perm()&0o077 != 0 {
		logging.Warn("[TLS] Private key %q has overly permissive mode %o — recommend 0600",
			keyPath, fi.Mode().Perm())
	}
}

func buildL4TLSConfig(l *ListenerConfig) (*tls.Config, error) {
	warnIfKeyWorldReadable(l.TLS.Key)
	cert, err := config.LoadKeyPair(l.TLS.Cert, l.TLS.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to load TLS cert/key: %v", err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	if err := tlsutil.ApplyTLSVersionAndCiphers(tlsConfig, *l.TLS); err != nil {
		return nil, fmt.Errorf("TLS listener %s: %v", l.Name, err)
	}
	if err := l.prepare(); err != nil {
		return nil, err
	}
	l.clientAuth.Apply(tlsConfig)
	return tlsConfig, nil
}

func (e *Engine) startTLSListener(l *ListenerConfig, handler *ProxyEventHandler) error {
	innerCfg, err := buildL4TLSConfig(l)
	if err != nil {
		return err
	}
	cfgPtr := &atomic.Pointer[tls.Config]{}
	cfgPtr.Store(innerCfg)
	l.tlsConfigPtr = cfgPtr
	l.tlsConns = newL4TLSConns(l.clientAuth)

	// Wrapper config delegates every new handshake to the atomic pointer so
	// SIGHUP can rotate certificates, ClientCA, and ciphers without dropping
	// existing TCP-TLS connections.
	tlsConfig := &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return cfgPtr.Load(), nil
		},
	}

	raw, err := net.Listen("tcp", l.Addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %v", l.Addr, err)
	}

	// Trusted inbound PROXY v2 (accept_proxy_from): a trusted relay's
	// connection starts with its header, read off the raw stream BEFORE the
	// TLS handshake (handleTLSConn), as on the plain TCP path. Every other
	// peer's bytes go to the handshake as they are: a header from them is
	// not looked at (and a ClientHello never looks like one).
	if l.proxyTrust.enabled() {
		logging.Info("TLS listener %s accepts inbound PROXY-v2 from %v", l.Name, l.AcceptProxyFrom)
	}

	e.tlsListeners = append(e.tlsListeners, raw)
	logging.Info("TLS listener %s started on %s", l.Name, l.Addr)

	e.startAcceptLoop(raw, l.Name, func(c net.Conn) { e.handleTLSConn(c, tlsConfig, l, handler) })

	return nil
}

// tlsProxyHeaderTimeout bounds how long a TLS-terminating listener waits for
// a trusted relay's PROXY v2 header.
const tlsProxyHeaderTimeout = 10 * time.Second

// l4TLSHandshakeTimeout bounds the TLS handshake on a TLS-terminating L4
// listener. The handshake (and the client-certificate check) completes
// before the backend is dialed, so an unauthenticated client never reaches it.
const l4TLSHandshakeTimeout = 10 * time.Second

// handleTLSConn serves one connection of a TLS-terminating TCP listener:
// rawConn is the accepted socket (the key of its l4Conns entry).
func (e *Engine) handleTLSConn(rawConn net.Conn, tlsConfig *tls.Config, l *ListenerConfig, handler *ProxyEventHandler) {
	defer rawConn.Close()

	// The TCP peer (a trusted relay or the client itself) and the port it
	// dialed.
	peer := rawConn.RemoteAddr()
	dstPort := portOf(rawConn.LocalAddr())
	peerTrusted := l.proxyTrust.trusts(peer)

	// The access policy on a direct client, before the listener's rate: a
	// client the policy refuses takes nothing from it. (Checked again
	// below, where the client is recorded for the denylist first; a
	// relay's client is checked there, once its header named it.)
	if !peerTrusted {
		if ok, status := handler.l4Admit(l, ipOf(peer)); !ok {
			if l.logsAccess() {
				logging.AccessL4(ipStrOf(peer), l.Protocol, dstPort, status, 0, 0, 0)
			}
			return
		}
	}

	// Check rate limit
	if rl := e.rateLimiter(l.Name); rl != nil {
		if !rl.Allow() {
			logging.Warn("[RATE] TLS connection from %s rejected (rate limit on %s)", peer, l.Name)
			if !peerTrusted && l.logsAccess() {
				logging.AccessL4(ipStrOf(peer), l.Protocol, dstPort, l4StatusRateLimited, 0, 0, 0)
			}
			return
		}
	}

	// The resolved client: the peer itself, or for a trusted relay the
	// client its PROXY v2 header names (the relay for a LOCAL header). The
	// header is required and read here, before the handshake, bounded by
	// tlsProxyHeaderTimeout: a relay's connection without a valid one is
	// closed, with no access record (it named no client, and the record
	// would blame the relay, see serveTCP).
	client := peer
	if peerTrusted {
		named, reason, cause := l.proxyTrust.relayClient(rawConn, tlsProxyHeaderTimeout)
		if reason != "" {
			e.proxyRefused(l, peer, reason, cause)
			return
		}
		client = named
	}
	start := time.Now()
	status := "no_route"
	var bytesIn, bytesOut int64
	defer func() {
		// One L4 access record per connection, as on the plain TCP path.
		if l.logsAccess() {
			durMs := float64(time.Since(start).Nanoseconds()) / 1e6
			logging.AccessL4(ipStrOf(client), l.Protocol, dstPort, status, bytesIn, bytesOut, durMs)
		}
	}()

	// Access policy (static lists, ACL, dynamic denylist) on the resolved
	// client, before the handshake: a refused client costs no crypto. The
	// client is recorded first, so a block added after the check still finds
	// the connection (closeDenylisted).
	e.setL4Client(rawConn, ipOf(client))
	if ok, st := handler.l4Admit(l, ipOf(client)); !ok {
		status = st
		return
	}

	if logging.Enabled(logging.InfoLevel) {
		logging.Info("[CONN] New tls client %s -> %s", client, rawConn.LocalAddr())
	}

	// Complete the handshake (and the client-certificate check) before any
	// backend is dialed.
	clientConn := tls.Server(rawConn, tlsConfig)
	{
		ctx := e.runCtx
		if ctx == nil {
			ctx = context.Background()
		}
		hctx, cancel := context.WithTimeout(ctx, l4TLSHandshakeTimeout)
		err := clientConn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			logging.Debug("[CONN] TLS handshake with %s failed: %v", client, err)
			status = "error"
			return
		}
	}

	state := clientConn.ConnectionState()
	if l.tlsConns != nil {
		if !l.tlsConns.register(rawConn, state.PeerCertificates) {
			logging.Info("[CONN] TLS listener %s: closing %s — client certificate rejected by reloaded client_auth policy", l.Name, client)
			status = "denied"
			return
		}
		defer l.tlsConns.unregister(rawConn)
	}

	clientSNI := state.ServerName

	// Select backend (one consistent view for this connection, H6)
	bv := e.backends()
	balancer, ok := bv.Balancers[l.Backend]
	if !ok {
		logging.Error("Balancer '%s' not found for TLS listener '%s'", l.Backend, l.Name)
		return
	}

	backend := bv.Backends[l.Backend]
	var baseTLS *tls.Config
	if backend != nil && backend.BackendTLS.Enabled {
		baseTLS = bv.BackendTLS[l.Backend]
		if baseTLS == nil {
			// Fail closed: never send plaintext to a backend configured for TLS.
			logging.Error("[CONN] TLS listener %s: backend %s has backend_tls enabled but TLS config is unavailable — refusing %s", l.Name, l.Backend, client)
			return
		}
	}

	// Backend max_connections: one slot per session, held until it ends.
	if cl, ok := bv.ConnLimiters[l.Backend]; ok {
		if !cl.Acquire() {
			logging.Warn("[CONN] TLS listener %s: backend %s at max_connections — refusing %s", l.Name, l.Backend, client)
			status = l4StatusRateLimited
			return
		}
		defer cl.Release()
	}

	target, err := selectL4Server(balancer, ipStrOf(client))
	if err != nil {
		logging.Error("Balancer '%s' error: %v", l.Backend, err)
		return
	}

	originalTarget := target
	dialTarget := joinTargetPort(target, l.Port)

	var upstreamTLS *tls.Config
	if backend != nil && backend.BackendTLS.Enabled {
		upstreamTLS, err = l4BackendTLSConfig(baseTLS, backend.BackendTLS, dialTarget, clientSNI)
		if err != nil {
			logging.Error("[CONN] TLS listener %s: backend %s backend_tls error: %v", l.Name, l.Backend, err)
			return
		}
	}

	// Dial backend with configurable timeout
	connectTimeout := l.Timeouts.ParseConnect()
	if backend != nil && backend.Timeouts.Connect != "" {
		connectTimeout = backend.Timeouts.ParseConnect()
	}
	rawBackendConn, err := e.dialL4Backend(dialTarget, connectTimeout)
	if err != nil {
		logging.Error("TLS backend dial failed: %v", err)
		return
	}
	var backendConn net.Conn = rawBackendConn
	defer func() { backendConn.Close() }()

	// Step 1: PROXY v2 in plaintext over raw TCP BEFORE any upstream TLS
	// handshake. Its destination is the address the client (or its relay)
	// connected to, as on the plain TCP path.
	if backend != nil && backend.SendProxyV2 {
		header, err := proxy.BuildProxyV2Header(client, rawConn.LocalAddr())
		if err != nil {
			logging.Error("Failed to build PROXY v2 header on TLS conn: %v", err)
			return
		}
		if len(backend.SendProxyKey) > 0 {
			if err := proxy.SignHeaderFrom(header, backend.SendProxyKey, time.Now(), proxy.RelayEnds(rawBackendConn.LocalAddr(), rawBackendConn.RemoteAddr())); err != nil {
				logging.Error("Failed to sign PROXY v2 header on TLS conn: %v", err)
				return
			}
		}
		if connectTimeout > 0 {
			rawBackendConn.SetWriteDeadline(time.Now().Add(connectTimeout))
		}
		_, err = header.WriteTo(rawBackendConn)
		if connectTimeout > 0 {
			rawBackendConn.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			logging.Error("Failed to write PROXY v2 header on TLS conn: %v", err)
			return
		}
	}

	// Step 2: Upstream TLS handshake (strictly after PROXY v2, before relaying).
	if upstreamTLS != nil {
		tlsBackend := tls.Client(rawBackendConn, upstreamTLS)
		hctx := e.runCtx
		if hctx == nil {
			hctx = context.Background()
		}
		var cancel context.CancelFunc
		if connectTimeout > 0 {
			hctx, cancel = context.WithTimeout(hctx, connectTimeout)
		}
		err := tlsBackend.HandshakeContext(hctx)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			logging.Error("[CONN] TLS listener %s: backend %s TLS handshake failed: %v", l.Name, l.Backend, err)
			return
		}
		backendConn = tlsBackend
	}

	// Notify balancer
	balancer.OnConnect(originalTarget)
	defer balancer.OnDisconnect(originalTarget)
	status = "ok"

	// Bidirectional relay with half-close semantics (relay.go): a backend that
	// closes first gets its whole response delivered followed by close_notify
	// + FIN; a client that half-closes still gets the backend's answer. The
	// idle timeout is a plain tcp listener's: timeouts.idle, else 5 minutes
	// (this path had none until 2.0.0).
	res := relayL4(clientConn, backendConn, e.tcpIdleTimeout(l))
	bytesIn = res.ClientToBackend
	bytesOut = res.BackendToClient
	if res.Err != nil {
		logging.Debug("[CONN] TLS %s ended with error: %v", client, res.Err)
	}
	if logging.Enabled(logging.InfoLevel) {
		logging.Info("[CONN] Closed TLS %s (Dur: %v)", client, time.Since(start))
	}
}
