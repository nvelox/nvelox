package core

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/lb"
	"nvelox/proxy"
)

// ProxyEventHandler holds the L4 accept-time gating shared by every L4 path
// and handles the UDP sessions of the listener sockets (udpsock.go). Plain
// TCP connections are served by serveTCP (l4tcp.go) on their own goroutines.
type ProxyEventHandler struct {
	engine      *Engine
	listenerMap map[string]*ListenerConfig
	sessions    sync.Map // *udpConn -> *ConnContext (thread-safe session storage)
	udpSessions *udpSessionLimiter
	udpDrops    *udpDrops
}

func NewProxyEventHandler(e *Engine) *ProxyEventHandler {
	lm := make(map[string]*ListenerConfig)
	for _, l := range e.Listeners {
		_, port, _ := net.SplitHostPort(l.Addr)
		// Store with protocol prefix to distinguish TCP/UDP on same port
		key := fmt.Sprintf("%s:%s", l.Protocol, port)
		lm[key] = l
		// Also store by addr for exact matches if needed, prefixed with proto
		lm[fmt.Sprintf("%s:%s", l.Protocol, l.Addr)] = l
	}

	return &ProxyEventHandler{
		engine:      e,
		listenerMap: lm,
		udpSessions: newUDPSessionLimiter(e.udpMaxSessions, e.udpMaxSessionsPerIP),
		udpDrops:    newUDPDrops(e.Metrics),
	}
}

type ConnContext struct {
	IsBackend     bool
	PeerConn      net.Conn
	peerSent      *atomic.Uint64 // the counter of PeerConn's signed headers (UDPSession.sent)
	StartTime     time.Time
	Buffer        [][]byte    // Pending datagrams received before backend is connected
	bufferBytes   int         // Total bytes across Buffer
	poolKey       string      // Key in engine.UDPPool for removal in OnClose
	udpSession    *UDPSession // Pooled UDP session linked to this client conn
	BackendServer string      // Original value from balancer.Next() (matches conns map key)
	BalancerRef   lb.Balancer // Reference for OnDisconnect in OnClose
	// L4 access logging (one record per connection at close, via logging.AccessL4):
	// the protocol, the dialed (listener) port, and the REAL client — the
	// PROXY-v2-decoded source behind a trusted relay, NOT the relay. Proto
	// and DstPort are set once at OnOpen; RealClientIP defaults to the peer and is
	// upgraded to the parsed client when a trusted inbound PROXY-v2 header resolves.
	// PeerTrusted: the immediate peer is a trusted relay (its inbound PROXY-v2 header
	// names the real client). ClientResolved: that header was actually parsed, so
	// RealClientIP is the real client. When PeerTrusted && !ClientResolved we must NOT
	// emit an L4 record — attributing it to the relay could get the relay itself
	// blocked by whatever acts on the access log (cutting off all its clients).
	Proto          string
	DstPort        int
	RealClientIP   string
	PeerTrusted    bool
	ClientResolved bool
	// ProxyHeader, when non-nil, is prepended to each datagram written to
	// PeerConn. Built once per session in connectBackendUDP when the
	// backend has send_proxy_v2: true (or, for StripInbound conns, in OnData
	// once the real client is recovered from the inbound header).
	ProxyHeader []byte
	// StripInbound (UDP): this listener trusts an inbound PROXY-v2 header from
	// the immediate peer (a relay). OnData then
	// strips a per-datagram DGRAM header and builds the OUTBOUND header from the
	// parsed REAL client instead of the relay's address. SendProxyV2/LocalAddr are
	// snapshotted so OnData can build that header (src = real client, dst =
	// LocalAddr = the dedicated port the relay dialed).
	StripInbound bool
	SendProxyV2  bool
	LocalAddr    net.Addr
	Mu           sync.Mutex

	// UDP session bookkeeping, released by OnClose. listener is the session's
	// listener (OnData admits a relayed client against it). slotHeld: the
	// session holds a session slot, charged to sessionIP in the per-IP limit.
	// relayPending: a trusted relay's session whose client no valid header
	// has named yet — it holds no slot, no backend slot and no backend
	// connection (H5). limiter is the backend max_connections slot the
	// session holds, if any. resolvedSrc is the client a trusted relay's
	// first header named. refused is the access-log status when the session
	// was refused after OnOpen. closed is set by OnClose so a late OnData
	// cannot charge a released session.
	listener     *ListenerConfig
	slotHeld     bool
	relayPending bool
	sessionIP    netip.Addr
	limiter      *ConnLimiter
	resolvedSrc  net.Addr
	// win is the relay socket's replay window, from its first counted
	// header on; winReleased: the session no longer uses it. Both under
	// the listener socket's mu (udpListenSock.takeCounter).
	win          *relayWindow
	winReleased  bool
	refused      string
	refusedQuiet bool // refused, and its source has had its line in the access log lately
	closed       bool
	// viaInterface: the session arrived on a socket bound to one of the
	// listener's accept_proxy_interfaces (part of its backend-socket key).
	viaInterface bool
}

func (h *ProxyEventHandler) setCtx(c *udpConn, ctx *ConnContext) {
	h.sessions.Store(c, ctx)
}

func (h *ProxyEventHandler) getCtx(c *udpConn) *ConnContext {
	v, ok := h.sessions.Load(c)
	if !ok {
		return nil
	}
	return v.(*ConnContext)
}

// takeCtx removes and returns the session of c: of several callers, one gets
// it, so a session is closed once however many close it at the same time.
func (h *ProxyEventHandler) takeCtx(c *udpConn) *ConnContext {
	v, ok := h.sessions.LoadAndDelete(c)
	if !ok {
		return nil
	}
	return v.(*ConnContext)
}

// OnOpen admits a new UDP session (one client source ip:port on a listener).
// Order: listener rate limit -> access policy on the client (direct peers;
// a trusted relay's client is admitted in OnData once its PROXY header names
// it) -> session limits -> backend max_connections -> backend socket.
// Every refusal closes through closeOnOpen, never synchronously.
func (h *ProxyEventHandler) OnOpen(c *udpConn) { h.onOpen(c, false) }

// onOpen is OnOpen for a session that arrived on a socket bound to one of the
// listener's accept_proxy_interfaces (viaListedInterface) or not.
func (h *ProxyEventHandler) onOpen(c *udpConn, viaListedInterface bool) {
	// Nothing is served before the process gave up root (Engine.HoldServing).
	if h.engine != nil && !h.engine.serveGate.Wait(h.engine.runDone()) {
		closeOnOpen(c)
		return
	}

	localAddr := c.LocalAddr()
	if localAddr == nil {
		return
	}

	l := h.findListenerForAddr(localAddr)
	if l == nil {
		return
	}

	dstPort := portOf(localAddr)
	// Is the immediate peer a TRUSTED relay (accept_proxy_from)? Its inbound PROXY-v2
	// header names the REAL client — but that isn't parsed until after the backend
	// dial, so until then an L4 record can only carry the relay IP. Track it so the
	// emit paths can suppress a record that would blame the relay for its clients.
	// With accept_proxy_interfaces the datagram must also have arrived on one
	// of them, that is on a socket bound to one (udpdevice.go): a forged
	// relay source arriving anywhere else is an
	// ordinary client.
	peerTrusted := l.proxyTrust.trusts(c.RemoteAddr()) &&
		(len(l.proxyInterfaces) == 0 || viaListedInterface)

	// refuse counts a new session that is refused for reason, and writes
	// the refusal to the access log (status) unless its source has had
	// its line lately.
	refuse := func(reason, status string) {
		if h.udpRefused(l.udpRefusals, reason, l.Name, c.remote.Addr()) && l.logsAccess() {
			logging.AccessL4(ipStrOf(c.RemoteAddr()), l.Protocol, dstPort, status, 0, 0, 0)
		}
		closeOnOpen(c)
	}

	// Access policy and rate limit on the immediate peer when it IS the client.
	// For a trusted relay, both are deferred to OnData() until AFTER PROXY
	// header / HMAC signature verification so spoofed datagrams claiming a
	// relay IP cannot exhaust the listener's rate limiter.
	ip := ipOf(c.RemoteAddr())
	if !peerTrusted {
		if ok, status := h.l4Admit(l, ip); !ok {
			refuse(udpDropOfStatus(status), status)
			return
		}
		if rl := h.engine.rateLimiter(l.Name); rl != nil && !rl.Allow() {
			refuse(udpDropRateLimit, l4StatusRateLimited)
			return
		}
	}

	// A trusted relay names the real client in the PROXY-v2 header of every
	// datagram, which OnData checks. Until a valid header names a client the
	// policy admits, the session holds no session slot, no backend slot and
	// no backend connection (H5): a datagram without one ends it at once, so
	// a source forged to look like a relay cannot hold capacity. Nor does
	// such a session wait: the datagram that begins it (never an empty one)
	// goes to OnData next.
	if peerTrusted {
		h.engine.ActiveConns.Add(1)
		relayCtx := &ConnContext{
			IsBackend:    false,
			StartTime:    time.Now(),
			Proto:        l.Protocol,
			DstPort:      dstPort,
			RealClientIP: ipStrOf(c.RemoteAddr()), // the relay until a header names the client
			PeerTrusted:  true,
			StripInbound: true,
			LocalAddr:    c.LocalAddr(),
			listener:     l,
			relayPending: true,
			viaInterface: viaListedInterface,
		}
		h.setCtx(c, relayCtx)
		return
	}

	sessionIP := addrKey(ip)

	// Session limits: a global cap and a per-client-IP cap.
	if reason := h.udpSessions.acquire(sessionIP); reason != "" {
		if reason == udpDropSourceLimit {
			refuse(reason, l4StatusRateLimited)
		} else {
			h.udpDrops.note(reason, l.Name, c.RemoteAddr())
			closeOnOpen(c)
		}
		return
	}
	// Backend max_connections: one slot per UDP session, released in OnClose.
	var limiter *ConnLimiter
	if cl, ok := h.engine.backends().ConnLimiters[l.Backend]; ok {
		if !cl.Acquire() {
			h.udpSessions.release(sessionIP)
			refuse(udpDropBackendLimit, l4StatusRateLimited)
			return
		}
		limiter = cl
	}

	if logging.Enabled(logging.InfoLevel) {
		logging.Info("[CONN] New %s client %s -> :%d", l.Protocol, c.RemoteAddr(), dstPort)
	}

	h.engine.ActiveConns.Add(1)

	clientCtx := &ConnContext{
		IsBackend:    false,
		StartTime:    time.Now(),
		Proto:        l.Protocol,
		DstPort:      dstPort,
		RealClientIP: ipStrOf(c.RemoteAddr()),
		listener:     l,
		slotHeld:     true,
		sessionIP:    sessionIP,
		limiter:      limiter,
		viaInterface: viaListedInterface,
	}
	h.setCtx(c, clientCtx)
	// A block added after the access check above, before the session was
	// visible to the denylist's close pass (closeSessionsOf), is caught here.
	if h.denylisted(ip) {
		clientCtx.Mu.Lock()
		clientCtx.refused = l4StatusDenylisted
		clientCtx.Mu.Unlock()
		closeOnOpen(c)
		return
	}

	h.connectBackend(c, clientCtx, l)
}

// closeOnOpen closes a UDP session being REJECTED from OnOpen (or failing
// inside it). The close runs on a goroutine of its own, never on the one
// that reads the listener socket: OnClose logs and releases what the session
// holds, and the socket's other clients must not wait for that.
func closeOnOpen(c *udpConn) {
	go func() { _ = c.Close() }()
}

func (h *ProxyEventHandler) OnClose(c *udpConn, err error) {
	ctx := h.takeCtx(c)
	if ctx == nil {
		return
	}
	c.sock.releaseWindow(ctx)

	ctx.Mu.Lock()
	peer := ctx.PeerConn
	backendServer := ctx.BackendServer
	balancerRef := ctx.BalancerRef
	isBackend := ctx.IsBackend
	proto := ctx.Proto
	dstPort := ctx.DstPort
	realClientIP := ctx.RealClientIP
	peerTrusted := ctx.PeerTrusted
	clientResolved := ctx.ClientResolved
	refused, refusedQuiet := ctx.refused, ctx.refusedQuiet
	slotHeld, sessionIP, limiter := ctx.slotHeld, ctx.sessionIP, ctx.limiter
	listener := ctx.listener
	poolKey := ctx.poolKey
	udpSession := ctx.udpSession
	ctx.PeerConn = nil // prevent double-close
	ctx.poolKey = ""
	ctx.udpSession = nil
	ctx.Buffer = nil
	ctx.bufferBytes = 0
	ctx.closed = true // a late OnData must not charge the released session
	ctx.limiter = nil
	ctx.Mu.Unlock()

	// Only close the shared pooled backend socket when this udpConn is still
	// the active owner of udpSession; if a newer client conn already reused
	// the pooled session via UDPPool.Get, leave its backend socket open.
	ownsBackend := udpSession == nil || udpSession.clientConn.CompareAndSwap(c, nil)
	if ownsBackend {
		if poolKey != "" && h.engine != nil && h.engine.UDPPool != nil {
			h.engine.UDPPool.Remove(poolKey)
		}
		if peer != nil {
			peer.Close()
		}
	}

	// Notify balancer of disconnection (for LeastConn tracking)
	if !isBackend && backendServer != "" && balancerRef != nil {
		balancerRef.OnDisconnect(backendServer)
	}

	if !isBackend {
		if slotHeld {
			h.udpSessions.release(sessionIP)
		}
		if limiter != nil {
			limiter.Release()
		}
		if logging.Enabled(logging.InfoLevel) {
			logging.Info("[CONN] Closed %s (Dur: %v, Err: %v)", c.RemoteAddr(), time.Since(ctx.StartTime), err)
		}
		// L4 access record (mirrors AccessHTTP for HTTP). A backend was linked iff
		// peer!=nil at close → "ok"; otherwise the connection never reached a backend
		// → "no_route" (the L4 analogue of a 404). A session refused after OnOpen
		// (a relayed client denied in OnData) records that refusal instead. Bytes
		// are not accumulated in v1.
		// SUPPRESS when the peer is a trusted relay whose real client we never resolved
		// (connection died before its inbound PROXY-v2 header was read): attributing the
		// record to the relay could get the relay itself blocked. A direct
		// (untrusted) peer IS the client, so it always emits.
		if (!peerTrusted || clientResolved) && !refusedQuiet {
			status := "no_route"
			switch {
			case refused != "":
				status = refused
			case peer != nil:
				status = "ok"
			}
			if listener.logsAccess() {
				durMs := float64(time.Since(ctx.StartTime).Nanoseconds()) / 1e6
				logging.AccessL4(realClientIP, proto, dstPort, status, 0, 0, durMs)
			}
		}
		h.engine.ActiveConns.Done()
	}
}

func (h *ProxyEventHandler) OnData(c *udpConn, data []byte) {
	ctx := h.getCtx(c)
	if ctx == nil {
		return
	}

	// UDP behind a relay: when this listener trusts the immediate peer
	// (accept_proxy_from), each datagram carries a leading PROXY-v2 DGRAM
	// header naming the REAL client. Strip it and build the OUTBOUND send_proxy_v2
	// header from that real client (once — it's stable per conn), so the backend
	// sees the client, not the relay. The header's dst is our
	// LocalAddr (the dedicated port the relay dialed) — already correct.
	ctx.Mu.Lock()
	stripInbound := ctx.StripInbound
	localAddr := ctx.LocalAddr
	l := ctx.listener
	ctx.Mu.Unlock()
	if stripInbound {
		hdr, consumed, isProxy := parseInboundProxyV2DatagramHeader(data)
		var src net.Addr
		if hdr != nil {
			src = hdr.SourceAddr
			// With accept_proxy_key_file the header must be signed over this
			// datagram: a forged relay datagram cannot name a client, and a
			// copy of one is refused by its relay socket's window.
			signed, drop := l.proxyTrust.relayDatagram(hdr, data[consumed:], proxy.Ends{Relay: c.remote, Receiver: c.dest})
			if drop == "" && signed.Counted && !c.sock.takeCounter(ctx, c.remote, signed) {
				drop = udpDropReplayed
			}
			if drop != "" {
				h.udpDrops.note(drop, listenerName(l), c.RemoteAddr())
				ctx.Mu.Lock()
				pending := ctx.relayPending
				ctx.Mu.Unlock()
				if pending {
					c.Close()
				}
				return
			}
		}
		if !isProxy || src == nil {
			// A trusted relay must name the client in EVERY datagram. One
			// without a (valid, non-LOCAL) header would be forwarded with no
			// client to check against the access policy or to attribute in
			// the access log: drop it. A session no header has admitted yet
			// ends here (H5): it holds nothing, and nothing proves its
			// source is the relay.
			h.udpDrops.note(udpDropNoProxyHeader, listenerName(l), c.RemoteAddr())
			ctx.Mu.Lock()
			pending := ctx.relayPending
			ctx.Mu.Unlock()
			if pending {
				c.Close()
			}
			return
		}
		data = data[consumed:]
		admitted := false
		ctx.Mu.Lock()
		if ctx.closed {
			ctx.Mu.Unlock()
			return
		}
		if !ctx.ClientResolved {
			// First datagram: the real UDP client (not the relay) is known.
			// Admit it like a direct client — access policy (static lists,
			// ACL, dynamic denylist), the session caps charged to it and the
			// backend's max_connections — and record it for the access log.
			// Only then does the session get its backend (H5).
			ctx.RealClientIP = ipStrOf(src)
			ctx.ClientResolved = true
			ctx.resolvedSrc = src
			ip := ipOf(src)
			key := addrKey(ip)
			ok, status := h.l4Admit(l, ip)
			reason := udpDropOfStatus(status)
			if ok {
				if rl := h.engine.rateLimiter(l.Name); rl != nil && !rl.Allow() {
					ok, status, reason = false, l4StatusRateLimited, udpDropRateLimit
				}
			}
			if ok {
				if reason = h.udpSessions.acquire(key); reason != "" {
					ok, status = false, l4StatusRateLimited
				} else {
					ctx.slotHeld, ctx.sessionIP = true, key
				}
			}
			bv := h.engine.backends()
			if ok {
				if cl, found := bv.ConnLimiters[l.Backend]; found {
					if cl.Acquire() {
						ctx.limiter = cl
					} else {
						ok, status, reason = false, l4StatusRateLimited, udpDropBackendLimit
					}
				}
			}
			if !ok {
				// A refused client's relay sends on as the client does:
				// the refusal is counted, and has its line in the access
				// log (written when the session closes) once in a while.
				ctx.refused = status
				ctx.refusedQuiet = !h.udpRefused(l.udpRefusals, reason, listenerName(l), key)
				ctx.Mu.Unlock()
				c.Close()
				return
			}
			ctx.relayPending = false
			admitted = true
			// The outbound header names the client the relay named; the
			// backend connection (dialed below) sends it with every datagram.
			if be := bv.Backends[l.Backend]; be != nil && be.SendProxyV2 {
				var buf bytes.Buffer
				if err := proxy.WriteProxyHeaderV2(&buf, src, localAddr); err != nil {
					// A session whose header cannot be built gets no
					// backend: its datagrams never go out without the
					// header the backend expects.
					ctx.Mu.Unlock()
					h.udpDrops.note(udpDropNoBackendHeader, listenerName(l), src)
					c.Close()
					return
				}
				ctx.ProxyHeader = buf.Bytes()
			}
		} else if !sameUDPClient(ctx.resolvedSrc, src) {
			// The session was admitted (and is attributed) for the client
			// its first header named; a datagram naming another client must
			// not ride on that admission.
			ctx.Mu.Unlock()
			h.udpDrops.note(udpDropClientChanged, listenerName(l), c.RemoteAddr())
			return
		}
		ctx.Mu.Unlock()
		if admitted {
			// This datagram is buffered below until the backend connects
			// (or written at once to a pooled backend connection).
			h.connectBackend(c, ctx, l)
		}
	}

	ctx.Mu.Lock()
	if ctx.PeerConn != nil {
		peer, sent := ctx.PeerConn, ctx.peerSent
		hdr, sl := ctx.ProxyHeader, ctx.listener
		ctx.Mu.Unlock()
		// The session has the header exactly when its backend wants it
		// now. A reload that changed send_proxy_v2 ends the session: the
		// client's next datagram opens one as the backend wants it, and
		// nothing goes out in the other form.
		key, wanted := h.sendOpts(sl)
		if wanted != (len(hdr) > 0) {
			h.udpDrops.note(udpDropHeaderChanged, listenerName(sl), c.RemoteAddr())
			c.Close()
			return
		}
		_, err := writeWithProxy(peer, hdr, key, data, sent)
		if err != nil {
			logging.Error("[DATA] Write failed: %v", err)
		}
	} else {
		// Buffer datagrams individually until backend connects (bounded by
		// datagram count and total bytes to prevent DoS while preserving UDP
		// message boundaries).
		const (
			maxBufferSize  = 1 << 20 // 1MB
			maxBufferCount = 64
		)
		if len(ctx.Buffer) >= maxBufferCount || ctx.bufferBytes+len(data) > maxBufferSize {
			ctx.Mu.Unlock()
			logging.Warn("[DATA] Buffer overflow from %s, closing connection", c.RemoteAddr())
			c.Close()
			return
		}
		pkt := make([]byte, len(data))
		copy(pkt, data)
		ctx.Buffer = append(ctx.Buffer, pkt)
		ctx.bufferBytes += len(pkt)
		ctx.Mu.Unlock()
	}
}

// sameUDPClient reports whether two PROXY-v2 sources name the same client
// (IP and port).
func sameUDPClient(a, b net.Addr) bool {
	ua, ok1 := a.(*net.UDPAddr)
	ub, ok2 := b.(*net.UDPAddr)
	if ok1 && ok2 {
		return ua.Port == ub.Port && ua.IP.Equal(ub.IP)
	}
	return a != nil && b != nil && a.String() == b.String()
}

func listenerName(l *ListenerConfig) string {
	if l == nil {
		return ""
	}
	return l.Name
}

func (h *ProxyEventHandler) connectBackend(clientConn *udpConn, clientCtx *ConnContext, l *ListenerConfig) {
	// Runs inside OnOpen (a direct client) or inside a relayed session's
	// first OnData: every failure closes through closeOnOpen. The session
	// is the caller's: it may have been closed in the meantime (a denylist
	// add closes the sessions of the clients it blocks), and is then no
	// longer in the table.
	bv := h.engine.backends() // one consistent view for this session (H6)
	balancer, ok := bv.Balancers[l.Backend]
	if !ok {
		logging.Error("Balancer '%s' not found for listener '%s'", l.Backend, l.Name)
		closeOnOpen(clientConn)
		return
	}

	// Get backend config to check SendProxyV2
	backend := bv.Backends[l.Backend]
	if backend != nil && backend.BackendTLS.Enabled {
		// backend_tls is implemented on the HTTP path only; never send
		// plaintext to a backend configured for TLS (config load refuses
		// this pairing; a reload can still change a backend under a running
		// L4 listener).
		logging.Error("[CONN] listener %s: backend %s has backend_tls enabled, which L4 listeners do not implement — refusing %s", l.Name, l.Backend, clientConn.RemoteAddr())
		closeOnOpen(clientConn)
		return
	}

	clientCtx.Mu.Lock()
	clientIP := clientCtx.RealClientIP
	clientCtx.Mu.Unlock()

	target, err := selectL4Server(balancer, clientIP)
	if err != nil {
		logging.Error("Balancer '%s' error: %v", l.Backend, err)
		closeOnOpen(clientConn)
		return
	}

	// Store original balancer key before target normalization (must match conns map key)
	clientCtx.Mu.Lock()
	clientCtx.BackendServer = target
	clientCtx.BalancerRef = balancer
	clientCtx.Mu.Unlock()

	// Normalize target for dialing (1:1 mapping uses listener port when omitted)
	dialTarget := joinTargetPort(target, l.Port)

	// These sessions are UDP only; plain TCP runs serveTCP (l4tcp.go).
	h.connectBackendUDP(clientConn, clientCtx, dialTarget, backend, l)
}

func (h *ProxyEventHandler) connectBackendUDP(clientConn *udpConn, clientCtx *ConnContext, target string, backend *config.Backend, l *ListenerConfig) {
	sendProxyV2 := backend != nil && backend.SendProxyV2
	// acceptInbound: this listener trusts an inbound PROXY-v2 header from the
	// immediate peer (a relay in accept_proxy_from). When set, the
	// REAL client isn't known until the first inbound datagram is parsed, so we do
	// NOT build the outbound header here — OnData strips the inbound header and
	// builds the outbound one from the parsed real client. Untrusted peers skip
	// this entirely: their headers are never parsed.
	// Decided once, in OnOpen (address and, with accept_proxy_interfaces,
	// arrival interface): a session OnOpen did not trust never strips a header.
	clientCtx.Mu.Lock()
	acceptInbound := clientCtx.PeerTrusted
	clientCtx.Mu.Unlock()

	// Snapshot what OnData needs to do the strip + outbound-header build. Set
	// before any datagram of this session is forwarded (this runs inside
	// OnOpen, or inside the relayed session's first OnData).
	clientCtx.Mu.Lock()
	clientCtx.StripInbound = acceptInbound
	clientCtx.SendProxyV2 = sendProxyV2
	clientCtx.LocalAddr = clientConn.LocalAddr()
	clientCtx.Mu.Unlock()

	// Build PROXY v2 datagram prefix once per session if the backend has
	// send_proxy_v2: true AND we are NOT accepting an inbound header. src = real
	// external client; dst = the address the CLIENT sent to (clientConn.LocalAddr
	// = our listener, i.e. the original dedicated UDP port) — NOT the backend
	// target. This lets the backend MUX a whole UDP port range on one socket and
	// recover the dialed port from the header.
	var proxyHdr []byte
	if sendProxyV2 && !acceptInbound {
		var buf bytes.Buffer
		if err := proxy.WriteProxyHeaderV2(&buf, clientConn.RemoteAddr(), clientConn.LocalAddr()); err != nil {
			// No header, no backend: see the relay's session in OnData.
			h.udpDrops.note(udpDropNoBackendHeader, listenerName(l), clientConn.RemoteAddr())
			closeOnOpen(clientConn)
			return
		}
		proxyHdr = buf.Bytes()
	}

	// Check UDP pool for existing session (session affinity).
	// The key includes the LOCAL (dedicated) port the client hit. Under a
	// range-funnel ALL dedicated ports share one backend
	// name, so without the local port two clients with the same source IP:port
	// (CGNAT) hitting DIFFERENT dedicated ports would collide on one backend conn
	// and their replies would cross.
	//
	// With accept_proxy_interfaces one relay address can have two sessions
	// on one port at once: a trusted one that arrived on a listed interface
	// and an ordinary one (perhaps a forged source) that arrived elsewhere.
	// The arrival path is part of the key, so they never share a backend
	// socket (one could write into, or close, the other's flow).
	poolKey := fmt.Sprintf("%s|%d|%t|%s", clientConn.RemoteAddr().String(), portOf(clientConn.LocalAddr()), clientCtx.viaInterface, clientCtx.BackendServer)
	if session := h.engine.UDPPool.Get(poolKey); session != nil {
		// Reuse existing backend connection, unless the session ended
		// meanwhile: it is not linked then, and not counted by the balancer.
		clientCtx.Mu.Lock()
		if clientCtx.closed {
			clientCtx.Mu.Unlock()
			return
		}
		clientCtx.PeerConn, clientCtx.peerSent = session.BackendConn, &session.sent
		clientCtx.poolKey = poolKey
		clientCtx.udpSession = session
		session.clientConn.Store(clientConn)
		if !acceptInbound {
			clientCtx.ProxyHeader = proxyHdr // else OnData builds it from the real client
		}
		if clientCtx.BalancerRef != nil {
			clientCtx.BalancerRef.OnConnect(clientCtx.BackendServer)
		}
		pending := clientCtx.Buffer
		hdr := clientCtx.ProxyHeader
		clientCtx.Buffer = nil
		clientCtx.bufferBytes = 0
		clientCtx.Mu.Unlock()
		if len(pending) > 0 {
			key := h.sendKey(l)
			for _, pkt := range pending {
				if _, err := writeWithProxy(session.BackendConn, hdr, key, pkt, &session.sent); err != nil {
					logging.Error("Failed to flush UDP buffer: %v", err)
					break
				}
			}
		}
		return
	}

	noReply := h.engine.udpNoReplyTimeout
	go func() {
		// Resolve and dial UDP
		raddr, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			logging.Error("UDP Resolve failed: %v", err)
			clientConn.Close()
			return
		}

		backendConn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			logging.Error("UDP Dial failed: %v", err)
			clientConn.Close()
			return
		}
		// DF off: the PROXY v2 header can push a full-size datagram over a later
		// hop's MTU (a 1,450 B VXLAN pod network); fragment it, don't drop it.
		setUDPNoDF(backendConn)
		reader, err := newUDPBackendReader(backendConn)
		if err != nil {
			logging.Error("UDP backend socket: %v", err)
			backendConn.Close()
			clientConn.Close()
			return
		}

		// Link client to backend — unless the session already ended while we
		// dialed (OnClose ran: e.g. a relayed client refused on its first
		// datagram). Then the socket is dropped now, not after the TTL, and
		// never reaches the pool. Checked and linked under the session lock,
		// so OnClose either sees PeerConn and closes it or we see closed.
		clientCtx.Mu.Lock()
		if clientCtx.closed {
			clientCtx.Mu.Unlock()
			backendConn.Close()
			return
		}
		// Store in pool for session affinity
		session := &UDPSession{
			BackendConn: backendConn,
			Target:      target,
			LastActive:  time.Now(),
		}
		session.clientConn.Store(clientConn)
		h.engine.UDPPool.Put(poolKey, session)
		clientCtx.PeerConn, clientCtx.peerSent = backendConn, &session.sent
		clientCtx.poolKey = poolKey
		clientCtx.udpSession = session
		if !acceptInbound {
			clientCtx.ProxyHeader = proxyHdr // else OnData builds it from the real client
		}

		// Notify balancer of new connection (for LeastConn tracking)
		if clientCtx.BalancerRef != nil {
			clientCtx.BalancerRef.OnConnect(clientCtx.BackendServer)
		}

		// Capture buffered datagrams and flush outside ctx.Mu so each UDP
		// datagram keeps its own message boundary and PROXY header.
		pending := clientCtx.Buffer
		hdr := clientCtx.ProxyHeader
		clientCtx.Buffer = nil
		clientCtx.bufferBytes = 0
		clientCtx.Mu.Unlock()

		if len(pending) > 0 {
			key := h.sendKey(l)
			for _, pkt := range pending {
				if _, writeErr := writeWithProxy(backendConn, hdr, key, pkt, &session.sent); writeErr != nil {
					logging.Error("Failed to flush UDP buffer: %v", writeErr)
					h.engine.UDPPool.Remove(poolKey)
					clientConn.Close()
					backendConn.Close()
					return
				}
			}
		}

		// Read from backend and write to client. Until the backend's first
		// reply the session lives udpNoReplyTimeout (a one-datagram or spoofed
		// source frees its slot quickly), then udpIdleTimeout after each reply.
		// Replies up to 65535 B (the max UDP payload) are relayed whole: a 4096
		// buffer silently truncated any backend datagram >4 KB (the kernel
		// discards the remainder of that datagram) — large DNS/QUIC/jumbo
		// responses lost data.
		timeout := noReply
		var writeErr error
		deliver := func(b []byte) {
			if cc := session.clientConn.Load(); cc != nil {
				_, writeErr = cc.Write(b)
			} else {
				writeErr = net.ErrClosed
			}
		}
		for {
			backendConn.SetReadDeadline(time.Now().Add(timeout))
			if err := reader.read(deliver); err != nil || writeErr != nil {
				h.engine.UDPPool.Remove(poolKey)
				if cc := session.clientConn.Load(); cc != nil {
					cc.Close()
				}
				return
			}
			timeout = udpIdleTimeout

			// Update session activity
			session.mu.Lock()
			session.LastActive = time.Now()
			session.mu.Unlock()
		}
	}()
}

func (h *ProxyEventHandler) findListener(network, localAddr string) *ListenerConfig {
	_, port, _ := net.SplitHostPort(localAddr)
	// Lookup with protocol prefix
	key := fmt.Sprintf("%s:%s", network, port)
	if l, ok := h.listenerMap[key]; ok {
		return l
	}
	return nil
}

// findListenerForAddr is findListener for a net.Addr: it reads the port
// from the concrete *net.UDPAddr / *net.TCPAddr, without formatting the
// address.
func (h *ProxyEventHandler) findListenerForAddr(addr net.Addr) *ListenerConfig {
	var network string
	var port int
	switch a := addr.(type) {
	case *net.UDPAddr:
		network = "udp"
		port = a.Port
	case *net.TCPAddr:
		network = "tcp"
		port = a.Port
	default:
		// Fallback to the string-based lookup for unknown addr types.
		return h.findListener(addr.Network(), addr.String())
	}
	key := fmt.Sprintf("%s:%d", network, port)
	if l, ok := h.listenerMap[key]; ok {
		return l
	}
	return nil
}

// portOf returns the Port field of a *net.UDPAddr / *net.TCPAddr, or 0 if
// the address is of an unknown type.
func portOf(addr net.Addr) int {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.Port
	case *net.TCPAddr:
		return a.Port
	}
	return 0
}

// ipStrOf is the string form of the existing ipOf(addr) net.IP helper, "" when the
// IP can't be resolved — used for the L4 access record's client field.
func ipStrOf(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if ip := ipOf(addr); ip != nil {
		return ip.String()
	}
	return ""
}

// sendOpts is what the backend of listener l asks of a session's datagrams
// now: whether it wants the PROXY v2 header (send_proxy_v2), and the key
// the header is signed with (send_proxy_key_file, nil for none). A reload
// may have changed either since the session began.
func (h *ProxyEventHandler) sendOpts(l *ListenerConfig) (key []byte, header bool) {
	if l == nil {
		return nil, false
	}
	if be := h.engine.backends().Backends[l.Backend]; be != nil {
		return be.SendProxyKey, be.SendProxyV2
	}
	return nil, false
}

// sendKey is sendOpts' key alone.
func (h *ProxyEventHandler) sendKey(l *ListenerConfig) []byte {
	key, _ := h.sendOpts(l)
	return key
}

// writeWithProxy writes data to peer, optionally prepending a PROXY v2
// header, signed over data when key is set (send_proxy_key_file) for peer's
// two ends with the next counter of sent, peer's. When hdr is empty this is a
// plain peer.Write(data) — the hot path for backends without send_proxy_v2.
func writeWithProxy(peer net.Conn, hdr, key, data []byte, sent *atomic.Uint64) (int, error) {
	if len(hdr) == 0 {
		return peer.Write(data)
	}
	if len(key) > 0 {
		if sent == nil { // every caller passes its socket's: a fresh one still counts on from the clock
			sent = new(atomic.Uint64)
		}
		now := time.Now()
		signed, err := proxy.SignedHeaderBytesFrom(hdr, key, data, now, proxy.RelayEnds(peer.LocalAddr(), peer.RemoteAddr()), proxy.NextCounter(sent, now))
		if err != nil {
			return 0, err
		}
		hdr = signed
	}
	out := make([]byte, len(hdr)+len(data))
	copy(out, hdr)
	copy(out[len(hdr):], data)
	return peer.Write(out)
}
