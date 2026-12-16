package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/core/sni"
	"nvelox/lb"
	"nvelox/proxy"
)

// Plain (non-TLS-terminating) L4 TCP listeners: one accept loop per listener
// and one goroutine pair per connection (relayL4), which half-closes and
// flushes before it closes — see relay.go.

// inboundProxyHeaderWait bounds how long a TRUSTED peer (accept_proxy_from)
// gets to deliver its inbound PROXY-v2 header; its connection is closed
// when the header is not complete by then.
const inboundProxyHeaderWait = 5 * time.Second

type tcpListener struct {
	ln net.Listener
	l  *ListenerConfig
}

// startAcceptLoop accepts on ln until it is closed and runs serve on its own
// goroutine per connection. Every accepted conn is counted in ActiveConns and
// registered in l4Conns BEFORE its goroutine starts, so shutdown (close
// listeners -> acceptWG.Wait -> closeL4Conns -> ActiveConns.Wait) never races
// a late Add. Transient accept errors (EMFILE, ENFILE, ECONNABORTED...) back
// off and retry instead of silently killing the listener.
func (e *Engine) startAcceptLoop(ln net.Listener, name string, serve func(net.Conn)) {
	e.acceptWG.Add(1)
	go func() {
		defer e.acceptWG.Done()
		if !e.serveGate.Wait(e.runDone()) {
			return // shutting down before serving began (Stop closes ln)
		}
		var backoff time.Duration
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				backoff = max(5*time.Millisecond, 2*backoff)
				if backoff > time.Second {
					backoff = time.Second
				}
				logging.Error("[ACCEPT] listener %s: %v (retrying in %v)", name, err, backoff)
				time.Sleep(backoff)
				continue
			}
			backoff = 0
			e.ActiveConns.Add(1)
			e.l4Conns.Store(c, &l4Client{})
			go func() {
				defer e.ActiveConns.Done()
				defer e.l4Conns.Delete(c)
				serve(c)
			}()
		}
	}()
}

// dialL4Backend dials an L4 backend, bounded by timeout and aborted when the
// engine shuts down (so the drain never waits out a hanging dial).
func (e *Engine) dialL4Backend(target string, timeout time.Duration) (net.Conn, error) {
	ctx := e.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", target)
}

// closeL4Conns closes every live L4 TCP client connection (plain and TLS).
// Used at shutdown after the accept loops have exited; each session unwinds
// through its relay's error path. A restart closes every TCP connection,
// and the drain stays fast.
func (e *Engine) closeL4Conns() {
	e.l4Conns.Range(func(k, _ any) bool {
		k.(io.Closer).Close()
		return true
	})
}

// selectL4Server picks a backend server for an L4 session, using consistent
// hashing on clientIP when the balancer implements lb.KeyedBalancer.
func selectL4Server(bal lb.Balancer, clientIP string) (string, error) {
	if kb, ok := bal.(lb.KeyedBalancer); ok && clientIP != "" {
		return kb.NextForKey(clientIP)
	}
	return bal.Next()
}

// l4BackendTLSConfig derives a per-connection upstream *tls.Config for an L4
// TCP backend. It clones base and resolves ServerName:
//   - "$sni": uses clientSNI (failing closed when clientSNI is empty unless Insecure).
//   - explicit ServerName: keeps cfg.ServerName.
//   - empty: preserves a pre-populated DNS commonServerHost on base, otherwise
//     derives ServerName from target's host (matching HTTP backend_tls).
func l4BackendTLSConfig(base *tls.Config, cfg config.BackendTLSConfig, target string, clientSNI string) (*tls.Config, error) {
	if base == nil {
		return nil, errors.New("backend_tls config unavailable")
	}
	tc := base.Clone()
	switch {
	case cfg.ServerName == "$sni":
		if clientSNI == "" && !cfg.Insecure {
			return nil, errors.New("backend_tls server_name \"$sni\" requires client SNI")
		}
		tc.ServerName = clientSNI
	case cfg.ServerName != "":
		tc.ServerName = cfg.ServerName
	case tc.ServerName != "":
		// Preserve commonServerHost derived for resolve_interval backends.
	default:
		host := target
		if h, _, err := net.SplitHostPort(target); err == nil {
			host = h
		}
		tc.ServerName = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return tc, nil
}

// deadlineOverrideConn wraps a net.Conn so sni.ParseClientHello honors the
// listener's configured read_header timeout (including shorter, longer, or
// explicit "0" unlimited timeouts) instead of its hardcoded default.
type deadlineOverrideConn struct {
	net.Conn
	deadline time.Time
}

func (c *deadlineOverrideConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		return c.Conn.SetReadDeadline(time.Time{})
	}
	return c.Conn.SetReadDeadline(c.deadline)
}

func readSNIClientHello(conn net.Conn, timeout time.Duration) (string, []byte, error) {
	var dl time.Time
	if timeout > 0 {
		dl = time.Now().Add(timeout)
	}
	return sni.ParseClientHello(&deadlineOverrideConn{Conn: conn, deadline: dl})
}

// serveTCP proxies one accepted plain L4 TCP connection end to end, on its
// own goroutine, with the accept-time gating, PROXY-v2 handling, optional SNI
// passthrough, optional upstream backend_tls, and L4 access record.
//
// Order: access policy on a direct client (the peer) -> listener rate limit
// -> for a trusted accept_proxy_from relay, access policy on the client its
// PROXY-v2 header names, read before anything is dialed -> optional SNI
// ClientHello inspection -> backend max_connections -> dial -> strict wire
// order (send_proxy_v2 -> backend_tls handshake -> ClientHello replay) -> relay.
func (h *ProxyEventHandler) serveTCP(clientConn net.Conn, l *ListenerConfig) {
	h.serveTCPOpts(clientConn, l, false)
}

func (h *ProxyEventHandler) serveTCPOpts(clientConn net.Conn, l *ListenerConfig, skipRateLimit bool) {
	e := h.engine
	dstPort := portOf(clientConn.LocalAddr())
	// Is the immediate peer a TRUSTED relay (accept_proxy_from)? Its inbound PROXY-v2
	// header names the REAL client, which isn't known until it is parsed below —
	// until then an L4 record could only carry the relay IP, so the emit paths
	// suppress a record that would blame the relay for its clients.
	peerTrusted := l.proxyTrust.trusts(clientConn.RemoteAddr())

	// Access policy (ip_denylist, dynamic denylist, ip_allowlist, acl) on the
	// immediate peer when it IS the client. A trusted relay's real client is
	// checked below, once its header is read.
	// The client is recorded before the check, so a block added after the
	// check still finds the connection (closeDenylisted).
	if !peerTrusted {
		e.setL4Client(clientConn, ipOf(clientConn.RemoteAddr()))
		if ok, status := h.l4Admit(l, ipOf(clientConn.RemoteAddr())); !ok {
			if l.logsAccess() {
				logging.AccessL4(ipStrOf(clientConn.RemoteAddr()), l.Protocol, dstPort, status, 0, 0, 0)
			}
			clientConn.Close()
			return
		}
	}
	if !skipRateLimit {
		if rl := e.rateLimiter(l.Name); rl != nil && !rl.Allow() {
			logging.Warn("[RATE] Connection from %s rejected (rate limit on %s)", clientConn.RemoteAddr(), l.Name)
			if !peerTrusted && l.logsAccess() {
				logging.AccessL4(ipStrOf(clientConn.RemoteAddr()), l.Protocol, dstPort, l4StatusRateLimited, 0, 0, 0)
			}
			clientConn.Close()
			return
		}
	}

	if logging.Enabled(logging.InfoLevel) {
		logging.Info("[CONN] New %s client %s -> :%d", l.Protocol, clientConn.RemoteAddr(), dstPort)
	}
	start := time.Now()
	realClientIP := ipStrOf(clientConn.RemoteAddr()) // upgraded to the PROXY-v2 client if a trusted header resolves
	clientResolved := false
	linked := false
	refused := "" // access-log status when the resolved client or a limit refuses the session
	var sessErr error
	var bytesIn, bytesOut int64
	defer func() {
		clientConn.Close()
		if logging.Enabled(logging.InfoLevel) {
			logging.Info("[CONN] Closed %s (Dur: %v, Err: %v)", clientConn.RemoteAddr(), time.Since(start), sessErr)
		}
		// L4 access record: "ok" when a backend was linked, else "no_route" (the
		// L4 analogue of a 404) or the refusal status. SUPPRESSED when the peer
		// is a trusted relay whose real client was never resolved.
		if !peerTrusted || clientResolved {
			status := l4StatusNoRoute
			switch {
			case refused != "":
				status = refused
			case linked:
				status = "ok"
			}
			if l.logsAccess() {
				durMs := float64(time.Since(start).Nanoseconds()) / 1e6
				logging.AccessL4(realClientIP, l.Protocol, dstPort, status, bytesIn, bytesOut, durMs)
			}
		}
	}()

	// Determine the real client. A trusted peer's connection must start
	// with its PROXY-v2 header, read off the stream BEFORE dialing (and not
	// one byte past it), so the access policy runs on the client it names:
	// the relay itself for a LOCAL header. A relay's connection without a
	// valid header (and, with accept_proxy_key_file, a valid signature) is
	// closed: the relay is never taken for the client of what it relays.
	// Untrusted peers skip this entirely (a forged header can never spoof).
	src := clientConn.RemoteAddr()
	if peerTrusted {
		named, reason, cause := l.proxyTrust.relayClient(clientConn, inboundProxyHeaderWait)
		if reason != "" {
			e.proxyRefused(l, clientConn.RemoteAddr(), reason, cause)
			sessErr = cause
			return
		}
		src = named
		realClientIP = ipStrOf(src)
		clientResolved = true
		e.setL4Client(clientConn, ipOf(src))
		if ok, status := h.l4Admit(l, ipOf(src)); !ok {
			refused = status
			return
		}
	}

	// Optional L4 SNI passthrough routing (sni_routes): read the TLS
	// ClientHello without terminating TLS, match SNI -> backend, and keep the
	// raw ClientHello bytes to replay after dialing + optional PROXY v2 / TLS.
	backendName := l.Backend
	var helloBytes []byte
	if router := l.sniRouter.Load(); router != nil {
		readTimeout := l.Timeouts.ResolveReadHeader(5 * time.Second)
		serverName, raw, err := readSNIClientHello(clientConn, readTimeout)
		if err != nil {
			logging.Debug("[SNI] listener %s: ClientHello read from %s failed: %v", l.Name, realClientIP, err)
			sessErr = err
			return
		}
		helloBytes = raw
		if matched := router.Match(serverName); matched != "" {
			backendName = matched
		} else if backendName == "" {
			logging.Debug("[SNI] listener %s: no route for SNI %q from %s", l.Name, logging.SanitizeLogField(serverName), realClientIP)
			refused = l4StatusNoRoute
			return
		}
	}

	bv := e.backends() // one consistent view for this connection (H6)
	balancer, ok := bv.Balancers[backendName]
	if !ok {
		logging.Error("Balancer '%s' not found for listener '%s'", backendName, l.Name)
		return
	}
	backend := bv.Backends[backendName]
	var baseTLS *tls.Config
	if backend != nil && backend.BackendTLS.Enabled {
		baseTLS = bv.BackendTLS[backendName]
		if baseTLS == nil {
			// Fail closed: never send plaintext to a backend configured for TLS.
			logging.Error("[CONN] listener %s: backend %s has backend_tls enabled but TLS config is unavailable — refusing %s", l.Name, backendName, realClientIP)
			return
		}
	}
	// Backend max_connections: one slot per session, held until it ends.
	if cl, ok := bv.ConnLimiters[backendName]; ok {
		if !cl.Acquire() {
			logging.Warn("[CONN] listener %s: backend %s at max_connections — refusing %s", l.Name, backendName, realClientIP)
			refused = l4StatusRateLimited
			return
		}
		defer cl.Release()
	}
	target, err := selectL4Server(balancer, realClientIP)
	if err != nil {
		logging.Error("Balancer '%s' error: %v", backendName, err)
		return
	}
	dialTarget := target
	if _, _, err := net.SplitHostPort(dialTarget); err != nil {
		// No port on the server entry: use the listener port (1:1 mapping).
		dialTarget = fmt.Sprintf("%s:%d", dialTarget, l.Port)
	}
	var upstreamTLS *tls.Config
	if backend != nil && backend.BackendTLS.Enabled {
		upstreamTLS, err = l4BackendTLSConfig(baseTLS, backend.BackendTLS, dialTarget, "")
		if err != nil {
			logging.Error("[CONN] listener %s: backend %s backend_tls error: %v", l.Name, backendName, err)
			sessErr = err
			return
		}
	}
	connectTimeout := l.Timeouts.ParseConnect()
	if backend != nil && backend.Timeouts.Connect != "" {
		connectTimeout = backend.Timeouts.ParseConnect()
	}
	rawBackendConn, err := e.dialL4Backend(dialTarget, connectTimeout)
	if err != nil {
		logging.Error("Backend TCP dial failed: %v", err)
		sessErr = err
		return
	}
	var backendConn net.Conn = rawBackendConn
	defer func() { backendConn.Close() }()

	// Step 5a: PROXY v2 in plaintext over raw TCP BEFORE any upstream TLS
	// handshake or ClientHello replay. Its DESTINATION is the address the
	// CLIENT connected to (clientConn.LocalAddr = the dedicated port the
	// client or relay dialed), NOT our ephemeral source toward the backend —
	// that is what lets one backend socket MUX a whole port range.
	if backend != nil && backend.SendProxyV2 {
		header, err := proxy.BuildProxyV2Header(src, clientConn.LocalAddr())
		if err != nil {
			logging.Error("Failed to build PROXY v2 header: %v", err)
			sessErr = err
			return
		}
		if len(backend.SendProxyKey) > 0 {
			if err := proxy.SignHeaderFrom(header, backend.SendProxyKey, time.Now(), proxy.RelayEnds(rawBackendConn.LocalAddr(), rawBackendConn.RemoteAddr())); err != nil {
				logging.Error("Failed to sign PROXY v2 header: %v", err)
				sessErr = err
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
			logging.Error("Failed to write PROXY v2 header: %v", err)
			sessErr = err
			return
		}
	}

	// Step 5b: Upstream TLS handshake (strictly after PROXY v2, before any payload).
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
			logging.Error("[CONN] listener %s: backend %s TLS handshake failed: %v", l.Name, backendName, err)
			sessErr = err
			return
		}
		backendConn = tlsBackend
	}

	// Step 5c: Replay buffered ClientHello bytes (SNI passthrough).
	if len(helloBytes) > 0 {
		if connectTimeout > 0 {
			backendConn.SetWriteDeadline(time.Now().Add(connectTimeout))
		}
		_, err := backendConn.Write(helloBytes)
		if connectTimeout > 0 {
			backendConn.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			logging.Error("[SNI] listener %s: failed to replay ClientHello to %s: %v", l.Name, dialTarget, err)
			sessErr = err
			return
		}
	}

	realClientIP = ipStrOf(src)
	clientResolved = true
	linked = true
	balancer.OnConnect(target)
	defer balancer.OnDisconnect(target)

	res := relayL4(clientConn, backendConn, e.tcpIdleTimeout(l))
	bytesIn = int64(len(helloBytes)) + res.ClientToBackend
	bytesOut = res.BackendToClient
	sessErr = res.Err
}
