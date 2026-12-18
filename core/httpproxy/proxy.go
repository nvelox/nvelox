package httpproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nvelox/ngx/web"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/core/sticky"
	"nvelox/lb"
)

// upstreamRequest is what ServeHTTP hands to proxy for one request.
type upstreamRequest struct {
	backendName       string
	backend           *config.Backend // nil when the backend has no config entry
	balancer          lb.Balancer
	route             *RouteResult // nil when no route matched (default backend)
	routeHeaders      *config.HeadersConfig
	routeCompiledHdrs *compiledHeaders
	reqID             string
	reqIDOn           bool
	cache             *Cache
	cacheKey          string      // "" = this response is not cached
	cacheEntry        *CacheEntry // prior entry for 304 revalidation or stale-if-error
	cacheState        CacheState
	cacheStatusHeader bool
	cacheBypass       bool
	upgrade           bool   // WebSocket upgrade request
	clientIPStr       string // resolved real client IP string (for ip_hash & consistent_hash)
	// admission (upgrades) is what the tunnel is admitted with, completed
	// with its server when the backend switches; clientIP is the client
	// the access rules checked.
	admission *tunnelAdmission
	clientIP  net.IP
}

// errRetryStatus is returned by ModifyResponse to turn a 502 / 503 that
// retry.on lists into a retry on another server. ModifyResponse has already
// counted it as one failure.
var errRetryStatus = errors.New("httpproxy: retry on upstream status")

// errBadSwitch is returned by ModifyResponse for a 101 Switching Protocols
// that does not answer a WebSocket upgrade with a switch to WebSocket.
var errBadSwitch = errors.New("httpproxy: backend switched protocols without a WebSocket upgrade to answer")

// errCacheRevalidated is returned by ModifyResponse when an upstream answers
// 304 Not Modified to a conditional cache revalidation so proxy serves the
// refreshed cached representation instead of forwarding the 304.
var errCacheRevalidated = errors.New("httpproxy: cache revalidated with 304")

// errStaleOnError is returned by ModifyResponse when an upstream answers 5xx
// and a stale-if-error cached entry is eligible to be served instead.
var errStaleOnError = errors.New("httpproxy: serving stale cache entry on upstream error")

// attemptOutcome is how one proxy attempt ended.
type attemptOutcome int

const (
	outcomeDone           attemptOutcome = iota // the client has its response (or the tunnel ran)
	outcomeRetry                                // try another server
	outcomeRevalidated                          // upstream answered 304; serve refreshed cached entry
	outcomeStaleFallback                        // upstream answered 5xx; serve stale-if-error entry
	outcomeBadGateway                           // backend failure, not retried: 502
	outcomeClientGone                           // the client went away: nothing is sent, logged as 499
	outcomeTooLarge                             // the request body is over max_body_size: 413
	outcomeBodyTimeout                          // the client's body stalled past the read limit: 408
	outcomeGatewayTimeout                       // the backend did not start answering within timeouts.response_header: 504
	outcomeBadRequest                           // the request (or its body) cannot be sent upstream: 400
)

// isGRPCContentType reports whether ct is a gRPC Content-Type per the gRPC over
// HTTP/2 specification ("application/grpc", "application/grpc+proto", etc.).
func isGRPCContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	return ct == "application/grpc" ||
		strings.HasPrefix(ct, "application/grpc+") ||
		strings.HasPrefix(ct, "application/grpc;")
}

// extractHashKey returns the request key for a consistent_hash backend.
func (s *HTTPServer) extractHashKey(r *http.Request, u *upstreamRequest) string {
	if u.backend == nil || u.backend.Balance != "consistent_hash" {
		return ""
	}
	kind, name := parseHashKey(u.backend.HashKey)
	switch kind {
	case web.HashKeyClientIP:
		if u.clientIPStr != "" {
			return u.clientIPStr
		}
		return s.realClientIP(r)
	case web.HashKeyURI:
		return r.URL.RequestURI()
	case web.HashKeyPath:
		return r.URL.Path
	case web.HashKeyHeader:
		return r.Header.Get(name)
	case web.HashKeyCookie:
		if c, err := r.Cookie(name); err == nil {
			return c.Value
		}
		return ""
	case web.HashKeyQuery:
		return r.URL.Query().Get(name)
	default:
		return ""
	}
}

// proxy sends r to a server of u.backendName and relays the answer,
// retrying on another server when the backend's retry policy allows it.
//
// Accounting: the circuit breaker is asked right before each attempt, and
// each attempt reports exactly one outcome to it and to passive health —
// success (the backend answered), failure (it did not, or answered with a
// status retry.on lists and the request is retried) or, when the attempt
// says nothing about the backend (the client went away, its body was too
// large or could not be read, the request could not be sent), no outcome:
// the breaker's slot is released and passive health is not touched.
func (s *HTTPServer) proxy(w http.ResponseWriter, r *http.Request, rec *statusRecorder, u *upstreamRequest, upstream *string) {
	policy := newRetryPolicy(u.backend)
	body := trackBody(r, policy.attempts > 1)
	defer body.release()
	st := s.stickyLookup(r, u)

	isGRPCBackend := u.backend != nil && u.backend.ResolvedProtocol() == "grpc"
	isGRPCReq := isGRPCBackend && isGRPCContentType(r.Header.Get("Content-Type"))

	out := w
	var cacheW *cacheWriter
	if u.upgrade {
		// The tunnel's lifetime is bounded by this context: the idle timeout
		// and Close cancel it, which makes ReverseProxy close the backend
		// connection too.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		r = r.WithContext(ctx)
		rec.closeUnlessSwitching = true
		rec.onHijack = func(c net.Conn) *tunnelConn {
			var adm *tunnelAdmission
			if u.admission != nil {
				a := *u.admission
				a.target = *upstream // the server of the attempt that switched
				adm = &a
			}
			return s.trackTunnel(c, cancel, adm, u.clientIP)
		}
	} else if !isGRPCBackend && !isGRPCContentType(r.Header.Get("Content-Type")) {
		// Writer chain: proxy -> cache -> compression -> recorder. The cache
		// stores the backend's own bytes and headers; compression applies to
		// fresh responses and to cache hits alike (serveCached).
		if enc := negotiateEncoding(r, s.Compression); enc != "" && shouldCompress(r, s.Compression) {
			cw := s.newCompressWriterFor(out, enc)
			defer cw.Close()
			out = cw
		}
		if u.cache != nil && u.cacheKey != "" {
			cacheW = newCacheWriter(out, u.cache.MaxEntrySize())
			out = cacheW
		}
	}

	var hashKey string
	var keyedBal lb.KeyedBalancer
	if kb, ok := u.balancer.(lb.KeyedBalancer); ok {
		if k := s.extractHashKey(r, u); k != "" {
			keyedBal = kb
			hashKey = k
		}
	}

	serveStale := func() bool {
		if u.cacheEntry != nil && u.cacheEntry.CanServeStaleOnError(time.Now()) {
			if u.cacheStatusHeader {
				w.Header().Set("X-Cache-Status", "STALE")
			}
			s.serveCached(w, r, u.cacheEntry)
			return true
		}
		return false
	}

	var excluded []string
	for attempt := 0; ; attempt++ {
		var target string
		var err error
		switch {
		case attempt == 0 && st != nil && st.target != "":
			target = st.target
		case attempt == 0 && keyedBal != nil:
			target, err = keyedBal.NextForKey(hashKey)
		case attempt == 0:
			target, err = u.balancer.Next()
		case keyedBal != nil:
			target, err = keyedBal.NextForKeyExcluding(hashKey, excluded)
		default:
			target, err = u.balancer.NextExcluding(excluded)
		}
		if err != nil {
			if serveStale() {
				return
			}
			if isGRPCReq {
				s.serveGRPCError(w, 14, "no healthy upstream servers", u.routeCompiledHdrs)
				return
			}
			s.serveRouteError(w, http.StatusServiceUnavailable, u.routeCompiledHdrs)
			return
		}
		if cb := s.CircuitBreakers[u.backendName]; cb != nil && !cb.Allow() {
			if serveStale() {
				return
			}
			if isGRPCReq {
				s.serveGRPCError(w, 14, "upstream circuit breaker open", u.routeCompiledHdrs)
				return
			}
			s.serveRouteError(w, http.StatusServiceUnavailable, u.routeCompiledHdrs)
			return
		}
		*upstream = target

		canRetry := attempt+1 < policy.attempts
		outcome, revalidated, perr := s.proxyOnce(out, r, rec, u, target, policy, canRetry, body, st, cacheW)
		switch outcome {
		case outcomeRetry:
			excluded = append(excluded, target)
			logging.Warn("[HTTP] Retry %d/%d for %s: %v", attempt+1, policy.attempts, logging.SanitizeLogField(r.URL.Path), perr)
			continue
		case outcomeRevalidated:
			if u.cacheStatusHeader {
				w.Header().Set("X-Cache-Status", "REVALIDATED")
			}
			s.serveCached(w, r, revalidated)
		case outcomeStaleFallback:
			serveStale()
		case outcomeBadGateway:
			logging.Error("[HTTP] Upstream %s failed for %s: %v", target, logging.SanitizeLogField(r.URL.Path), perr)
			if serveStale() {
				return
			}
			if isGRPCReq {
				s.serveGRPCError(w, 14, "upstream unavailable", u.routeCompiledHdrs)
				return
			}
			s.serveRouteError(w, http.StatusBadGateway, u.routeCompiledHdrs)
		case outcomeTooLarge:
			s.serveRouteError(w, http.StatusRequestEntityTooLarge, u.routeCompiledHdrs)
		case outcomeBodyTimeout:
			s.serveRouteError(w, http.StatusRequestTimeout, u.routeCompiledHdrs)
		case outcomeGatewayTimeout:
			logging.Error("[HTTP] Upstream %s did not answer %s in time: %v", target, logging.SanitizeLogField(r.URL.Path), perr)
			if serveStale() {
				return
			}
			if isGRPCReq {
				s.serveGRPCError(w, 4, "upstream deadline exceeded", u.routeCompiledHdrs)
				return
			}
			s.serveRouteError(w, http.StatusGatewayTimeout, u.routeCompiledHdrs)
		case outcomeBadRequest:
			s.serveRouteError(w, http.StatusBadRequest, u.routeCompiledHdrs)
		case outcomeClientGone:
			rec.logStatus = statusClientClosedRequest
		}
		return
	}
}

// proxyOnce makes one attempt against target. It writes the response to
// out when the backend answered (outcomeDone) and writes nothing otherwise.
func (s *HTTPServer) proxyOnce(out http.ResponseWriter, r *http.Request, rec *statusRecorder, u *upstreamRequest, target string,
	policy retryPolicy, canRetry bool, body *bodyTracker, st *stickyState, cacheW *cacheWriter) (attemptOutcome, *CacheEntry, error) {

	ph := s.PassiveHealth[u.backendName]
	cb := s.CircuitBreakers[u.backendName]
	reported := false
	report := func(ok bool) {
		reported = true
		if ok {
			if ph != nil {
				ph.RecordSuccess(target)
			}
			if cb != nil {
				cb.RecordSuccess()
			}
			return
		}
		if ph != nil {
			ph.RecordFailure(target)
		}
		if cb != nil {
			cb.RecordFailure()
		}
	}
	u.balancer.OnConnect(target)
	defer u.balancer.OnDisconnect(target) // after the body (or the tunnel), not at the response headers
	defer func() {
		if !reported && cb != nil {
			cb.Release()
		}
	}()

	rt, scheme, ok := s.roundTripperFor(u.backendName)
	if !ok {
		return outcomeBadGateway, nil, errors.New("backend TLS transport unavailable")
	}
	if be := s.Backends[u.backendName]; sendsProxy(be) {
		// The backend's connections start with one client's PROXY header:
		// the request goes over the ones of its own client connection
		// (proxysend.go). Without one to name, it is not sent at all.
		base, isHTTP := rt.(*http.Transport)
		if !isHTTP {
			return outcomeBadGateway, nil, errNoProxyClient
		}
		tr := clientBackendsOf(r.Context()).transport(r.Context(), s, u.backendName, base, be.SendProxyKey)
		if tr == nil {
			return outcomeBadGateway, nil, errNoProxyClient
		}
		rt = tr
	}

	isGRPCBackend := u.backend != nil && u.backend.ResolvedProtocol() == "grpc"
	revalidating := u.cache != nil && u.cacheKey != "" &&
		u.cacheEntry != nil && u.cacheState == CacheExpiredRevalidate &&
		u.cacheEntry.HasValidator()

	var (
		connStarted      atomic.Bool // the transport began getting a connection
		sent             atomic.Bool // the request headers went out to the backend
		answered         bool        // the backend's response reached ModifyResponse
		proxyErr         error
		retryStatus      int
		revalidatedEntry *CacheEntry
		staleFallback    bool
		cacheHdr         http.Header
		respBody         *eofReader
	)
	proxy := &httputil.ReverseProxy{
		Transport: rt,
		// Rewrite, not Director: the request's hop-by-hop headers —
		// including any a client names in Connection: — are removed before
		// it runs, so nothing set here can be stripped by the client, and
		// ReverseProxy does not append the peer to X-Forwarded-For again.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = scheme
			pr.Out.URL.Host = target
			pr.Out.Host = pr.In.Host
			// Keep the query string exactly as the client sent it (Rewrite
			// re-encodes one it cannot parse; nvelox never interprets it).
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			if !u.upgrade {
				// Only a WebSocket upgrade may switch protocols: an h2c (or
				// any other) upgrade would tunnel past every check here.
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
			if isGRPCBackend {
				pr.Out.Header.Set("TE", "trailers")
			}
			if revalidating {
				if u.cacheEntry.ETag != "" {
					pr.Out.Header.Set("If-None-Match", u.cacheEntry.ETag)
				}
				if u.cacheEntry.LastModified != "" {
					pr.Out.Header.Set("If-Modified-Since", u.cacheEntry.LastModified)
				}
			}
			s.applyForwardedHeaders(pr.Out.Header, pr.In)
			if u.reqIDOn {
				pr.Out.Header.Set(requestIDHeader, u.reqID)
			}
			s.listenerHeaders().applyRequest(pr.Out.Header)
			u.routeCompiledHdrs.applyRequest(pr.Out.Header)
		},
		ModifyResponse: func(resp *http.Response) error {
			answered = true
			if resp.StatusCode == http.StatusSwitchingProtocols && !(u.upgrade && switchesToWebSocket(resp.Header)) {
				report(false)
				return errBadSwitch
			}
			if canRetry && policy.retriesStatus(resp.StatusCode) && replayable(r, body, true) {
				report(false) // counted once: the retry path adds nothing
				retryStatus = resp.StatusCode
				return errRetryStatus
			}
			if revalidating && resp.StatusCode == http.StatusNotModified {
				report(true)
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
				s.listenerHeaders().applyResponse(resp.Header)
				u.routeCompiledHdrs.applyResponse(resp.Header)
				resp.Header.Del("X-Content-Type-Options")
				if u.cacheStatusHeader {
					resp.Header.Del("X-Cache-Status")
				}
				revalidatedEntry = u.cache.Revalidate(u.cacheKey, u.cacheEntry, resp.Header)
				return errCacheRevalidated
			}
			if resp.StatusCode >= 500 && resp.StatusCode <= 504 &&
				u.cacheEntry != nil && u.cacheEntry.CanServeStaleOnError(time.Now()) {
				report(true)
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
				staleFallback = true
				return errStaleOnError
			}
			report(true)
			// The headers ServeHTTP set on every response. ReverseProxy
			// clears the response header map after it forwards a 1xx
			// (103 Early Hints), which dropped them from the final
			// response; set again, they are back (Set: no duplicates).
			h := out.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			if s.altSvcHeader != "" {
				h.Set("Alt-Svc", s.altSvcHeader)
			}
			if u.reqIDOn {
				h.Set(requestIDHeader, u.reqID)
			}
			if u.cacheStatusHeader {
				if u.cacheKey != "" {
					h.Set("X-Cache-Status", "MISS")
					resp.Header.Del("X-Cache-Status")
				} else if u.cacheBypass {
					h.Set("X-Cache-Status", "BYPASS")
					resp.Header.Del("X-Cache-Status")
				}
			}
			s.listenerHeaders().applyResponse(resp.Header)
			u.routeCompiledHdrs.applyResponse(resp.Header)
			// X-Content-Type-Options goes out once: the response already
			// carries nvelox's own (set above), and ReverseProxy adds the
			// backend's fields to it, so the backend's copy (another
			// nvelox in front of it, an app that sends its own) would
			// make it two. A cached copy of this response keeps none
			// either: a hit gets nvelox's own one.
			resp.Header.Del("X-Content-Type-Options")
			if st != nil {
				st.bind(resp.Header, target, s.isHTTPSRequest(r))
			}
			// The backend's timeouts.read: the longest it may stay silent
			// once it has started answering. Never on a protocol switch
			// (ReverseProxy needs the connection itself as the body; a
			// tunnel has the idle timeout).
			if d := backendSilenceLimit(u.backend); d > 0 && resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != http.NoBody {
				resp.Body = newSilenceBody(resp.Body, d, target)
			}
			if cacheW != nil && u.cache != nil &&
				cacheableResponseFor(resp, u.cacheKey, cacheW.limit, s.cacheAlgs(), u.cache.Config().RespectsOriginHeaders()) {
				cacheHdr = cacheHeaders(resp.Header)
				respBody = &eofReader{ReadCloser: resp.Body}
				resp.Body = respBody
				cacheW.capture = true
			}
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			// Nothing is written here: proxy answers once the attempt is
			// classified (and a hijacked connection has nobody to answer).
			if err != errRetryStatus && err != errCacheRevalidated && err != errStaleOnError {
				proxyErr = err
			}
		},
	}
	if isGRPCBackend {
		proxy.FlushInterval = -1
	}
	// The body is copied through a pooled buffer: one of the listener's
	// buffering.response_buffer size when it sets one, else one of the
	// shared 32 KiB buffers. Without a pool ReverseProxy allocates the
	// buffer anew for every response.
	if s.BufferPool != nil {
		proxy.BufferPool = s.BufferPool
	} else {
		proxy.BufferPool = sharedBuffers{}
	}

	trace := &httptrace.ClientTrace{
		GetConn:      func(string) { connStarted.Store(true) },
		WroteHeaders: func() { sent.Store(true) },
	}
	proxy.ServeHTTP(out, r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))

	switch {
	case rec.tunnel != nil:
		// Upgraded: the tunnel ran and has ended. Errors after the switch
		// belong to the tunnel, not to the backend.
		return outcomeDone, nil, nil
	case retryStatus != 0:
		return outcomeRetry, nil, fmt.Errorf("status %d", retryStatus)
	case revalidatedEntry != nil:
		return outcomeRevalidated, revalidatedEntry, nil
	case staleFallback:
		return outcomeStaleFallback, nil, nil
	case proxyErr == nil:
		if cacheW != nil && u.cache != nil && cacheW.complete() && respBody.done() {
			bodyBytes := append([]byte(nil), cacheW.body.Bytes()...)
			if built, ok := u.cache.BuildEntry(http.StatusOK, cacheHdr, bodyBytes, time.Now()); ok {
				u.cache.Put(u.cacheKey, built)
			}
		}
		return outcomeDone, nil, nil
	}

	// No response went to the client. Decide whose fault it was.
	var tooLarge *http.MaxBytesError
	bodyErr := body.err()
	switch {
	case answered:
		// The backend answered (already reported) but its answer could not
		// be relayed: a rejected protocol switch, or the switch itself
		// failed on the client side. Not retried.
		return outcomeBadGateway, nil, proxyErr
	case errors.As(proxyErr, &tooLarge) || errors.As(bodyErr, &tooLarge):
		return outcomeTooLarge, nil, proxyErr
	case bodyErr != nil && isTimeout(bodyErr):
		return outcomeBodyTimeout, nil, bodyErr
	case r.Context().Err() != nil:
		return outcomeClientGone, nil, proxyErr
	case bodyErr != nil:
		// Reading the client's body failed but the client is still there.
		return outcomeBadRequest, nil, bodyErr
	case !connStarted.Load():
		// ReverseProxy refused the request before contacting the backend
		// (e.g. an Upgrade value that is not a printable token).
		return outcomeBadRequest, nil, proxyErr
	case sent.Load() && isTimeout(proxyErr):
		// The request reached the backend, which did not start answering
		// within its timeouts.response_header: a backend failure, answered
		// 504 and not retried (the backend may still be working on it).
		report(false)
		return outcomeGatewayTimeout, nil, proxyErr
	}
	report(false)
	if canRetry && policy.onConnectFailure && replayable(r, body, sent.Load()) {
		return outcomeRetry, nil, proxyErr
	}
	return outcomeBadGateway, nil, proxyErr
}

// stickyState is one request's session-persistence lookup.
type stickyState struct {
	mode   string // "cookie", "header" or "ip_hash"
	cookie string // cookie name (cookie mode)
	ttl    time.Duration
	token  string // well-formed server token the client presented (cookie mode)
	key    string // store key (header / ip_hash mode)
	store  *sticky.Store
	target string // server stickiness picked; "" = let the balancer choose
}

// stickyLookup resolves the sticky server for r, or returns nil when the
// backend has no session persistence. In cookie mode the client's cookie is
// only compared with the tokens of the pool's own servers — it never becomes
// a store key — and in header mode the key is a fixed-size hash.
func (s *HTTPServer) stickyLookup(r *http.Request, u *upstreamRequest) *stickyState {
	if u.backend == nil {
		return nil
	}
	cfg := u.backend.StickySession
	if cfg.Type == "" {
		return nil
	}
	store := s.StickyStores[u.backendName]
	st := &stickyState{mode: cfg.Type, store: store}
	switch cfg.Type {
	case "cookie":
		st.cookie = cfg.CookieName
		if st.cookie == "" {
			st.cookie = "NVELOX_SRV"
		}
		if cfg.TTL != "" {
			if d, err := time.ParseDuration(cfg.TTL); err == nil && d > 0 {
				st.ttl = d
			}
		}
		st.token = sticky.KeyFromCookie(r, st.cookie)
		if st.token != "" {
			st.target = sticky.ServerForToken(st.token, u.balancer.Servers())
		}
	case "header":
		if store == nil {
			return nil
		}
		st.key = sticky.KeyFromHeader(r, cfg.HeaderName)
		if st.key != "" {
			st.target = store.Get(st.key)
		}
	case "ip_hash":
		if store == nil {
			return nil
		}
		ip := u.clientIPStr
		if ip == "" {
			ip = s.realClientIP(r)
		}
		st.key = sticky.KeyFromIP(ip)
		if st.key != "" {
			st.target = store.Get(st.key)
		}
	default:
		return nil
	}
	if st.target != "" && !u.balancer.IsHealthy(st.target) {
		st.target = "" // sticky server is down, pick new
	}
	return st
}

// bind pins the client to target: cookie mode sets the cookie when the
// client does not already carry target's token; header / ip_hash mode
// records the key in the store.
func (st *stickyState) bind(h http.Header, target string, secure bool) {
	switch st.mode {
	case "cookie":
		if st.token != sticky.ServerToToken(target) {
			h.Add("Set-Cookie", sticky.NewCookieWithTTL(st.cookie, target, secure, st.ttl).String())
		}
	case "header", "ip_hash":
		if st.key != "" && st.store != nil {
			st.store.Set(st.key, target)
		}
	}
}

// serveCached writes a cache hit, through the negotiated compressor like a
// fresh response: the cache holds the backend's own bytes and headers.
func (s *HTTPServer) serveCached(w http.ResponseWriter, r *http.Request, entry *CacheEntry) {
	if enc := negotiateEncoding(r, s.Compression); enc != "" && shouldCompress(r, s.Compression) {
		cw := s.newCompressWriterFor(w, enc)
		defer cw.Close()
		w = cw
	}
	ServeCached(w, entry)
}

// startBackgroundRefresh launches a single deduplicated background upstream
// fetch to refresh a stale-while-revalidate cache entry. It clones all needed
// request data synchronously before spawning the goroutine so the caller's
// *http.Request is never touched after ServeHTTP returns.
func (s *HTTPServer) startBackgroundRefresh(r *http.Request, cache *Cache, cacheKey string, entry *CacheEntry, clientIP string, done func()) {
	bgReq := r.Clone(cache.Context())
	bgReq.Body = http.NoBody
	bgReq.ContentLength = 0
	bgReq.GetBody = nil
	bgReq.RequestURI = ""

	s.beginInflight()
	go func() {
		defer s.endInflight()
		defer done()
		ctx, cancel := context.WithTimeout(cache.Context(), 30*time.Second)
		defer cancel()
		bgReq = bgReq.WithContext(ctx)

		routeResult := s.router.MatchFull(bgReq.Host, bgReq.URL.Path)
		var backendName string
		var routeCompiledHdrs *compiledHeaders
		if routeResult != nil {
			if routeResult.Redirect.URL != "" || routeResult.Static.Root != "" || routeResult.FastCGI.Pass != "" {
				return
			}
			backendName = routeResult.Backend
			routeCompiledHdrs = routeResult.compiledHeaders
			if routeCompiledHdrs == nil && routeResult.Headers != nil {
				routeCompiledHdrs = compileHeaders(*routeResult.Headers)
			}
			if routeResult.Rewrite.Path != "" {
				newPath := routeResult.Rewrite.Path
				if len(routeResult.RegexMatches) > 0 {
					newPath = ApplyRewrite(newPath, routeResult.RegexMatches)
				}
				bgReq.URL.Path, bgReq.URL.RawPath = newPath, ""
			}
		} else {
			backendName = s.router.defaultBackend
		}
		if backendName == "" {
			return
		}
		balancer, ok := s.Balancers[backendName]
		if !ok {
			return
		}
		backend := s.Backends[backendName]
		if sendsProxy(backend) || !s.backendTLSReady(backendName, backend) {
			return
		}
		rt, scheme, ok := s.roundTripperFor(backendName)
		if !ok {
			return
		}

		// Enforce backend connection limits and circuit breaker on SWR
		// background refreshes just like foreground proxy requests.
		if cl, ok := s.ConnLimiters[backendName]; ok {
			if !cl.Acquire() {
				return
			}
			defer cl.Release()
		}
		cb := s.CircuitBreakers[backendName]
		if cb != nil && !cb.Allow() {
			return
		}
		cbReported := false
		defer func() {
			if !cbReported && cb != nil {
				cb.Release()
			}
		}()

		u := &upstreamRequest{
			backendName:       backendName,
			backend:           backend,
			balancer:          balancer,
			routeCompiledHdrs: routeCompiledHdrs,
			clientIPStr:       clientIP,
		}
		var target string
		var err error
		if kb, ok := balancer.(lb.KeyedBalancer); ok {
			if k := s.extractHashKey(bgReq, u); k != "" {
				target, err = kb.NextForKey(k)
			} else {
				target, err = balancer.Next()
			}
		} else {
			target, err = balancer.Next()
		}
		if err != nil {
			return
		}

		balancer.OnConnect(target)
		defer balancer.OnDisconnect(target)

		upReq := bgReq.Clone(ctx)
		upReq.URL.Scheme = scheme
		upReq.URL.Host = target
		upReq.Host = bgReq.Host
		upReq.RequestURI = ""
		// Strip hop-by-hop headers before forwarding.
		for _, h := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
			upReq.Header.Del(h)
		}
		if entry != nil && entry.HasValidator() {
			if entry.ETag != "" {
				upReq.Header.Set("If-None-Match", entry.ETag)
			}
			if entry.LastModified != "" {
				upReq.Header.Set("If-Modified-Since", entry.LastModified)
			}
		}
		s.applyForwardedHeaders(upReq.Header, bgReq)
		s.listenerHeaders().applyRequest(upReq.Header)
		routeCompiledHdrs.applyRequest(upReq.Header)

		resp, err := rt.RoundTrip(upReq)
		if err != nil {
			if cache.Context().Err() == nil {
				if ph := s.PassiveHealth[backendName]; ph != nil {
					ph.RecordFailure(target)
				}
				if cb != nil {
					cb.RecordFailure()
					cbReported = true
				}
			}
			return
		}
		defer resp.Body.Close()

		if ph := s.PassiveHealth[backendName]; ph != nil {
			ph.RecordSuccess(target)
		}
		if cb != nil {
			cb.RecordSuccess()
			cbReported = true
		}

		if resp.StatusCode == http.StatusNotModified && entry != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			s.listenerHeaders().applyResponse(resp.Header)
			routeCompiledHdrs.applyResponse(resp.Header)
			resp.Header.Del("X-Content-Type-Options")
			resp.Header.Del("X-Cache-Status")
			cache.Revalidate(cacheKey, entry, resp.Header)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			return
		}
		s.listenerHeaders().applyResponse(resp.Header)
		routeCompiledHdrs.applyResponse(resp.Header)
		resp.Header.Del("X-Content-Type-Options")
		resp.Header.Del("X-Cache-Status")

		limit := cache.MaxEntrySize()
		if !cacheableResponseFor(resp, cacheKey, limit, s.cacheAlgs(), cache.Config().RespectsOriginHeaders()) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			return
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || int64(len(bodyBytes)) > limit {
			return
		}
		if built, ok := cache.BuildEntry(http.StatusOK, cacheHeaders(resp.Header), bodyBytes, time.Now()); ok {
			cache.Put(cacheKey, built)
		}
	}()
}
