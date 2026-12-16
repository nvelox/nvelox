package httpproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/config"
	"nvelox/core/httpproxy/errorhtml"
	"nvelox/core/logging"

	"github.com/yookoala/gofast"
)

// ServeFastCGI forwards r to the FastCGI upstream cfg.Pass (e.g. PHP-FPM)
// and writes its response.
//
// nvelox picks the script, and only an existing regular .php file inside
// document_root reaches the upstream. The script path — the request path,
// the first split_path_info capture, or script_name — must not contain a
// "." or ".." segment, a backslash or a NUL byte (400); joined onto
// document_root it must stay inside it, on a path-separator boundary (400);
// and it must end in .php and, symlinks resolved, be a regular file inside
// the resolved document root (404). This is what nginx gets from
// `try_files $uri =404` in its PHP location, and it keeps PHP's
// cgi.fix_pathinfo walk (/uploads/x.jpg/y.php running x.jpg) out of reach.
//
// serveError writes the error responses nvelox generates itself; nil uses
// the built-in error pages.
func ServeFastCGI(w http.ResponseWriter, r *http.Request, cfg config.FastCGIConfig, serveError func(http.ResponseWriter, int)) {
	serveFastCGIWithPool(w, r, cfg, nil, peerHost(r.RemoteAddr), serveError, defaultFCGIPool)
}

func serveFastCGI(w http.ResponseWriter, r *http.Request, cfg config.FastCGIConfig, splitRe *regexp.Regexp, clientIP string, serveError func(http.ResponseWriter, int)) {
	serveFastCGIWithPool(w, r, cfg, splitRe, clientIP, serveError, defaultFCGIPool)
}

// serveFastCGI dispatches a FastCGI request using the HTTPServer's own
// persistent connection pool (closed by closeFCGIPool on server shutdown).
func (s *HTTPServer) serveFastCGI(w http.ResponseWriter, r *http.Request, cfg config.FastCGIConfig, splitRe *regexp.Regexp, clientIP string, serveError func(http.ResponseWriter, int)) {
	serveFastCGIWithPool(w, r, cfg, splitRe, clientIP, serveError, fcgiPoolFor(s))
}

func serveFastCGIWithPool(w http.ResponseWriter, r *http.Request, cfg config.FastCGIConfig, splitRe *regexp.Regexp, clientIP string, serveError func(http.ResponseWriter, int), pool *fcgiConnPool) {
	if serveError == nil {
		serveError = builtinErrorPage
	}

	network := "tcp"
	address := cfg.Pass
	if strings.HasPrefix(cfg.Pass, "unix:") {
		network = "unix"
		address = strings.TrimPrefix(cfg.Pass, "unix:")
	}

	// Config validation requires document_root on every fastcgi route.
	// Never fall back to the working directory — "/" in the container image.
	if cfg.DocumentRoot == "" {
		logging.Error("[FCGI] fastcgi route without document_root — refusing %s", logging.SanitizeLogField(r.URL.Path))
		serveError(w, http.StatusInternalServerError)
		return
	}
	docRoot, err := filepath.Abs(cfg.DocumentRoot)
	if err != nil {
		logging.Error("[FCGI] document_root %q: %v", cfg.DocumentRoot, err)
		serveError(w, http.StatusInternalServerError)
		return
	}

	scriptName := r.URL.Path
	if cfg.ScriptName != "" {
		scriptName = cfg.ScriptName
	}

	// Split path info using pre-compiled regex from Router when available.
	pathInfo := ""
	if cfg.SplitPathInfo != "" {
		re := splitRe
		if re == nil {
			var cerr error
			re, cerr = regexp.Compile(cfg.SplitPathInfo)
			if cerr != nil {
				// Config validation compiles it; fail closed if it got here anyway.
				logging.Error("[FCGI] invalid split_path_info %q: %v", cfg.SplitPathInfo, cerr)
				serveError(w, http.StatusInternalServerError)
				return
			}
		}
		matches := re.FindStringSubmatch(r.URL.Path)
		if len(matches) >= 2 {
			scriptName = matches[1]
			if len(matches) >= 3 {
				pathInfo = matches[2]
			}
		}
	}

	if unsafeTargetPath(scriptName) {
		logging.Warn("[FCGI] Refusing script path %q: dot segment, backslash or NUL",
			logging.SanitizeLogField(scriptName))
		serveError(w, http.StatusBadRequest)
		return
	}
	scriptFilename := filepath.Join(docRoot, scriptName)
	if !withinRoot(docRoot, scriptFilename) {
		logging.Warn("[FCGI] Refusing SCRIPT_FILENAME %q outside document_root %q",
			logging.SanitizeLogField(scriptFilename), docRoot)
		serveError(w, http.StatusBadRequest)
		return
	}
	if !fastCGIScript(docRoot, scriptFilename) {
		serveError(w, http.StatusNotFound)
		return
	}

	// Build a session handler chain
	chain := gofast.Chain(
		gofast.BasicParamsMap,
		mapFCGIHeaders,
		func(inner gofast.SessionHandler) gofast.SessionHandler {
			return func(client gofast.Client, req *gofast.Request) (*gofast.ResponsePipe, error) {
				if clientIP != "" {
					req.Params["REMOTE_ADDR"] = clientIP
				}
				if req.Params["REQUEST_SCHEME"] == "" {
					if r.TLS != nil {
						req.Params["REQUEST_SCHEME"] = "https"
					} else {
						req.Params["REQUEST_SCHEME"] = "http"
					}
				}
				// Custom params first: the script variables below are set
				// last, so no param can replace the checked script (the
				// config load also refuses them).
				for k, v := range cfg.Params {
					req.Params[k] = expandFCGIVar(v, r, docRoot, clientIP)
				}
				req.Params["SCRIPT_FILENAME"] = scriptFilename
				req.Params["SCRIPT_NAME"] = scriptName
				req.Params["DOCUMENT_ROOT"] = docRoot
				delete(req.Params, "PATH_TRANSLATED")
				if pathInfo != "" {
					req.Params["PATH_INFO"] = pathInfo
				} else {
					delete(req.Params, "PATH_INFO")
				}

				return inner(client, req)
			}
		},
	)

	logging.Debug("[FCGI] %s %s -> %s:%s (script: %s)",
		logging.SanitizeLogField(r.Method), logging.SanitizeLogField(r.URL.Path),
		network, address, logging.SanitizeLogField(scriptFilename))

	// Track body reads when keepalive pooling is active so a stale reused
	// connection that fails before reading any body byte can be retried once
	// on a fresh dial without closing or losing the unread request body.
	var body *bodyTracker
	if cfg.Keepalive > 0 && pool != nil {
		body = trackBody(r, true)
		defer body.release()
	}

	if serveFastCGIAttempt(w, r, cfg, network, address, serveError, chain, pool, body, true) == fcgiAttemptStaleRetry {
		serveFastCGIAttempt(w, r, cfg, network, address, serveError, chain, pool, body, false)
	}
}

type fcgiAttemptResult int

const (
	fcgiAttemptDone fcgiAttemptResult = iota
	fcgiAttemptStaleRetry
)

func serveFastCGIAttempt(
	w http.ResponseWriter,
	r *http.Request,
	cfg config.FastCGIConfig,
	network, address string,
	serveError func(http.ResponseWriter, int),
	chain gofast.Middleware,
	pool *fcgiConnPool,
	body *bodyTracker,
	allowPool bool,
) fcgiAttemptResult {
	// Acquire a pooled connection when keepalive is enabled (first attempt),
	// otherwise dial a fresh connection bounded by the connect timeout.
	connectTimeout := cfg.Timeouts.ParseConnect()
	sendTimeout := cfg.Timeouts.ResolveSend(defaultFastCGISend)
	idleTimeout := cfg.ResolveKeepaliveTimeout()
	keepalive := cfg.Keepalive > 0 && pool != nil

	var (
		upstream net.Conn
		reused   bool
		err      error
	)
	if allowPool && keepalive {
		upstream, reused, err = pool.Get(r.Context(), network, address, connectTimeout, idleTimeout)
	} else {
		upstream, err = fcgiDial(r.Context(), network, address, connectTimeout)
	}
	if err != nil {
		logging.Error("[FCGI] %s %s: %s:%s: %v", logging.SanitizeLogField(r.Method),
			logging.SanitizeLogField(r.URL.Path), network, address, err)
		serveError(w, http.StatusBadGateway)
		return fcgiAttemptDone
	}

	fw := &fcgiResponseWriter{ResponseWriter: w, base: w.Header().Clone(), serveError: serveError}
	connForClient := upstream
	if sendTimeout > 0 {
		// The upstream may go sendTimeout without taking any of the
		// request; past it the exchange ends (a 504 when it had not begun
		// to answer).
		connForClient = &fcgiSendConn{Conn: upstream, limit: sendTimeout, stalled: func() {
			if fw.headTimeout() {
				logging.Warn("[FCGI] %s %s: the upstream took nothing of the request body for %v, answering 504",
					logging.SanitizeLogField(r.Method), logging.SanitizeLogField(r.URL.Path), sendTimeout)
				upstream.Close()
			}
		}}
	}

	var client *gofast.SimpleClient
	if keepalive {
		client = gofast.NewKeepConnClient(connForClient)
	} else {
		client = gofast.NewClient(connForClient)
	}
	// Close upstream on every exit path unless Detach() succeeds right before
	// returning the verified-clean raw net.Conn to the pool below.
	defer client.Close()

	// The exchange lasts no longer than the client's request: when that
	// ends (the client went away, the server is shutting down), the
	// upstream's connection is closed, which ends the exchange whatever the
	// upstream is doing. Without it, an upstream that stalls holds the
	// request, its goroutines and both connections until it closes itself.
	stopWithRequest := context.AfterFunc(r.Context(), func() { upstream.Close() })
	defer stopWithRequest()

	// The exchange, without gofast's own handler (gofast.NewHandler): that
	// one keeps all of the upstream's stderr in memory until the response
	// ends, then writes it to the standard logger as it came, where a
	// newline in it (a PHP warning quoting a request) starts a log line of
	// the upstream's making.
	req := gofast.NewRequest(r)
	if keepalive {
		req.KeepConn = true
	}

	var timer atomic.Pointer[time.Timer]
	var onBodySent func()
	if d := cfg.Timeouts.ResolveResponseHeader(defaultBackendResponseHeader); d > 0 {
		// The upstream gets d to start answering once it has the request,
		// as an HTTP backend does: the timer starts when the request body
		// has been read to its end (at once without one), and the response
		// head stops it. When it fires first, the upstream's connection is
		// closed, which ends the exchange, and the client gets a 504.
		onBodySent = func() {
			timer.Store(time.AfterFunc(d, func() {
				if fw.headTimeout() {
					logging.Warn("[FCGI] %s %s: no response head within %v, answering 504",
						logging.SanitizeLogField(r.Method), logging.SanitizeLogField(r.URL.Path), d)
					upstream.Close()
				}
			}))
		}
		defer func() {
			if t := timer.Load(); t != nil {
				t.Stop()
			}
		}()
		if req.Stdin == nil {
			onBodySent()
		}
	}
	if req.Stdin != nil {
		req.Stdin = &fcgiBody{
			ReadCloser: req.Stdin,
			sent:       onBodySent,
			tooLarge: func() {
				if fw.bodyTooLarge() {
					upstream.Close()
				}
			},
		}
	}

	resp, err := chain(gofast.BasicSession)(client, req)
	if err != nil {
		logging.Error("[FCGI] %s %s: %s:%s: %v", logging.SanitizeLogField(r.Method),
			logging.SanitizeLogField(r.URL.Path), network, address, err)
		serveError(w, http.StatusInternalServerError)
		return fcgiAttemptDone
	}
	if reused {
		fw.staleCheck = func() bool {
			return !resp.GotRecord() && !body.touched() && r.Context().Err() == nil
		}
	}

	writeErr := resp.WriteTo(fw, fcgiStderr{r})
	if fw.staleRetry {
		logging.Debug("[FCGI] %s %s: stale pooled connection to %s:%s, retrying with fresh dial",
			logging.SanitizeLogField(r.Method), logging.SanitizeLogField(r.URL.Path), network, address)
		return fcgiAttemptStaleRetry
	}
	if writeErr != nil {
		var mbe *http.MaxBytesError
		if !errors.As(writeErr, &mbe) {
			logging.Warn("[FCGI] %s %s: %s", logging.SanitizeLogField(r.Method),
				logging.SanitizeLogField(r.URL.Path), logging.SanitizeLogField(writeErr.Error()))
		}
	}

	// Unregister the request-cancel hook and stop the response-header timer
	// BEFORE deciding whether to pool upstream. If stopWithRequest returns
	// false, the cancel callback has already started and may close upstream.
	stopped := stopWithRequest()
	if t := timer.Load(); t != nil {
		t.Stop()
	}

	// Zero-poisoning guarantee: only return the raw net.Conn to the pool when
	// keepalive is enabled, the FastCGI wire exchange completed cleanly with
	// FCGI_END_REQUEST (protocolStatus == 0), response parsing and client write
	// succeeded without replacement/timeout/cancel, and Detach() succeeded.
	if keepalive &&
		stopped &&
		r.Context().Err() == nil &&
		writeErr == nil &&
		!fw.discard &&
		fw.head.Load() == headCame &&
		client.Reusable() &&
		client.Detach() {
		pool.Put(network, address, upstream, cfg.Keepalive, idleTimeout)
	}
	return fcgiAttemptDone
}

// fcgiPoolKey identifies a FastCGI upstream endpoint in fcgiConnPool.
type fcgiPoolKey struct {
	network string
	addr    string
}

type fcgiIdleConn struct {
	conn      net.Conn
	idleSince time.Time
	expiresAt time.Time
}

// fcgiConnPool is a bounded LIFO persistent connection pool for FastCGI
// upstreams, keyed by (network, addr). Expired connections are evicted both
// lazily on Get/Put and proactively by a single shared timer whenever idle
// entries exist.
type fcgiConnPool struct {
	mu        sync.Mutex
	closed    bool
	idle      map[fcgiPoolKey][]fcgiIdleConn
	reapTimer *time.Timer
	nextReap  time.Time
	reapGen   uint64
}

func newFCGIConnPool() *fcgiConnPool {
	return &fcgiConnPool{
		idle: make(map[fcgiPoolKey][]fcgiIdleConn),
	}
}

func (p *fcgiConnPool) isExpired(e fcgiIdleConn, now time.Time, idleTimeout time.Duration) bool {
	if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
		return true
	}
	if idleTimeout > 0 && now.Sub(e.idleSince) >= idleTimeout {
		return true
	}
	return false
}

// Get pops the most recently used non-expired idle connection for (network, addr)
// or dials a fresh connection when none is available.
func (p *fcgiConnPool) Get(ctx context.Context, network, addr string, connectTimeout, idleTimeout time.Duration) (net.Conn, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	key := fcgiPoolKey{network: network, addr: addr}
	now := time.Now()
	var expired []net.Conn
	var reused net.Conn

	p.mu.Lock()
	if !p.closed {
		list := p.idle[key]
		for len(list) > 0 {
			// Pop LIFO to reuse the freshest connection first.
			n := len(list) - 1
			entry := list[n]
			list[n] = fcgiIdleConn{}
			list = list[:n]
			if p.isExpired(entry, now, idleTimeout) {
				expired = append(expired, entry.conn)
				continue
			}
			reused = entry.conn
			break
		}
		if len(list) == 0 {
			delete(p.idle, key)
			if len(p.idle) == 0 && p.reapTimer != nil {
				p.reapTimer.Stop()
				p.reapTimer = nil
				p.nextReap = time.Time{}
				p.reapGen++
			}
		} else {
			p.idle[key] = list
		}
	}
	p.mu.Unlock()

	for _, c := range expired {
		_ = c.Close()
	}
	if reused != nil {
		return reused, true, nil
	}

	c, err := fcgiDial(ctx, network, addr, connectTimeout)
	if err != nil {
		return nil, false, err
	}
	return c, false, nil
}

// Put clears deadlines on conn and stores it in the pool for (network, addr),
// evicting the oldest idle entries if at maxIdle. If the pool is closed,
// maxIdle <= 0, or clearing deadlines fails, conn is closed immediately.
func (p *fcgiConnPool) Put(network, addr string, conn net.Conn, maxIdle int, idleTimeout time.Duration) {
	if conn == nil {
		return
	}
	if maxIdle <= 0 {
		_ = conn.Close()
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return
	}

	key := fcgiPoolKey{network: network, addr: addr}
	now := time.Now()
	var expiresAt time.Time
	if idleTimeout > 0 {
		expiresAt = now.Add(idleTimeout)
	}
	var toClose []net.Conn

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}

	list := p.idle[key]
	if len(list) > 0 {
		kept := list[:0]
		for _, e := range list {
			if p.isExpired(e, now, idleTimeout) {
				toClose = append(toClose, e.conn)
			} else {
				kept = append(kept, e)
			}
		}
		for i := len(kept); i < len(list); i++ {
			list[i] = fcgiIdleConn{}
		}
		list = kept
	}

	// Keep the freshest connections up to maxIdle by evicting oldest from front.
	if len(list) >= maxIdle {
		evict := len(list) - maxIdle + 1
		for i := 0; i < evict; i++ {
			toClose = append(toClose, list[i].conn)
			list[i] = fcgiIdleConn{}
		}
		copy(list, list[evict:])
		for i := len(list) - evict; i < len(list); i++ {
			list[i] = fcgiIdleConn{}
		}
		list = list[:len(list)-evict]
	}

	list = append(list, fcgiIdleConn{
		conn:      conn,
		idleSince: now,
		expiresAt: expiresAt,
	})
	p.idle[key] = list

	if !expiresAt.IsZero() && (p.reapTimer == nil || expiresAt.Before(p.nextReap)) {
		p.armReaperLocked(now, expiresAt)
	}
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *fcgiConnPool) armReaperLocked(now, target time.Time) {
	if p.reapTimer != nil {
		p.reapTimer.Stop()
	}
	p.reapGen++
	gen := p.reapGen
	p.nextReap = target
	delay := target.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	p.reapTimer = time.AfterFunc(delay, func() {
		p.reapExpired(gen)
	})
}

func (p *fcgiConnPool) reapExpired(gen uint64) {
	now := time.Now()
	var expired []net.Conn

	p.mu.Lock()
	if p.closed || gen != p.reapGen {
		p.mu.Unlock()
		return
	}
	var earliest time.Time
	for key, list := range p.idle {
		kept := list[:0]
		for _, e := range list {
			if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
				expired = append(expired, e.conn)
			} else {
				kept = append(kept, e)
				if !e.expiresAt.IsZero() && (earliest.IsZero() || e.expiresAt.Before(earliest)) {
					earliest = e.expiresAt
				}
			}
		}
		for i := len(kept); i < len(list); i++ {
			list[i] = fcgiIdleConn{}
		}
		if len(kept) == 0 {
			delete(p.idle, key)
		} else {
			p.idle[key] = kept
		}
	}
	if !earliest.IsZero() {
		p.armReaperLocked(now, earliest)
	} else {
		p.reapTimer = nil
		p.nextReap = time.Time{}
	}
	p.mu.Unlock()

	for _, c := range expired {
		_ = c.Close()
	}
}

// Close closes every idle pooled connection and stops the idle reaper.
// Subsequent Put calls close their connections immediately.
func (p *fcgiConnPool) Close() {
	var all []net.Conn

	p.mu.Lock()
	if !p.closed {
		p.closed = true
		if p.reapTimer != nil {
			p.reapTimer.Stop()
			p.reapTimer = nil
		}
		p.nextReap = time.Time{}
		p.reapGen++
		for key, list := range p.idle {
			for _, e := range list {
				all = append(all, e.conn)
			}
			delete(p.idle, key)
		}
	}
	p.mu.Unlock()

	for _, c := range all {
		_ = c.Close()
	}
}

// IdleCount returns the current number of idle pooled connections for (network, addr).
func (p *fcgiConnPool) IdleCount(network, addr string) int {
	key := fcgiPoolKey{network: network, addr: addr}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle[key])
}

var (
	defaultFCGIPool = newFCGIConnPool()
	fcgiServerPools sync.Map // *HTTPServer -> *fcgiConnPool
)

// fcgiPoolFor returns the FastCGI persistent connection pool associated with s,
// creating one lazily on first use. When s is nil, the package-level default
// pool is returned.
func fcgiPoolFor(s *HTTPServer) *fcgiConnPool {
	if s == nil {
		return defaultFCGIPool
	}
	if v, ok := fcgiServerPools.Load(s); ok {
		return v.(*fcgiConnPool)
	}
	p := newFCGIConnPool()
	actual, loaded := fcgiServerPools.LoadOrStore(s, p)
	if loaded {
		p.Close()
		return actual.(*fcgiConnPool)
	}
	return p
}

// closeFCGIPool removes and closes the FastCGI persistent connection pool
// associated with s. Safe to call multiple times or when s has no pool.
func closeFCGIPool(s *HTTPServer) {
	if s == nil {
		return
	}
	if v, ok := fcgiServerPools.LoadAndDelete(s); ok {
		v.(*fcgiConnPool).Close()
	}
}

// fcgiStderr writes what the FastCGI upstream sends on stderr (PHP's errors
// and warnings, for one) to the error log as it arrives, at error level as
// nginx does: a line for each piece read (at most io.Copy's 32 KiB),
// control characters escaped, nothing kept.
type fcgiStderr struct{ r *http.Request }

func (e fcgiStderr) Write(p []byte) (int, error) {
	logging.Error("[FCGI] %s %s: upstream stderr: %s", logging.SanitizeLogField(e.r.Method),
		logging.SanitizeLogField(e.r.URL.Path), logging.SanitizeLogField(string(p)))
	return len(p), nil
}

// fastCGIScript reports whether scriptFilename may be handed to the FastCGI
// upstream: it ends in .php (case-insensitively), has no dotfile segment before
// or after symlink resolution, and symlinks resolved is a regular .php file
// inside the resolved document root.
func fastCGIScript(root, scriptFilename string) bool {
	if !strings.EqualFold(filepath.Ext(scriptFilename), ".php") {
		return false
	}
	if rel, err := filepath.Rel(root, scriptFilename); err != nil || hasDotfileSegment(filepath.ToSlash(rel)) {
		return false
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realScript, err := filepath.EvalSymlinks(scriptFilename)
	if err != nil || !withinRoot(realRoot, realScript) {
		return false
	}
	if hasResolvedDotfile(realRoot, realScript) {
		return false
	}
	if !strings.EqualFold(filepath.Ext(realScript), ".php") {
		return false
	}
	fi, err := os.Stat(realScript)
	return err == nil && fi.Mode().IsRegular()
}

// mapFCGIHeaders replaces gofast.MapHeader: every request header becomes an
// HTTP_* param, except
//   - names with a character other than a letter, digit or '-': after the
//     '-' → '_' mapping, "X_Forwarded_For: 6.6.6.6" lands on the same
//     HTTP_X_FORWARDED_FOR as the X-Forwarded-For nvelox sets, and Go's
//     random map order decides which one PHP sees (nginx drops such names
//     by default);
//   - Proxy, which would become HTTP_PROXY — the environment variable HTTP
//     clients in PHP and other CGI runtimes take as their outbound proxy
//     (httpoxy, CVE-2016-5385).
//
// Content-Type and Content-Length travel as CONTENT_TYPE / CONTENT_LENGTH
// (gofast.BasicParamsMap), as before.
func mapFCGIHeaders(inner gofast.SessionHandler) gofast.SessionHandler {
	return func(client gofast.Client, req *gofast.Request) (*gofast.ResponsePipe, error) {
		r := req.Raw
		if r.Host != "" {
			req.Params["HTTP_HOST"] = r.Host
		}
		for k, v := range r.Header {
			if !fcgiHeaderName(k) || strings.EqualFold(k, "Proxy") {
				continue
			}
			key := strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
			if key == "CONTENT_TYPE" || key == "CONTENT_LENGTH" {
				continue
			}
			req.Params["HTTP_"+key] = strings.Join(v, ",")
		}
		return inner(client, req)
	}
}

// fcgiHeaderName reports whether a request header name is made of letters,
// digits and '-' only.
func fcgiHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// fcgiResponseWriter is the ResponseWriter gofast writes the FastCGI
// response into. gofast takes the first three characters of the upstream's
// "Status:" line as the code and calls WriteHeader with it on its own
// goroutine; net/http panics on a code below 100, and a panic outside the
// handler goroutine ends the process — one "Status: 099" from a PHP script
// took nvelox down. A status outside 200-599 (1xx included: a FastCGI
// response has a single header block) becomes a 502 from nvelox instead,
// without the upstream's headers or body; gofast still reads the upstream
// response to its end. A response head that comes after the response-head
// timeout fired (headTimeout) becomes a 504 the same way.
type fcgiResponseWriter struct {
	http.ResponseWriter
	base        http.Header // response headers set before the exchange
	serveError  func(http.ResponseWriter, int)
	wroteHeader bool
	discard     bool         // the upstream response was replaced by nvelox's answer
	staleRetry  bool         // reused pooled connection died before upstream sent any record
	staleCheck  func() bool  // reports whether a synthetic 500 is a retryable stale-conn failure
	head        atomic.Int32 // the response head against its timer: headWaiting, headCame, headTimedOut, headTooLarge or headStaleRetry
}

const (
	headWaiting int32 = iota
	headCame
	headTimedOut
	headTooLarge
	headStaleRetry
)

// headTimeout is called by the response-head timer: it reports whether the
// head had not come yet. From then on the client is answered 504 and the
// upstream's answer, if one still comes, is dropped.
func (f *fcgiResponseWriter) headTimeout() bool {
	return f.head.CompareAndSwap(headWaiting, headTimedOut)
}

// bodyTooLarge marks that the request body exceeded max_body_size before the
// upstream started answering; from then on the client is answered 413.
func (f *fcgiResponseWriter) bodyTooLarge() bool {
	return f.head.CompareAndSwap(headWaiting, headTooLarge)
}

func (f *fcgiResponseWriter) WriteHeader(code int) {
	if f.wroteHeader {
		return
	}
	f.wroteHeader = true
	if code == http.StatusInternalServerError && f.staleCheck != nil && f.staleCheck() {
		if f.head.CompareAndSwap(headWaiting, headStaleRetry) {
			f.staleRetry = true
			f.discard = true
			return
		}
	}
	if !f.head.CompareAndSwap(headWaiting, headCame) {
		if f.head.Load() == headTooLarge {
			f.replace(http.StatusRequestEntityTooLarge)
		} else {
			f.replace(http.StatusGatewayTimeout)
		}
		return
	}
	if code >= 200 && code <= 599 {
		oneNosniff(f.ResponseWriter.Header())
		f.ResponseWriter.WriteHeader(code)
		return
	}
	logging.Warn("[FCGI] upstream sent Status %d — answering 502", code)
	f.replace(http.StatusBadGateway)
}

// oneNosniff keeps a single X-Content-Type-Options in h. nvelox sets its own
// on every response before gofast adds the upstream's header fields to it,
// so a script that sends one too would make it two.
func oneNosniff(h http.Header) {
	if len(h.Values("X-Content-Type-Options")) > 1 {
		h.Set("X-Content-Type-Options", "nosniff")
	}
}

// replace answers code from nvelox in place of the upstream's response: the
// headers gofast already copied from it are dropped (back to the ones set
// before the exchange), and so is its body.
func (f *fcgiResponseWriter) replace(code int) {
	h := f.ResponseWriter.Header()
	for k := range h {
		delete(h, k)
	}
	for k, v := range f.base {
		h[k] = v
	}
	f.discard = true
	f.serveError(f.ResponseWriter, code)
}

func (f *fcgiResponseWriter) Write(b []byte) (int, error) {
	if !f.wroteHeader {
		f.WriteHeader(http.StatusOK)
	}
	if f.discard {
		return len(b), nil
	}
	return f.ResponseWriter.Write(b)
}

// fcgiBody is the request body as gofast reads it for the upstream: sent
// is called once when gofast finishes reading it (on EOF or non-MaxBytes
// error), and tooLarge is called immediately when *http.MaxBytesError fires.
// Only gofast's request writer reads it.
type fcgiBody struct {
	io.ReadCloser
	sent     func()
	tooLarge func()
	done     bool
}

func (b *fcgiBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !b.done {
		b.done = true
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			if b.tooLarge != nil {
				b.tooLarge()
			}
		} else if b.sent != nil {
			b.sent()
		}
	}
	return n, err
}

// defaultFastCGISend is a fastcgi route's timeouts.send when it sets none.
const defaultFastCGISend = 60 * time.Second

// fcgiSendConn is the upstream's connection as gofast writes the request to
// it. A write the upstream takes none of within limit fails, and stalled is
// called (once); whatever it takes starts limit again, as nginx's
// fastcgi_send_timeout does, so an upload that keeps moving is never cut.
// An upstream that has begun to answer keeps answering: only the request
// ends.
type fcgiSendConn struct {
	net.Conn
	limit   time.Duration
	stalled func()
	once    sync.Once
}

func (c *fcgiSendConn) Write(p []byte) (int, error) {
	n := 0
	for {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.limit))
		m, err := c.Conn.Write(p[n:])
		n += m
		if err == nil {
			return n, nil
		}
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			return n, err
		}
		if m == 0 {
			c.once.Do(c.stalled)
			return n, err
		}
		// The upstream took some of it before the deadline: limit starts
		// again for the rest.
	}
}

// fcgiDial dials the FastCGI upstream within timeout (0: no limit); the
// dial also ends with ctx.
func fcgiDial(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, network, address)
}

// builtinErrorPage writes nvelox's built-in error page for code.
func builtinErrorPage(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	w.Write(errorhtml.DefaultErrorPage(code))
}

// expandFCGIVar expands nginx-style variables in FastCGI param values.
func expandFCGIVar(value string, r *http.Request, docRoot, clientIP string) string {
	if !strings.Contains(value, "$") {
		return value
	}

	if clientIP == "" {
		clientIP = peerHost(r.RemoteAddr)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}

	replacer := strings.NewReplacer(
		"$request_uri", r.RequestURI,
		"$document_root", docRoot,
		"$http_x_real_ip", r.Header.Get("X-Real-IP"),
		"$http_x_forwarded_port", r.Header.Get("X-Forwarded-Port"),
		"$remote_addr", clientIP,
		"$server_name", r.Host,
		"$request_method", r.Method,
		"$query_string", r.URL.RawQuery,
		"$scheme", scheme,
	)
	return replacer.Replace(value)
}
