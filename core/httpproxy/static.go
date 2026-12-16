package httpproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nvelox/config"
)

// StaticHandler serves static files from a document root.
type StaticHandler struct {
	root        string
	index       []string
	autoindex   bool
	compression config.CompressionConfig
}

// NewStaticHandler creates a static file handler.
func NewStaticHandler(cfg config.StaticConfig) *StaticHandler {
	idx := cfg.Index
	if len(idx) == 0 {
		idx = []string{"index.html"}
	}
	return &StaticHandler{
		root:      cfg.Root,
		index:     idx,
		autoindex: cfg.Autoindex,
	}
}

// NewStaticHandlerWithCompression creates a static file handler configured with
// listener compression settings (enabling pre-compressed .zst/.br/.gz sidecars
// when comp.Enabled && comp.StaticPrecompressed).
func NewStaticHandlerWithCompression(cfg config.StaticConfig, comp config.CompressionConfig) *StaticHandler {
	h := NewStaticHandler(cfg)
	h.compression = comp
	return h
}

// WithCompression returns a shallow copy of h using comp for pre-compressed
// static sidecar lookup.
func (h *StaticHandler) WithCompression(comp config.CompressionConfig) *StaticHandler {
	cp := *h
	cp.compression = comp
	return &cp
}

// staticFile is a request path resolved to a file under a static root.
type staticFile struct {
	path    string // real path on disk, symlinks resolved
	urlPath string // URL path naming the file: the request path, or the directory path plus the index file name
	script  bool   // a script (see isScriptFile): never served as a file
	dir     bool   // a directory without an index file, listed (autoindex)
}

// Resolve maps urlPath to a file under the document root: dotfile segments
// are refused, the path must stay inside the root before and after symlink
// resolution (on a separator boundary), and a directory resolves to the first
// existing entry of the index list — or, with autoindex, to itself (listed).
//
// Script files (.php, .phtml, .phar) are returned only when scripts is true —
// the route can hand them to FastCGI — and then with script set; otherwise
// they count as missing, also as directory index candidates, so a static
// handler can never answer with a script's source.
func (h *StaticHandler) Resolve(urlPath string, scripts bool) (staticFile, bool) {
	// Rooted before cleaning, so the result can never climb above the root.
	reqPath := path.Clean("/" + urlPath)

	// Dotfile protection: refuse any path whose last segment or any segment
	// starts with '.'. Prevents serving /.env, /.git/config, /.htaccess, etc.
	// RFC 3986 well-known paths (/.well-known/...) remain accessible via the
	// explicit allowlist in hasDotfileSegment.
	if hasDotfileSegment(reqPath) {
		return staticFile{}, false
	}

	cleanRoot := filepath.Clean(h.root)
	fullPath := filepath.Join(cleanRoot, filepath.FromSlash(reqPath))
	if !withinRoot(cleanRoot, fullPath) {
		return staticFile{}, false
	}

	info, err := os.Stat(fullPath)
	if err != nil {
		return staticFile{}, false
	}

	// Security: resolve symlinks and re-check the path is still within root.
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		realRoot = cleanRoot
	}
	realPath, err := filepath.EvalSymlinks(fullPath)
	if err != nil || !withinRoot(realRoot, realPath) || hasResolvedDotfile(realRoot, realPath) {
		return staticFile{}, false // symlink points outside document root or to a dotfile
	}

	if !info.IsDir() {
		script := isScriptFile(fullPath) || isScriptFile(realPath)
		if script && !scripts {
			return staticFile{}, false
		}
		return staticFile{path: realPath, urlPath: urlPath, script: script}, true
	}

	// Directory: the first index file that exists inside the root.
	for _, idx := range h.index {
		if hasDotfileSegment(idx) {
			continue
		}
		indexPath := filepath.Join(fullPath, idx)
		realIdx, err := filepath.EvalSymlinks(indexPath)
		if err != nil || !withinRoot(realRoot, realIdx) || hasResolvedDotfile(realRoot, realIdx) {
			continue
		}
		fi, err := os.Stat(realIdx)
		if err != nil || fi.IsDir() {
			continue
		}
		script := isScriptFile(indexPath) || isScriptFile(realIdx)
		if script && !scripts {
			continue
		}
		return staticFile{path: realIdx, urlPath: path.Join(reqPath, idx), script: script}, true
	}
	if h.autoindex {
		return staticFile{path: realPath, urlPath: reqPath, dir: true}, true
	}
	return staticFile{}, false
}

// Serve writes the resolved file. The Content-Type comes from the file
// extension, application/octet-stream when the extension is unknown — never
// from content sniffing, which would serve an uploaded .md / .log /
// extension-less file that contains HTML as text/html.
//
// Uses http.ServeContent on the opened file rather than http.ServeFile so that
// requests ending in "/index.html" (direct or via SPA try_files fallback) are
// served as 200 OK without net/http's hardcoded 301 "./" redirect.
func (h *StaticHandler) Serve(w http.ResponseWriter, r *http.Request, f staticFile) {
	h.ServeWithCompression(w, r, f, h.compression)
}

// ServeWithCompression writes the resolved file, serving a pre-compressed
// .zst, .br, or .gz sidecar when comp.Enabled && comp.StaticPrecompressed and
// a matching safe sidecar exists for the request's negotiated encodings.
func (h *StaticHandler) ServeWithCompression(w http.ResponseWriter, r *http.Request, f staticFile, comp config.CompressionConfig) {
	if f.dir {
		h.serveListing(w, r, f)
		return
	}
	ctype := mime.TypeByExtension(filepath.Ext(f.path))
	if ctype == "" {
		ctype = "application/octet-stream"
	}

	if comp.Enabled && comp.StaticPrecompressed &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		w.Header().Get("Content-Encoding") == "" &&
		!hasCacheControlDirective(w.Header(), "no-transform") {
		if h.tryServePrecompressed(w, r, f, ctype, comp) {
			return
		}
	}

	file, err := os.Open(f.path)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", ctype)
	http.ServeContent(w, r, info.Name(), info.ModTime(), file)
}

func precompressedSidecarExt(encoding string) string {
	switch encoding {
	case "zstd":
		return ".zst"
	case "br":
		return ".br"
	case "gzip":
		return ".gz"
	default:
		return ""
	}
}

func isPrecompressedExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".zst", ".br", ".gz":
		return true
	default:
		return false
	}
}

// tryServePrecompressed checks negotiated encodings in preference order for a
// pre-compressed sidecar next to f.path (.zst, .br, .gz), enforcing the same
// symlink-containment, non-dotfile, non-script, and regular-file guards as
// Resolve. Returns true if a sidecar was served.
func (h *StaticHandler) tryServePrecompressed(w http.ResponseWriter, r *http.Request, f staticFile, origContentType string, comp config.CompressionConfig) bool {
	if isPrecompressedExt(filepath.Ext(f.path)) {
		return false
	}
	encs := negotiateEncodings(r, comp)
	if len(encs) == 0 {
		return false
	}

	cleanRoot := filepath.Clean(h.root)
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		realRoot = cleanRoot
	}

	for _, enc := range encs {
		ext := precompressedSidecarExt(enc)
		if ext == "" {
			continue
		}
		sidecarPath := f.path + ext
		if !withinRoot(realRoot, sidecarPath) {
			continue
		}
		realSidecar, err := filepath.EvalSymlinks(sidecarPath)
		if err != nil || !withinRoot(realRoot, realSidecar) || hasResolvedDotfile(realRoot, realSidecar) {
			continue
		}
		if isScriptFile(sidecarPath) || isScriptFile(realSidecar) {
			continue
		}
		sf, err := os.Open(realSidecar)
		if err != nil {
			continue
		}
		si, err := sf.Stat()
		if err != nil || !si.Mode().IsRegular() {
			_ = sf.Close()
			continue
		}
		defer sf.Close()

		hdr := w.Header()
		hdr.Set("Content-Type", origContentType)
		hdr.Set("Content-Encoding", enc)
		if !headerHasToken(hdr, "Vary", "accept-encoding") {
			hdr.Add("Vary", "Accept-Encoding")
		}
		if hdr.Get("ETag") == "" {
			hdr.Set("ETag", fmt.Sprintf(`"%x-%x-%s"`, si.ModTime().UnixNano(), si.Size(), enc))
		}
		http.ServeContent(w, r, filepath.Base(f.path), si.ModTime(), sf)
		return true
	}
	return false
}

// ServeFile tries to serve a static file. Returns true if served, false if not
// found. Script files are never served (see Resolve).
func (h *StaticHandler) ServeFile(w http.ResponseWriter, r *http.Request) bool {
	f, ok := h.Resolve(r.URL.Path, false)
	if !ok {
		return false
	}
	h.Serve(w, r, f)
	return true
}

// isScriptFile reports whether name has a server-side script extension
// (.php, .phtml, .phar — the set Debian's Apache hands to PHP), compared
// case-insensitively. Such files run under FastCGI or are refused; they are
// never sent as files.
func isScriptFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".php", ".phtml", ".phar":
		return true
	}
	return false
}

// withinRoot reports whether the clean path p is root itself or lies below
// it, on a path-separator boundary — /var/www/html-old is not inside
// /var/www/html (a plain string-prefix test says it is).
func withinRoot(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// unsafeTargetPath reports whether a URL path that nvelox is about to act on
// internally (a try_files target, a FastCGI script name) has a "." or ".."
// segment, a backslash or a NUL byte.
func unsafeTargetPath(p string) bool {
	if strings.ContainsAny(p, "\\\x00") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// hasDotfileSegment reports whether any path segment starts with '.'
// (other than "." and ".." which filepath.Clean already resolves).
// /.well-known/ is allowed: operators who need ACME challenges / TLS
// provisioning rely on it, and it's the RFC-sanctioned well-known prefix.
func hasDotfileSegment(p string) bool {
	// Normalize backslashes to forward slashes defensively; filepath.Clean
	// on Linux leaves them literal, but a backslash in a path segment is
	// a suspicious signal anyway — treating it as a separator is safer.
	p = strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if seg[0] == '.' && seg != ".well-known" {
			return true
		}
	}
	return false
}

// hasResolvedDotfile reports whether the symlink-resolved path realPath lies
// beneath any dotfile segment relative to realRoot (e.g. a symlink pointing to
// ".env" or ".git/config"). Checking the relative path avoids false positives
// when realRoot itself is inside a dot-prefixed parent directory.
func hasResolvedDotfile(realRoot, realPath string) bool {
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return true
	}
	return hasDotfileSegment(filepath.ToSlash(rel))
}

// TryFiles implements nginx-style try_files logic.
// Supported variables in file patterns:
//
//	$uri — the request path
//	$is_args — "?" if query string exists, empty otherwise
//	$args — the raw query string
//	$uri/ — try as directory (append / and look for index)
//
// Each candidate is expanded and cut at its first '?' — only the path part
// names a file — then checked on disk under root. The first one that exists
// is returned as its path, with isFallback false. Otherwise the expanded
// fallback is returned unsplit with isFallback true (a "=code" status, or a
// URI the caller serves from the same route or turns into an internal
// redirect, splitting path and query itself), or "" when no fallback is
// configured.
func TryFiles(root string, r *http.Request, files []string, fallback string) (target string, isFallback bool) {
	return tryFilesWithIndex(root, nil, true, r, files, fallback)
}

// tryFilesWithIndex implements TryFiles with configured directory index names,
// dotfile and symlink containment checks, and optional script exclusion.
func tryFilesWithIndex(root string, index []string, scripts bool, r *http.Request, files []string, fallback string) (target string, isFallback bool) {
	uri := r.URL.Path
	args := r.URL.RawQuery
	isArgs := ""
	if args != "" {
		isArgs = "?"
	}
	if len(index) == 0 {
		index = []string{"index.html"}
	}

	cleanRoot := filepath.Clean(root)
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		realRoot = cleanRoot
	}

	for _, pattern := range files {
		resolved, _, _ := strings.Cut(expandTryFileVars(pattern, uri, isArgs, args), "?")
		reqPath := path.Clean("/" + resolved)
		if hasDotfileSegment(reqPath) {
			continue
		}

		// Rooted before cleaning, so a candidate can never leave root.
		fullPath := filepath.Join(cleanRoot, filepath.FromSlash(reqPath))
		if !withinRoot(cleanRoot, fullPath) {
			continue
		}

		realPath, err := filepath.EvalSymlinks(fullPath)
		if err != nil || !withinRoot(realRoot, realPath) || hasResolvedDotfile(realRoot, realPath) {
			continue
		}

		info, err := os.Stat(realPath)
		if err != nil {
			continue
		}

		if info.IsDir() {
			// Try configured index files in directory with full containment checks.
			for _, idx := range index {
				if hasDotfileSegment(idx) {
					continue
				}
				indexPath := filepath.Join(fullPath, idx)
				realIdx, err := filepath.EvalSymlinks(indexPath)
				if err != nil || !withinRoot(realRoot, realIdx) || hasResolvedDotfile(realRoot, realIdx) {
					continue
				}
				fi, err := os.Stat(realIdx)
				if err != nil || fi.IsDir() {
					continue
				}
				if !scripts && (isScriptFile(indexPath) || isScriptFile(realIdx)) {
					continue
				}
				return resolved, false
			}
			continue
		}

		if !scripts && (isScriptFile(fullPath) || isScriptFile(realPath)) {
			continue
		}

		return resolved, false
	}

	// Fallback
	if fallback != "" {
		return expandTryFileVars(fallback, uri, isArgs, args), true
	}
	return "", false
}

func expandTryFileVars(pattern, uri, isArgs, args string) string {
	return strings.NewReplacer(
		"$uri", uri,
		"$is_args", isArgs,
		"$args", args,
	).Replace(pattern)
}

// SetExpires sets Cache-Control and Expires headers based on the expires config value.
// Formats: "1y" (1 year), "30d" (30 days), "1h" (1 hour), "10m" (10 minutes),
// "-1" (no cache), "off" (don't set), "epoch" (expired)
func SetExpires(w http.ResponseWriter, expires string) {
	setExpiresHeader(w.Header(), expires)
}

func setExpiresHeader(h http.Header, expires string) {
	if expires == "" || expires == "off" {
		return
	}

	if expires == "-1" {
		h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		h.Set("Pragma", "no-cache")
		h.Set("Expires", "0")
		return
	}

	if expires == "epoch" {
		h.Set("Expires", "Thu, 01 Jan 1970 00:00:01 GMT")
		h.Set("Cache-Control", "no-cache")
		return
	}

	duration := parseExpiresDuration(expires)
	if duration > 0 {
		h.Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(duration.Seconds())))
		h.Set("Expires", time.Now().Add(duration).UTC().Format(http.TimeFormat))
	}
}

// expiresStatus reports whether a response with this status may carry a
// route's expires policy — nginx's list: 200, 201, 204, 206, 301, 302, 303,
// 304, 307, 308. Errors (a 404, a 502 from a dead upstream) never become
// cacheable.
func expiresStatus(code int) bool {
	switch code {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent, http.StatusPartialContent,
		http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusNotModified,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// applyExpires sets a route's expires policy on the headers of a response
// with the given status: only for the statuses in expiresStatus, and never
// over a Cache-Control or Expires the upstream set itself — a PHP page's
// "private, no-store" must not turn into "public, max-age=31536000".
func applyExpires(h http.Header, code int, expires string) {
	if expires == "" || !expiresStatus(code) || h.Get("Cache-Control") != "" || h.Get("Expires") != "" {
		return
	}
	setExpiresHeader(h, expires)
}

// expiresWriter applies a route's expires policy (applyExpires) when the
// response status is written — by the static handler, FastCGI, or the
// reverse proxy.
type expiresWriter struct {
	http.ResponseWriter
	expires     string
	wroteHeader bool
}

// newExpiresWriter wraps w so the route's expires policy is applied at
// WriteHeader time; w itself when the route sets no expires.
func newExpiresWriter(w http.ResponseWriter, expires string) http.ResponseWriter {
	if expires == "" {
		return w
	}
	return &expiresWriter{ResponseWriter: w, expires: expires}
}

func (e *expiresWriter) WriteHeader(code int) {
	if !e.wroteHeader && code >= 200 {
		e.wroteHeader = true
		applyExpires(e.Header(), code, e.expires)
	}
	e.ResponseWriter.WriteHeader(code)
}

func (e *expiresWriter) Write(b []byte) (int, error) {
	if !e.wroteHeader {
		e.WriteHeader(http.StatusOK)
	}
	return e.ResponseWriter.Write(b)
}

// Flush writes the header first if needed (with the expires policy), as
// net/http's own Flush would, then flushes the underlying writer.
func (e *expiresWriter) Flush() {
	if !e.wroteHeader {
		e.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(e.ResponseWriter).Flush()
}

// Hijack hands the connection over (WebSocket upgrades).
func (e *expiresWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(e.ResponseWriter).Hijack()
}

// ReadFrom preserves the server's sendfile path when serving static files.
func (e *expiresWriter) ReadFrom(src io.Reader) (int64, error) {
	if !e.wroteHeader {
		e.WriteHeader(http.StatusOK)
	}
	if rf, ok := e.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{e.ResponseWriter}, src)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (e *expiresWriter) Unwrap() http.ResponseWriter { return e.ResponseWriter }

// parseExpiresDuration parses "1y", "30d", "3600s", etc. into time.Duration.
// time.Duration is nanoseconds int64 — "292y" already overflows. Guard
// against attacker-supplied configs like "9999y" by clamping the total duration
// at 100 years (100 * 365 * 24h), safely below math.MaxInt64.
func parseExpiresDuration(s string) time.Duration {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return 0
	}

	const maxDuration = 100 * 365 * 24 * time.Hour

	unit := s[len(s)-1]
	numStr := s[:len(s)-1]
	num, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(numStr, "-") {
			switch unit {
			case 'y', 'd', 'h', 'm', 's':
				return maxDuration
			}
		}
		// Try Go duration format (e.g. "1h30m")
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return 0
		}
		if d > maxDuration {
			return maxDuration
		}
		return d
	}
	if num <= 0 {
		return 0
	}

	var mult time.Duration
	switch unit {
	case 'y':
		mult = 365 * 24 * time.Hour
	case 'd':
		mult = 24 * time.Hour
	case 'h':
		mult = time.Hour
	case 'm':
		mult = time.Minute
	case 's':
		mult = time.Second
	default:
		return 0
	}

	if num > int64(maxDuration/mult) {
		return maxDuration
	}
	return time.Duration(num) * mult
}
