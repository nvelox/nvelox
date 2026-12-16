package httpproxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"nvelox/config"
)

const gzipDefaultLevel = gzip.DefaultCompression

// compStream is the shared streaming compressor interface implemented by
// *gzip.Writer, *brotli.Writer, and *zstd.Encoder.
type compStream interface {
	io.WriteCloser
	Flush() error
	Reset(io.Writer)
}

// Per-(algorithm, level) sync.Pools so pooled writers never change compression
// levels or retain references to finished http.ResponseWriters.
var (
	// gzipWriterPools: index 0 is gzip.DefaultCompression, indices 1..9 are
	// gzip.BestSpeed..gzip.BestCompression.
	gzipWriterPools [10]sync.Pool

	// brotliWriterPools: indices 0..11 correspond to brotli levels 0..11.
	brotliWriterPools [12]sync.Pool

	// zstdWriterPools: indices 0..3 correspond to SpeedFastest, SpeedDefault,
	// SpeedBetterCompression, and SpeedBestCompression.
	zstdWriterPools [4]sync.Pool
)

var zstdLevels = [4]zstd.EncoderLevel{
	zstd.SpeedFastest,
	zstd.SpeedDefault,
	zstd.SpeedBetterCompression,
	zstd.SpeedBestCompression,
}

func init() {
	gzipWriterPools[0].New = func() any {
		return gzip.NewWriter(io.Discard)
	}
	for lvl := gzip.BestSpeed; lvl <= gzip.BestCompression; lvl++ {
		level := lvl
		gzipWriterPools[level].New = func() any {
			gw, _ := gzip.NewWriterLevel(io.Discard, level)
			return gw
		}
	}

	for lvl := brotli.BestSpeed; lvl <= brotli.BestCompression; lvl++ {
		level := lvl
		brotliWriterPools[level].New = func() any {
			return brotli.NewWriterLevel(io.Discard, level)
		}
	}

	for i, lvl := range zstdLevels {
		encLevel := lvl
		zstdWriterPools[i].New = func() any {
			// WithEncoderConcurrency(1) keeps pooled encoders synchronous and
			// avoids spawning background worker goroutines per pooled instance.
			zw, _ := zstd.NewWriter(
				io.Discard,
				zstd.WithEncoderLevel(encLevel),
				zstd.WithEncoderConcurrency(1),
			)
			return zw
		}
	}
}

func gzipPoolIndex(level int) int {
	if level == 0 || level == gzip.DefaultCompression {
		return 0
	}
	if level < gzip.BestSpeed {
		return 0
	}
	if level > gzip.BestCompression {
		return gzip.BestCompression
	}
	return level
}

func brotliPoolIndex(level int) int {
	if level <= 0 {
		return 4 // default dynamic brotli level
	}
	if level > brotli.BestCompression {
		return brotli.BestCompression
	}
	return level
}

func zstdPoolIndex(level int) int {
	switch {
	case level <= 0:
		return 1 // SpeedDefault
	case level == 1:
		return 0 // SpeedFastest
	case level == 2:
		return 1 // SpeedDefault
	case level == 3:
		return 2 // SpeedBetterCompression
	default:
		return 3 // SpeedBestCompression
	}
}

func isSupportedEncoding(enc string) bool {
	switch enc {
	case "gzip", "br", "zstd":
		return true
	default:
		return false
	}
}

func acquireCompStream(encoding string, level int) (compStream, *sync.Pool) {
	switch encoding {
	case "gzip":
		pool := &gzipWriterPools[gzipPoolIndex(level)]
		return pool.Get().(*gzip.Writer), pool
	case "br":
		pool := &brotliWriterPools[brotliPoolIndex(level)]
		return pool.Get().(*brotli.Writer), pool
	case "zstd":
		pool := &zstdWriterPools[zstdPoolIndex(level)]
		return pool.Get().(*zstd.Encoder), pool
	default:
		return nil, nil
	}
}

// compressBytes compresses raw using encoding ("gzip", "br", or "zstd") at
// level (0 = algorithm default) via the shared encoder pools.
func compressBytes(encoding string, level int, raw []byte) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	cw, pool := acquireCompStream(enc, level)
	if cw == nil {
		return nil, fmt.Errorf("httpproxy: unsupported compression encoding %q", encoding)
	}
	var buf bytes.Buffer
	cw.Reset(&buf)
	_, werr := cw.Write(raw)
	cerr := cw.Close()
	cw.Reset(io.Discard)
	pool.Put(cw)
	if werr != nil {
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	return buf.Bytes(), nil
}

// defaultCompressTypes is the read-only default set of compressible MIME types
// used when compression.types is empty.
var defaultCompressTypes = map[string]bool{
	"text/html":              true,
	"text/css":               true,
	"text/plain":             true,
	"application/json":       true,
	"application/javascript": true,
	"text/xml":               true,
	"application/xml":        true,
}

// buildCompressTypes pre-computes the lowercase MIME type lookup table once at
// server construction so requests do not allocate a map on every response.
func buildCompressTypes(cfg config.CompressionConfig) map[string]bool {
	if len(cfg.Types) == 0 {
		return defaultCompressTypes
	}
	types := make(map[string]bool, len(cfg.Types))
	for _, t := range cfg.Types {
		if lt := strings.ToLower(strings.TrimSpace(t)); lt != "" {
			types[lt] = true
		}
	}
	if len(types) == 0 {
		return defaultCompressTypes
	}
	return types
}

// compressWriter wraps http.ResponseWriter to apply gzip, brotli, or zstd compression.
type compressWriter struct {
	http.ResponseWriter
	cw          compStream
	pool        *sync.Pool
	cfg         config.CompressionConfig
	encoding    string
	level       int
	wroteHeader bool
	compressed  bool
	types       map[string]bool
}

func newCompressWriter(w http.ResponseWriter, cfg config.CompressionConfig) *compressWriter {
	return newCompressWriterFor(w, cfg, buildCompressTypes(cfg), "gzip")
}

func newCompressWriterWithTypes(w http.ResponseWriter, cfg config.CompressionConfig, types map[string]bool, level int) *compressWriter {
	if types == nil {
		types = buildCompressTypes(cfg)
	}
	if level == gzipDefaultLevel && cfg.Level > 0 {
		level = cfg.Level
	}
	return &compressWriter{
		ResponseWriter: w,
		cfg:            cfg,
		encoding:       "gzip",
		level:          level,
		types:          types,
	}
}

func newCompressWriterFor(w http.ResponseWriter, cfg config.CompressionConfig, types map[string]bool, encoding string) *compressWriter {
	if types == nil {
		types = buildCompressTypes(cfg)
	}
	return &compressWriter{
		ResponseWriter: w,
		cfg:            cfg,
		encoding:       strings.ToLower(strings.TrimSpace(encoding)),
		level:          cfg.Level,
		types:          types,
	}
}

func (s *HTTPServer) newCompressWriterFor(w http.ResponseWriter, encoding string) *compressWriter {
	return newCompressWriterFor(w, s.Compression, s.compressTypes, encoding)
}

func (w *compressWriter) WriteHeader(code int) {
	// 1xx informational responses (100 Continue, 103 Early Hints) precede
	// the response: pass them on without deciding anything.
	if code >= 100 && code < 200 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	// No body to compress, or a byte range of the uncompressed body (its
	// Content-Range would not match a compressed one).
	if code == http.StatusNoContent || code == http.StatusNotModified || code == http.StatusPartialContent {
		w.ResponseWriter.WriteHeader(code)
		return
	}

	if !isSupportedEncoding(w.encoding) {
		w.ResponseWriter.WriteHeader(code)
		return
	}

	h := w.ResponseWriter.Header()

	// compression.min_length: like nginx's gzip_min_length, decided from the
	// Content-Length header; a response without one is compressed.
	if w.cfg.MinLength > 0 {
		if cl := h.Get("Content-Length"); cl != "" {
			if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n < int64(w.cfg.MinLength) {
				w.ResponseWriter.WriteHeader(code)
				return
			}
		}
	}

	// Check if content type is compressible. Never default an absent
	// Content-Type to text/html (untyped/binary payloads must not be compressed).
	ct := h.Get("Content-Type")
	if ct == "" {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	// Extract base type (ignore charset etc)
	if idx := strings.Index(ct, ";"); idx != -1 {
		ct = ct[:idx]
	}
	ct = strings.TrimSpace(ct)

	// BREACH mitigation: don't compress responses with secrets/tokens.
	if len(h.Values("Set-Cookie")) > 0 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	// Don't double-compress (also lets pre-compressed static sidecars pass through).
	if h.Get("Content-Encoding") != "" {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	// RFC 9111 section 5.2.2.6: respect Cache-Control: no-transform.
	if hasCacheControlDirective(h, "no-transform") {
		w.ResponseWriter.WriteHeader(code)
		return
	}

	if w.types[strings.ToLower(ct)] {
		cw, pool := acquireCompStream(w.encoding, w.level)
		if cw != nil {
			w.compressed = true
			h.Set("Content-Encoding", w.encoding)
			h.Del("Content-Length") // length changes with compression
			h.Del("Accept-Ranges")  // byte ranges belong to the uncompressed representation
			// RFC 9110 section 8.8.3: transforming the representation weakens a strong ETag.
			if etag := h.Get("ETag"); strings.HasPrefix(etag, `"`) {
				h.Set("ETag", "W/"+etag)
			}
			// The encoding depends on the request's Accept-Encoding: say so to
			// any cache downstream.
			if !headerHasToken(h, "Vary", "accept-encoding") {
				h.Add("Vary", "Accept-Encoding")
			}
			cw.Reset(w.ResponseWriter)
			w.cw = cw
			w.pool = pool
		}
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *compressWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.compressed && w.cw != nil {
		return w.cw.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *compressWriter) Close() {
	if w.cw != nil {
		_ = w.cw.Close()
		w.cw.Reset(io.Discard)
		if w.pool != nil {
			w.pool.Put(w.cw)
		}
		w.cw = nil
		w.pool = nil
	}
}

// Implement http.Flusher.
func (w *compressWriter) Flush() {
	if w.cw != nil {
		_ = w.cw.Flush()
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the writers below.
func (w *compressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// headerHasToken reports whether a comma-separated header lists token
// (case-insensitively).
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// trimOWS trims HTTP optional whitespace (SP / HTAB) per RFC 9110 section 5.6.3.
func trimOWS(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

// parseQValue parses an RFC 9110 section 12.4.2 qvalue ("0"["."0*3DIGIT] /
// "1"["."0*3"0"]) into an integer in [0, 1000].
func parseQValue(s string) (int, bool) {
	s = trimOWS(s)
	if len(s) == 0 || len(s) > 5 {
		return 0, false
	}
	switch s[0] {
	case '1':
		if len(s) == 1 {
			return 1000, true
		}
		if s[1] != '.' {
			return 0, false
		}
		for i := 2; i < len(s); i++ {
			if s[i] != '0' {
				return 0, false
			}
		}
		return 1000, true
	case '0':
		if len(s) == 1 {
			return 0, true
		}
		if s[1] != '.' {
			return 0, false
		}
		val := 0
		mult := 100
		for i := 2; i < len(s); i++ {
			c := s[i]
			if c < '0' || c > '9' {
				return 0, false
			}
			val += int(c-'0') * mult
			mult /= 10
		}
		return val, true
	default:
		return 0, false
	}
}

func parseParamQValue(params string) (int, bool) {
	seenQ := false
	q := 1000
	for params != "" {
		var p string
		if idx := strings.IndexByte(params, ';'); idx >= 0 {
			p = params[:idx]
			params = params[idx+1:]
		} else {
			p = params
			params = ""
		}
		p = trimOWS(p)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(trimOWS(k), "q") {
			if seenQ {
				return 0, false
			}
			qv, valid := parseQValue(v)
			if !valid {
				return 0, false
			}
			seenQ = true
			q = qv
		}
	}
	return q, true
}

func parseQuality(params string) (float64, bool) {
	q, ok := parseParamQValue(params)
	if !ok {
		return 0, false
	}
	return float64(q) / 1000.0, true
}

// negotiateEncodingsHeader implements RFC 9110 section 12.5.3 Accept-Encoding
// negotiation across all Accept-Encoding header values, returning all accepted
// encodings from allowed ordered by highest positive q-value, breaking ties by
// allowed's preference order.
func negotiateEncodingsHeader(values []string, allowed []string) []string {
	if len(values) == 0 || len(allowed) == 0 {
		return nil
	}

	// Normalize supported algorithms into a compact deduplicated list (at most 3).
	var algs [3]string
	nAlgs := 0
	for _, a := range allowed {
		la := strings.ToLower(trimOWS(a))
		if !isSupportedEncoding(la) {
			continue
		}
		dup := false
		for i := 0; i < nAlgs; i++ {
			if algs[i] == la {
				dup = true
				break
			}
		}
		if !dup {
			algs[nAlgs] = la
			nAlgs++
		}
	}
	if nAlgs == 0 {
		return nil
	}

	var (
		seen    [3]bool
		qual    [3]int
		hasStar bool
		starQ   int
	)

	record := func(idx int, q int) {
		if !seen[idx] {
			seen[idx] = true
			qual[idx] = q
			return
		}
		// Any explicit q=0 (or invalid q mapped to 0) keeps the coding excluded.
		if qual[idx] == 0 || q == 0 {
			qual[idx] = 0
			return
		}
		if q > qual[idx] {
			qual[idx] = q
		}
	}

	for _, hdr := range values {
		rest := hdr
		for rest != "" {
			var item string
			if comma := strings.IndexByte(rest, ','); comma >= 0 {
				item = rest[:comma]
				rest = rest[comma+1:]
			} else {
				item = rest
				rest = ""
			}
			item = trimOWS(item)
			if item == "" {
				continue
			}
			coding, params, hasParams := strings.Cut(item, ";")
			coding = trimOWS(coding)
			if coding == "" {
				continue
			}
			q := 1000
			if hasParams {
				qv, ok := parseParamQValue(params)
				if !ok {
					q = 0
				} else {
					q = qv
				}
			}
			if coding == "*" {
				if !hasStar {
					hasStar = true
					starQ = q
				} else if starQ == 0 || q == 0 {
					starQ = 0
				} else if q > starQ {
					starQ = q
				}
				continue
			}
			for i := 0; i < nAlgs; i++ {
				if strings.EqualFold(coding, algs[i]) {
					record(i, q)
					break
				}
			}
		}
	}

	type candidate struct {
		alg  string
		q    int
		pref int
	}
	var cands [3]candidate
	nCands := 0
	for i := 0; i < nAlgs; i++ {
		effQ := 0
		if seen[i] {
			effQ = qual[i]
		} else if hasStar {
			effQ = starQ
		}
		if effQ > 0 {
			cands[nCands] = candidate{alg: algs[i], q: effQ, pref: i}
			nCands++
		}
	}
	if nCands == 0 {
		return nil
	}

	// Insertion sort by q descending, then server preference ascending.
	for i := 1; i < nCands; i++ {
		cur := cands[i]
		j := i - 1
		for j >= 0 && (cands[j].q < cur.q || (cands[j].q == cur.q && cands[j].pref > cur.pref)) {
			cands[j+1] = cands[j]
			j--
		}
		cands[j+1] = cur
	}

	out := make([]string, nCands)
	for i := 0; i < nCands; i++ {
		out[i] = cands[i].alg
	}
	return out
}

// negotiateEncodingHeader returns the single best accepted encoding from
// allowed for the given Accept-Encoding header values, or "" if none apply.
func negotiateEncodingHeader(values []string, allowed []string) string {
	list := negotiateEncodingsHeader(values, allowed)
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// negotiateEncodings returns all configured encodings accepted by r in
// preference order (highest q first, ties broken by cfg.ResolvedAlgorithms()).
func negotiateEncodings(r *http.Request, cfg config.CompressionConfig) []string {
	if !cfg.Enabled || r == nil {
		return nil
	}
	return negotiateEncodingsHeader(r.Header.Values("Accept-Encoding"), cfg.ResolvedAlgorithms())
}

// negotiateEncoding implements RFC 9110 section 12.5.3 content-coding
// negotiation for r against cfg. Returns "" when compression is disabled or
// no configured algorithm is accepted.
func negotiateEncoding(r *http.Request, cfg config.CompressionConfig) string {
	if !cfg.Enabled || r == nil {
		return ""
	}
	return negotiateEncodingHeader(r.Header.Values("Accept-Encoding"), cfg.ResolvedAlgorithms())
}

// acceptsGzip reports whether r's Accept-Encoding headers accept gzip with a
// non-zero quality value (RFC 9110 section 12.5.3).
func acceptsGzip(r *http.Request) bool {
	if r == nil {
		return false
	}
	return negotiateEncodingHeader(r.Header.Values("Accept-Encoding"), []string{"gzip"}) == "gzip"
}

// shouldCompress reports whether r is eligible for dynamic compression and
// accepts at least one configured algorithm.
func shouldCompress(r *http.Request, cfg config.CompressionConfig) bool {
	if !cfg.Enabled || r == nil {
		return false
	}
	if r.Method == http.MethodHead || r.Header.Get("Range") != "" {
		return false
	}
	return negotiateEncoding(r, cfg) != ""
}
