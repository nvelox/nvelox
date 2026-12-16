package httpproxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"nvelox/config"
)

const gzipDefaultLevel = gzip.DefaultCompression

// gzipWriterPools holds one sync.Pool per valid gzip compression level:
// index 0 is gzip.DefaultCompression, indices 1..9 are gzip.BestSpeed..BestCompression.
var gzipWriterPools [10]sync.Pool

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
}

func gzipPoolIndex(level int) int {
	if level >= gzip.BestSpeed && level <= gzip.BestCompression {
		return level
	}
	return 0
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

// compressWriter wraps http.ResponseWriter to apply gzip compression.
type compressWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	cfg         config.CompressionConfig
	level       int
	wroteHeader bool
	compressed  bool
	types       map[string]bool
}

func newCompressWriter(w http.ResponseWriter, cfg config.CompressionConfig) *compressWriter {
	return newCompressWriterWithTypes(w, cfg, buildCompressTypes(cfg), gzip.DefaultCompression)
}

func newCompressWriterWithTypes(w http.ResponseWriter, cfg config.CompressionConfig, types map[string]bool, level int) *compressWriter {
	if types == nil {
		types = buildCompressTypes(cfg)
	}
	return &compressWriter{
		ResponseWriter: w,
		cfg:            cfg,
		level:          level,
		types:          types,
	}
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

	// BREACH mitigation: don't compress responses with secrets/tokens
	if len(h.Values("Set-Cookie")) > 0 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	// Don't double-compress
	if h.Get("Content-Encoding") != "" {
		w.ResponseWriter.WriteHeader(code)
		return
	}

	if w.types[strings.ToLower(ct)] {
		w.compressed = true
		h.Set("Content-Encoding", "gzip")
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
		gw := gzipWriterPools[gzipPoolIndex(w.level)].Get().(*gzip.Writer)
		gw.Reset(w.ResponseWriter)
		w.gw = gw
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *compressWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.compressed && w.gw != nil {
		return w.gw.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *compressWriter) Close() {
	if w.gw != nil {
		_ = w.gw.Close()
		w.gw.Reset(io.Discard)
		gzipWriterPools[gzipPoolIndex(w.level)].Put(w.gw)
		w.gw = nil
	}
}

// Implement http.Flusher
func (w *compressWriter) Flush() {
	if w.gw != nil {
		_ = w.gw.Flush()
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

// acceptsGzip reports whether r's Accept-Encoding headers accept gzip with a
// non-zero quality value (RFC 9110 section 12.5.3).
func acceptsGzip(r *http.Request) bool {
	accepted := false
	for _, v := range r.Header.Values("Accept-Encoding") {
		for _, item := range strings.Split(v, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			coding, params, hasParams := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			if !hasParams {
				accepted = true
				continue
			}
			q, ok := parseQuality(params)
			if !ok || q <= 0 {
				return false
			}
			accepted = true
		}
	}
	return accepted
}

func parseQuality(params string) (float64, bool) {
	for _, p := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "q") {
			q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil || !(q >= 0 && q <= 1) {
				return 0, false
			}
			return q, true
		}
	}
	return 1, true
}

// shouldCompress checks if the request is eligible for and accepts gzip encoding.
func shouldCompress(r *http.Request, cfg config.CompressionConfig) bool {
	if !cfg.Enabled {
		return false
	}
	if r.Method == http.MethodHead || r.Header.Get("Range") != "" {
		return false
	}
	return acceptsGzip(r)
}
