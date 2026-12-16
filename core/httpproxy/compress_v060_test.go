package httpproxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"nvelox/config"
)

func decompressForTest(t *testing.T, encoding string, data []byte) []byte {
	t.Helper()
	switch encoding {
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("gzip read: %v", err)
		}
		return out
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(data)))
		if err != nil {
			t.Fatalf("brotli read: %v", err)
		}
		return out
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("zstd read: %v", err)
		}
		return out
	default:
		t.Fatalf("unsupported test encoding %q", encoding)
		return nil
	}
}

func TestV060_Compress_NegotiateAcceptEncoding(t *testing.T) {
	allCfg := config.CompressionConfig{
		Enabled:    true,
		Algorithms: []string{"zstd", "br", "gzip"},
	}
	brFirstCfg := config.CompressionConfig{
		Enabled:    true,
		Algorithms: []string{"br", "gzip", "zstd"},
	}
	defaultCfg := config.CompressionConfig{Enabled: true}
	disabledCfg := config.CompressionConfig{Enabled: false, Algorithms: []string{"zstd", "br", "gzip"}}

	cases := []struct {
		name    string
		cfg     config.CompressionConfig
		headers []string
		want    string
		wantAll []string
	}{
		{"disabled config", disabledCfg, []string{"zstd, br, gzip"}, "", nil},
		{"absent header", allCfg, nil, "", nil},
		{"empty header", allCfg, []string{""}, "", nil},
		{"default config picks gzip only", defaultCfg, []string{"zstd, br, gzip"}, "gzip", []string{"gzip"}},
		{"default config rejects br+zstd", defaultCfg, []string{"zstd, br"}, "", nil},
		{"server order tie-break zstd>br>gzip", allCfg, []string{"gzip, br, zstd"}, "zstd", []string{"zstd", "br", "gzip"}},
		{"server order tie-break br>gzip>zstd", brFirstCfg, []string{"gzip, br, zstd"}, "br", []string{"br", "gzip", "zstd"}},
		{"explicit q overrides server order", allCfg, []string{"zstd;q=0.4, br;q=0.9, gzip;q=0.7"}, "br", []string{"br", "gzip", "zstd"}},
		{"equal q ties broken by server order", allCfg, []string{"gzip;q=0.8, br;q=0.8, zstd;q=0.8"}, "zstd", []string{"zstd", "br", "gzip"}},
		{"case-insensitive and OWS", allCfg, []string{"  GZIP ; q=0.5 , \t BR ; q=0.900 "}, "br", []string{"br", "gzip"}},
		{"explicit q=0 excludes zstd", allCfg, []string{"zstd;q=0, br, gzip"}, "br", []string{"br", "gzip"}},
		{"q=0.000 excludes", allCfg, []string{"zstd;q=0.000, br;q=0.0, gzip;q=0.00"}, "", nil},
		{"wildcard picks server preference", allCfg, []string{"*"}, "zstd", []string{"zstd", "br", "gzip"}},
		{"wildcard q=0 excludes all", allCfg, []string{"*;q=0"}, "", nil},
		{"wildcard with explicit br;q=0 override", brFirstCfg, []string{"*;q=0.5, br;q=0"}, "gzip", []string{"gzip", "zstd"}},
		{"wildcard q=0 with explicit gzip allowed", allCfg, []string{"*;q=0, gzip;q=0.25"}, "gzip", []string{"gzip"}},
		{"multi-header union", allCfg, []string{"gzip;q=0.5", "br;q=0.9", "zstd;q=1.0"}, "zstd", []string{"zstd", "br", "gzip"}},
		{"multi-header exclusion wins", allCfg, []string{"zstd, br", "zstd;q=0"}, "br", []string{"br"}},
		{"invalid q values rejected", allCfg, []string{"zstd;q=1.5, br;q=-0.1, gzip;q=NaN"}, "", nil},
		{"q with >3 decimals rejected", allCfg, []string{"zstd;q=0.1234, br;q=1.0000, gzip;q=0.123"}, "gzip", []string{"gzip"}},
		{"duplicate q parameter rejected", allCfg, []string{"br;q=0.5;q=0.8, gzip;q=0.4"}, "gzip", []string{"gzip"}},
		{"non-q parameter defaults to q=1", allCfg, []string{"br;foo=bar, gzip;q=0.5"}, "br", []string{"br", "gzip"}},
		{"unknown codings ignored", allCfg, []string{"deflate, lz4, identity"}, "", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.test/", nil)
			for _, h := range tc.headers {
				r.Header.Add("Accept-Encoding", h)
			}
			if got := negotiateEncoding(r, tc.cfg); got != tc.want {
				t.Errorf("negotiateEncoding() = %q, want %q", got, tc.want)
			}
			if gotAll := negotiateEncodings(r, tc.cfg); !reflect.DeepEqual(gotAll, tc.wantAll) {
				t.Errorf("negotiateEncodings() = %v, want %v", gotAll, tc.wantAll)
			}
		})
	}

	// shouldCompress respects HEAD and Range while accepting zstd/br/gzip.
	rZstd := httptest.NewRequest("GET", "/", nil)
	rZstd.Header.Set("Accept-Encoding", "zstd")
	if !shouldCompress(rZstd, allCfg) {
		t.Error("shouldCompress(GET, zstd) = false, want true")
	}
	rHead := httptest.NewRequest("HEAD", "/", nil)
	rHead.Header.Set("Accept-Encoding", "zstd")
	if shouldCompress(rHead, allCfg) {
		t.Error("shouldCompress(HEAD) = true, want false")
	}
	rRange := httptest.NewRequest("GET", "/", nil)
	rRange.Header.Set("Accept-Encoding", "br")
	rRange.Header.Set("Range", "bytes=0-10")
	if shouldCompress(rRange, allCfg) {
		t.Error("shouldCompress(Range) = true, want false")
	}
}

func TestV060_Compress_AlgorithmsLevelsAndInvariants(t *testing.T) {
	payload := strings.Repeat("The quick brown fox jumps over the lazy dog. 0123456789\n", 120)

	for _, enc := range []string{"gzip", "br", "zstd"} {
		for _, level := range []int{0, 1, 2, 3, 4, 6, 9, 11, 15} {
			t.Run(fmt.Sprintf("%s/level=%d", enc, level), func(t *testing.T) {
				cfg := config.CompressionConfig{
					Enabled:    true,
					Algorithms: []string{enc},
					Level:      level,
				}
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "text/plain; charset=utf-8")
				rec.Header().Set("ETag", `"strong-etag-1"`)
				rec.Header().Set("Accept-Ranges", "bytes")
				rec.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))

				cw := newCompressWriterFor(rec, cfg, buildCompressTypes(cfg), enc)
				half := len(payload) / 2
				if _, err := cw.Write([]byte(payload[:half])); err != nil {
					t.Fatalf("write 1: %v", err)
				}
				cw.Flush()
				if _, err := cw.Write([]byte(payload[half:])); err != nil {
					t.Fatalf("write 2: %v", err)
				}
				cw.Close()

				if got := rec.Header().Get("Content-Encoding"); got != enc {
					t.Fatalf("Content-Encoding = %q, want %q", got, enc)
				}
				if got := rec.Header().Get("ETag"); got != `W/"strong-etag-1"` {
					t.Errorf("ETag = %q, want weakened W/\"strong-etag-1\"", got)
				}
				if got := rec.Header().Get("Accept-Ranges"); got != "" {
					t.Errorf("Accept-Ranges = %q, want removed", got)
				}
				if got := rec.Header().Get("Content-Length"); got != "" {
					t.Errorf("Content-Length = %q, want removed", got)
				}
				if !headerHasToken(rec.Header(), "Vary", "accept-encoding") {
					t.Errorf("Vary missing Accept-Encoding: %v", rec.Header().Values("Vary"))
				}
				got := string(decompressForTest(t, enc, rec.Body.Bytes()))
				if got != payload {
					t.Fatalf("decompressed mismatch: len=%d want=%d", len(got), len(payload))
				}

				// Also verify compressBytes helper at same (enc, level).
				comp, err := compressBytes(enc, level, []byte(payload))
				if err != nil {
					t.Fatalf("compressBytes(%s, %d): %v", enc, level, err)
				}
				if got2 := string(decompressForTest(t, enc, comp)); got2 != payload {
					t.Fatalf("compressBytes round-trip mismatch")
				}
			})
		}

		// Empty 200 body still produces a valid empty compressed stream.
		t.Run(enc+"/empty_body", func(t *testing.T) {
			cfg := config.CompressionConfig{Enabled: true, Algorithms: []string{enc}}
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "text/plain")
			cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, enc)
			cw.WriteHeader(http.StatusOK)
			cw.Close()
			if rec.Header().Get("Content-Encoding") != enc {
				t.Fatalf("Content-Encoding = %q, want %q", rec.Header().Get("Content-Encoding"), enc)
			}
			if got := decompressForTest(t, enc, rec.Body.Bytes()); len(got) != 0 {
				t.Fatalf("expected empty decompressed payload, got %d bytes", len(got))
			}
		})
	}

	if _, err := compressBytes("deflate", 0, []byte("x")); err == nil {
		t.Error("expected error from compressBytes for unsupported encoding")
	}
}

func TestV060_Compress_NoTransformAndBypassGuards(t *testing.T) {
	cfg := config.CompressionConfig{Enabled: true, Algorithms: []string{"zstd", "br", "gzip"}}

	t.Run("no-transform bypass", func(t *testing.T) {
		for _, cc := range [][]string{
			{"no-transform"},
			{"public, max-age=60, No-Transform"},
			{"public", "no-transform"},
		} {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "text/html")
			for _, v := range cc {
				rec.Header().Add("Cache-Control", v)
			}
			cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, "br")
			_, _ = cw.Write([]byte("do not touch"))
			cw.Close()
			if ce := rec.Header().Get("Content-Encoding"); ce != "" {
				t.Errorf("Cache-Control %v compressed with %q", cc, ce)
			}
			if rec.Body.String() != "do not touch" {
				t.Errorf("body modified: %q", rec.Body.String())
			}
		}
	})

	t.Run("Set-Cookie bypass", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "text/html")
		rec.Header().Set("Set-Cookie", "sid=secret")
		cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, "zstd")
		_, _ = cw.Write([]byte("secret page"))
		cw.Close()
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("compressed response with Set-Cookie")
		}
	})

	t.Run("pre-encoded bypass", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/javascript")
		rec.Header().Set("Content-Encoding", "br")
		rec.Header().Set("Accept-Ranges", "bytes")
		rec.Header().Set("ETag", `"raw-br"`)
		cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, "zstd")
		_, _ = cw.Write([]byte("precompressed-bytes"))
		cw.Close()
		if rec.Header().Get("Content-Encoding") != "br" {
			t.Errorf("Content-Encoding = %q, want br", rec.Header().Get("Content-Encoding"))
		}
		if rec.Header().Get("Accept-Ranges") != "bytes" || rec.Header().Get("ETag") != `"raw-br"` {
			t.Errorf("pre-encoded headers mutated: AR=%q ETag=%q", rec.Header().Get("Accept-Ranges"), rec.Header().Get("ETag"))
		}
		if rec.Body.String() != "precompressed-bytes" {
			t.Errorf("pre-encoded body altered")
		}
	})

	t.Run("Vary not duplicated", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "text/plain")
		rec.Header().Set("Vary", "Accept-Encoding")
		cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, "br")
		_, _ = cw.Write([]byte("hello"))
		cw.Close()
		if vals := rec.Header().Values("Vary"); len(vals) != 1 {
			t.Errorf("Vary duplicated: %v", vals)
		}
	})
}

func TestV060_Compress_PoolReuseConcurrentRace(t *testing.T) {
	encodings := []string{"gzip", "br", "zstd"}
	levels := []int{0, 1, 2, 3, 4, 6, 9}

	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				enc := encodings[(id+i)%len(encodings)]
				lvl := levels[(id+i)%len(levels)]
				cfg := config.CompressionConfig{
					Enabled:    true,
					Algorithms: []string{enc},
					Level:      lvl,
				}
				want := fmt.Sprintf("worker=%d iter=%d %s", id, i, strings.Repeat("payload-chunk-", 20))
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "application/json")
				cw := newCompressWriterFor(rec, cfg, defaultCompressTypes, enc)
				if _, err := cw.Write([]byte(want)); err != nil {
					t.Errorf("write error: %v", err)
					return
				}
				cw.Close()
				got := string(decompressForTest(t, enc, rec.Body.Bytes()))
				if got != want {
					t.Errorf("concurrent pool corruption (%s lvl=%d): got %q want %q", enc, lvl, got, want)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestV060_Static_PrecompressedSidecars(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	jsBody := []byte(strings.Repeat("console.log('hello nvelox precompressed');\n", 80))
	cssBody := []byte(strings.Repeat("body { color: #112233; margin: 0; }\n", 80))

	jsBr, err := compressBytes("br", 4, jsBody)
	if err != nil {
		t.Fatal(err)
	}
	jsZst, err := compressBytes("zstd", 2, jsBody)
	if err != nil {
		t.Fatal(err)
	}
	jsGz, err := compressBytes("gzip", 5, jsBody)
	if err != nil {
		t.Fatal(err)
	}
	cssBr, err := compressBytes("br", 4, cssBody)
	if err != nil {
		t.Fatal(err)
	}

	mustWrite := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(root, "app.js"), jsBody)
	mustWrite(filepath.Join(root, "app.js.zst"), jsZst)
	mustWrite(filepath.Join(root, "app.js.br"), jsBr)
	mustWrite(filepath.Join(root, "app.js.gz"), jsGz)

	// style.css only has .br sidecar (no .zst, no .gz).
	mustWrite(filepath.Join(root, "style.css"), cssBody)
	mustWrite(filepath.Join(root, "style.css.br"), cssBr)

	// plain.txt has no sidecars at all.
	mustWrite(filepath.Join(root, "plain.txt"), []byte("uncompressed-only"))

	// Symlink escape test: escape.js.br points outside docroot; escape.js.gz is valid.
	mustWrite(filepath.Join(outside, "secret.br"), []byte("OUTSIDE-SECRET"))
	mustWrite(filepath.Join(root, "escape.js"), jsBody)
	if err := os.Symlink(filepath.Join(outside, "secret.br"), filepath.Join(root, "escape.js.br")); err != nil {
		t.Fatal(err)
	}
	mustWrite(filepath.Join(root, "escape.js.gz"), jsGz)

	// Dotfile & script symlink sidecars must also be refused.
	mustWrite(filepath.Join(root, ".env"), []byte("SECRET=1"))
	mustWrite(filepath.Join(root, "secret.php"), []byte("<?php echo 1;"))
	mustWrite(filepath.Join(root, "dot.txt"), []byte("safe-dot"))
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "dot.txt.br")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "secret.php"), filepath.Join(root, "dot.txt.gz")); err != nil {
		t.Fatal(err)
	}

	compCfg := config.CompressionConfig{
		Enabled:             true,
		Algorithms:          []string{"zstd", "br", "gzip"},
		StaticPrecompressed: true,
	}
	h := NewStaticHandlerWithCompression(config.StaticConfig{Root: root}, compCfg)

	t.Run("selects by Accept-Encoding preference", func(t *testing.T) {
		for _, tc := range []struct {
			ae      string
			wantEnc string
		}{
			{"zstd, br, gzip", "zstd"},
			{"br, gzip", "br"},
			{"gzip", "gzip"},
			{"gzip;q=0.5, br;q=0.9", "br"},
			{"zstd;q=0, br;q=0, gzip", "gzip"},
		} {
			r := httptest.NewRequest("GET", "/app.js", nil)
			r.Header.Set("Accept-Encoding", tc.ae)
			w := httptest.NewRecorder()
			if !h.ServeFile(w, r) {
				t.Fatalf("ae=%q: ServeFile returned false", tc.ae)
			}
			if w.Code != http.StatusOK {
				t.Fatalf("ae=%q: code=%d want 200", tc.ae, w.Code)
			}
			if got := w.Header().Get("Content-Encoding"); got != tc.wantEnc {
				t.Errorf("ae=%q: Content-Encoding=%q want %q", tc.ae, got, tc.wantEnc)
			}
			ct := strings.ToLower(w.Header().Get("Content-Type"))
			if !strings.Contains(ct, "javascript") {
				t.Errorf("ae=%q: original JS MIME lost, got %q", tc.ae, ct)
			}
			if !headerHasToken(w.Header(), "Vary", "accept-encoding") {
				t.Errorf("ae=%q: missing Vary: Accept-Encoding", tc.ae)
			}
			if etag := w.Header().Get("ETag"); !strings.HasSuffix(etag, "-"+tc.wantEnc+`"`) {
				t.Errorf("ae=%q: ETag=%q does not include encoding suffix", tc.ae, etag)
			}
			if w.Header().Get("Accept-Ranges") != "bytes" {
				t.Errorf("ae=%q: Accept-Ranges=%q want bytes", tc.ae, w.Header().Get("Accept-Ranges"))
			}
			if got := decompressForTest(t, tc.wantEnc, w.Body.Bytes()); !bytes.Equal(got, jsBody) {
				t.Errorf("ae=%q: decompressed body mismatch", tc.ae)
			}
		}
	})

	t.Run("falls back to next available sidecar", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/style.css", nil)
		r.Header.Set("Accept-Encoding", "zstd, br, gzip")
		w := httptest.NewRecorder()
		h.ServeFile(w, r)
		if w.Header().Get("Content-Encoding") != "br" {
			t.Fatalf("expected fallback from missing .zst to .br, got %q", w.Header().Get("Content-Encoding"))
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
			t.Errorf("Content-Type=%q want text/css", ct)
		}
		if got := decompressForTest(t, "br", w.Body.Bytes()); !bytes.Equal(got, cssBody) {
			t.Errorf("style.css.br body mismatch")
		}
	})

	t.Run("falls back to uncompressed when sidecar absent", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/plain.txt", nil)
		r.Header.Set("Accept-Encoding", "zstd, br, gzip")
		w := httptest.NewRecorder()
		h.ServeFile(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "" || w.Body.String() != "uncompressed-only" {
			t.Fatalf("unexpected uncompressed fallback: code=%d ce=%q body=%q", w.Code, w.Header().Get("Content-Encoding"), w.Body.String())
		}
	})

	t.Run("symlink escape and dotfile/script sidecars blocked", func(t *testing.T) {
		// escape.js.br points outside root -> must be skipped, falling back to safe escape.js.gz!
		r := httptest.NewRequest("GET", "/escape.js", nil)
		r.Header.Set("Accept-Encoding", "br, gzip")
		w := httptest.NewRecorder()
		h.ServeFile(w, r)
		if w.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("escaped .br symlink not blocked: Content-Encoding=%q body=%q", w.Header().Get("Content-Encoding"), w.Body.String())
		}
		if bytes.Contains(w.Body.Bytes(), []byte("OUTSIDE-SECRET")) {
			t.Fatal("leaked file outside docroot via .br symlink!")
		}

		// dot.txt.br -> .env and dot.txt.gz -> secret.php -> both blocked, serves safe uncompressed dot.txt!
		r2 := httptest.NewRequest("GET", "/dot.txt", nil)
		r2.Header.Set("Accept-Encoding", "br, gzip")
		w2 := httptest.NewRecorder()
		h.ServeFile(w2, r2)
		if w2.Header().Get("Content-Encoding") != "" || w2.Body.String() != "safe-dot" {
			t.Fatalf("dotfile/script sidecar symlink not blocked: ce=%q body=%q", w2.Header().Get("Content-Encoding"), w2.Body.String())
		}
	})

	t.Run("Range and If-None-Match work on pre-compressed sidecar", func(t *testing.T) {
		// First fetch .br to get its encoding-distinguished ETag.
		r1 := httptest.NewRequest("GET", "/app.js", nil)
		r1.Header.Set("Accept-Encoding", "br")
		w1 := httptest.NewRecorder()
		h.ServeFile(w1, r1)
		brETag := w1.Header().Get("ETag")
		if brETag == "" {
			t.Fatal("missing ETag on .br response")
		}

		// Matching If-None-Match with br -> 304 Not Modified.
		r304 := httptest.NewRequest("GET", "/app.js", nil)
		r304.Header.Set("Accept-Encoding", "br")
		r304.Header.Set("If-None-Match", brETag)
		w304 := httptest.NewRecorder()
		h.ServeFile(w304, r304)
		if w304.Code != http.StatusNotModified {
			t.Errorf("matching br ETag: code=%d want 304", w304.Code)
		}

		// Same ETag with gzip-only client -> 200 (must NOT confuse .br ETag with .gz!).
		rDiff := httptest.NewRequest("GET", "/app.js", nil)
		rDiff.Header.Set("Accept-Encoding", "gzip")
		rDiff.Header.Set("If-None-Match", brETag)
		wDiff := httptest.NewRecorder()
		h.ServeFile(wDiff, rDiff)
		if wDiff.Code != http.StatusOK || wDiff.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("br ETag on gzip client: code=%d ce=%q, want 200 gzip", wDiff.Code, wDiff.Header().Get("Content-Encoding"))
		}

		// Range request on .br sidecar -> 206 Partial Content of exact .br bytes.
		rRange := httptest.NewRequest("GET", "/app.js", nil)
		rRange.Header.Set("Accept-Encoding", "br")
		rRange.Header.Set("Range", "bytes=0-15")
		wRange := httptest.NewRecorder()
		h.ServeFile(wRange, rRange)
		if wRange.Code != http.StatusPartialContent {
			t.Fatalf("Range on .br: code=%d want 206", wRange.Code)
		}
		if wRange.Header().Get("Content-Encoding") != "br" {
			t.Errorf("Range on .br: Content-Encoding=%q want br", wRange.Header().Get("Content-Encoding"))
		}
		if !bytes.Equal(wRange.Body.Bytes(), jsBr[:16]) {
			t.Errorf("Range on .br: got %x want %x", wRange.Body.Bytes(), jsBr[:16])
		}

		// Wrapped in dynamic compressWriter -> no double compression!
		rWrap := httptest.NewRequest("GET", "/app.js", nil)
		rWrap.Header.Set("Accept-Encoding", "br")
		wWrap := httptest.NewRecorder()
		cw := newCompressWriterFor(wWrap, compCfg, defaultCompressTypes, "br")
		h.ServeFile(cw, rWrap)
		cw.Close()
		if wWrap.Header().Get("Content-Encoding") != "br" || !bytes.Equal(wWrap.Body.Bytes(), jsBr) {
			t.Errorf("compressWriter double-compressed pre-compressed sidecar")
		}
		if wWrap.Header().Get("ETag") != brETag || wWrap.Header().Get("Accept-Ranges") != "bytes" {
			t.Errorf("compressWriter mutated pre-compressed sidecar headers: etag=%q ar=%q",
				wWrap.Header().Get("ETag"), wWrap.Header().Get("Accept-Ranges"))
		}
	})
}

func FuzzAcceptEncoding(f *testing.F) {
	f.Add("gzip", "")
	f.Add("br;q=0.9, zstd;q=1.0, gzip;q=0.5", "")
	f.Add("*;q=0, gzip;q=0.5", "br;q=0")
	f.Add("*, br;q=0", "zstd;q=0.000")
	f.Add("GZIP; q=0.123, BR;q=1.000", "ZSTD;q=0.999")
	f.Add("gzip;q=NaN, br;q=-1, zstd;q=1.001", ";;;===,,,")
	f.Add("x-gzip, deflate, *;q=0.001", "")

	cfg := config.CompressionConfig{
		Enabled:    true,
		Algorithms: []string{"zstd", "br", "gzip"},
	}

	f.Fuzz(func(t *testing.T, ae1, ae2 string) {
		r := httptest.NewRequest("GET", "http://example.test/", nil)
		if ae1 != "" {
			r.Header.Add("Accept-Encoding", ae1)
		}
		if ae2 != "" {
			r.Header.Add("Accept-Encoding", ae2)
		}
		best := negotiateEncoding(r, cfg)
		all := negotiateEncodings(r, cfg)

		if best == "" && len(all) != 0 {
			t.Fatalf("negotiateEncoding empty but negotiateEncodings=%v", all)
		}
		if best != "" && (len(all) == 0 || all[0] != best) {
			t.Fatalf("best=%q mismatches all=%v", best, all)
		}
		seen := make(map[string]bool)
		for _, enc := range all {
			if enc != "zstd" && enc != "br" && enc != "gzip" {
				t.Fatalf("unexpected encoding %q", enc)
			}
			if seen[enc] {
				t.Fatalf("duplicate encoding %q in %v", enc, all)
			}
			seen[enc] = true
		}

		// Explicitly appending "<best>;q=0" must always exclude best.
		if best != "" {
			r2 := r.Clone(r.Context())
			r2.Header.Add("Accept-Encoding", best+";q=0")
			for _, enc := range negotiateEncodings(r2, cfg) {
				if enc == best {
					t.Fatalf("explicit %s;q=0 failed to exclude %s (ae1=%q ae2=%q)", best, best, ae1, ae2)
				}
			}
		}
	})
}
