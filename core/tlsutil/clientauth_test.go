package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"nvelox/config"
)

func TestConfigureClientAuth_None(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{ClientAuth: "none"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsCfg.ClientAuth != tls.NoClientCert {
		t.Errorf("expected NoClientCert, got %v", tlsCfg.ClientAuth)
	}
}

func TestConfigureClientAuth_Empty(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestConfigureClientAuth_RequireWithoutCA(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{ClientAuth: "require"})
	if err == nil {
		t.Error("expected error for require without client_ca")
	}
}

func TestConfigureClientAuth_Request(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{ClientAuth: "request"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsCfg.ClientAuth != tls.RequestClientCert {
		t.Errorf("expected RequestClientCert, got %v", tlsCfg.ClientAuth)
	}
}

func TestConfigureClientAuth_Invalid(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{ClientAuth: "invalid"})
	if err == nil {
		t.Error("expected error for invalid client_auth value")
	}
}

func TestConfigureClientAuth_WithCA(t *testing.T) {
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")

	// Generate a real self-signed CA cert for testing
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	os.WriteFile(caFile, certPEM, 0644)

	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{
		ClientAuth: "require",
		ClientCA:   caFile,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsCfg.ClientCAs == nil {
		t.Error("expected ClientCAs pool to be set")
	}
}

func TestConfigureClientAuth_MissingCA(t *testing.T) {
	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{
		ClientAuth: "require",
		ClientCA:   "/nonexistent/ca.pem",
	})
	if err == nil {
		t.Error("expected error for missing CA file")
	}
}

func TestClientAuthMode(t *testing.T) {
	if ClientAuthMode("require") != tls.RequireAndVerifyClientCert {
		t.Error("require should map to RequireAndVerifyClientCert")
	}
	if ClientAuthMode("request") != tls.RequestClientCert {
		t.Error("request should map to RequestClientCert")
	}
	if ClientAuthMode("none") != tls.NoClientCert {
		t.Error("none should map to NoClientCert")
	}
	if ClientAuthMode("") != tls.NoClientCert {
		t.Error("empty should map to NoClientCert")
	}
}

func TestValidateOCSPFreshness(t *testing.T) {
	now := time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	past := now.Add(-2 * time.Hour)
	future := now.Add(2 * time.Hour)
	zero := time.Time{}

	cases := []struct {
		name               string
		thisUpdate, nextUp time.Time
		wantErr            bool
	}{
		{"valid window", past, future, false},
		{"just-issued at now", now, future, false},
		{"expired by NextUpdate", past, past, true},
		{"ThisUpdate in the future (beyond skew)", future, future.Add(1 * time.Hour), true},
		{"ThisUpdate within skew window", now.Add(1 * time.Minute), future, false},
		{"expired within skew window", past, now.Add(-1 * time.Minute), false},
		{"zero ThisUpdate skipped", zero, future, false},
		{"zero NextUpdate skipped", past, zero, false},
		{"both zero = accept", zero, zero, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateOCSPFreshness(c.thisUpdate, c.nextUp, now)
			if (err != nil) != c.wantErr {
				t.Errorf("validateOCSPFreshness(%v, %v, %v): wantErr=%v, got %v",
					c.thisUpdate, c.nextUp, now, c.wantErr, err)
			}
		})
	}
}

func TestOCSPStapler_NextRefreshDelay(t *testing.T) {
	s := &OCSPStapler{}

	// No live response yet: retry soon.
	if d := s.nextRefreshDelay(); d != 5*time.Minute {
		t.Errorf("no staple: expected 5m, got %v", d)
	}

	// NextUpdate in 10 hours → refresh in ~9 hours.
	s.nextUpdate = time.Now().Add(10 * time.Hour)
	d := s.nextRefreshDelay()
	if d < 8*time.Hour || d > 10*time.Hour {
		t.Errorf("10h NextUpdate: expected ~9h delay, got %v", d)
	}

	// NextUpdate in the past: clamp to 1m minimum (so we retry soon without hammering).
	s.nextUpdate = time.Now().Add(-1 * time.Hour)
	d = s.nextRefreshDelay()
	if d != 1*time.Minute {
		t.Errorf("past NextUpdate: expected 1m floor, got %v", d)
	}

	// NextUpdate way in the future: cap at 24h.
	s.nextUpdate = time.Now().Add(30 * 24 * time.Hour)
	d = s.nextRefreshDelay()
	if d != 24*time.Hour {
		t.Errorf("far-future NextUpdate: expected 24h ceiling, got %v", d)
	}
}

func TestParseTLSVersion(t *testing.T) {
	cases := []struct {
		in   string
		want uint16
	}{
		{"1.2", tls.VersionTLS12},
		{"1.3", tls.VersionTLS13},
		{" 1.3 ", tls.VersionTLS13},
		{"", 0},
		{"1.4", 0},
		{"bogus", 0},
	}
	for _, c := range cases {
		if got := ParseTLSVersion(c.in); got != c.want {
			t.Errorf("ParseTLSVersion(%q) = %x, want %x", c.in, got, c.want)
		}
	}
}

func TestResolveCipherSuites(t *testing.T) {
	// Empty list returns nil (let Go pick defaults).
	out, err := ResolveCipherSuites(nil)
	if err != nil || out != nil {
		t.Errorf("empty: want (nil, nil), got (%v, %v)", out, err)
	}

	// Valid cipher resolves.
	out, err = ResolveCipherSuites([]string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})
	if err != nil || len(out) != 1 {
		t.Errorf("valid cipher failed: %v (%d entries)", err, len(out))
	}

	// Unknown cipher is rejected — operators shouldn't silently get a
	// weaker defaults if they mistype a suite name.
	_, err = ResolveCipherSuites([]string{"TLS_BOGUS_SUITE"})
	if err == nil {
		t.Error("unknown cipher must be rejected")
	}
}

func TestApplyTLSVersionAndCiphers_Defaults(t *testing.T) {
	cfg := &tls.Config{}
	if err := ApplyTLSVersionAndCiphers(cfg, config.TLSConfig{}); err != nil {
		t.Fatalf("default config must succeed: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion default: want TLS1.2, got %x", cfg.MinVersion)
	}
	if cfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("MaxVersion default: want TLS1.3, got %x", cfg.MaxVersion)
	}
}

func TestApplyTLSVersionAndCiphers_MinGreaterThanMax(t *testing.T) {
	cfg := &tls.Config{}
	err := ApplyTLSVersionAndCiphers(cfg, config.TLSConfig{
		MinVersion: "1.3",
		MaxVersion: "1.2",
	})
	if err == nil {
		t.Error("min > max must be rejected")
	}
}

func TestApplyTLSVersionAndCiphers_Pinned13(t *testing.T) {
	cfg := &tls.Config{}
	if err := ApplyTLSVersionAndCiphers(cfg, config.TLSConfig{
		MinVersion: "1.3",
		MaxVersion: "1.3",
	}); err != nil {
		t.Fatalf("TLS 1.3 only should succeed: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("want pinned 1.3, got min=%x max=%x", cfg.MinVersion, cfg.MaxVersion)
	}
}

func TestConfigureClientAuth_RequestWithCAUsesVerifyIfGiven(t *testing.T) {
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)

	tlsCfg := &tls.Config{}
	err := ConfigureClientAuth(tlsCfg, config.TLSConfig{
		ClientAuth: "request",
		ClientCA:   caFile,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Errorf("request with client_ca: got %v, want VerifyClientCertIfGiven", tlsCfg.ClientAuth)
	}
	if tlsCfg.ClientCAs == nil {
		t.Error("expected ClientCAs pool to be set")
	}
}

func TestApplyTLSVersionAndCiphers_RejectsDeprecatedAndUnknown(t *testing.T) {
	for _, bad := range []string{"1.0", "1.1", "1.4", "TLS1.3", "bogus"} {
		if err := ApplyTLSVersionAndCiphers(&tls.Config{}, config.TLSConfig{MinVersion: bad}); err == nil {
			t.Errorf("MinVersion %q must be rejected", bad)
		}
		if err := ApplyTLSVersionAndCiphers(&tls.Config{}, config.TLSConfig{MaxVersion: bad}); err == nil {
			t.Errorf("MaxVersion %q must be rejected", bad)
		}
		if got := ParseTLSVersion(bad); got != 0 {
			t.Errorf("ParseTLSVersion(%q) = %x, want 0", bad, got)
		}
	}
}

func TestOCSPStapler_Hardening(t *testing.T) {
	// Empty / nil cert must not panic.
	sNil := NewOCSPStapler(nil)
	sNil.refresh()
	sNil.Stop()
	sNil.Stop()

	sEmpty := NewOCSPStapler(&tls.Certificate{})
	sEmpty.refresh()
	sEmpty.Stop()

	// Create issuer CA + leaf certificate pointing at a test OCSP responder.
	var responderMode atomic.Int32 // 0=good, 1=revoked, 2=non-200, 3=redirect, 4=oversized
	var redirectHits atomic.Int32

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var leafCert *x509.Certificate
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := responderMode.Load()
		switch mode {
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 3:
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
			return
		case 4:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, maxOCSPResponseBytes+1024))
			return
		}
		status := ocsp.Good
		if mode == 1 {
			status = ocsp.Revoked
		}
		respBytes, err := ocsp.CreateResponse(caCert, caCert, ocsp.Response{
			Status:       status,
			SerialNumber: leafCert.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   time.Now().Add(2 * time.Hour),
			RevokedAt:    time.Now().Add(-time.Minute),
		}, caKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(respBytes)
	}))
	defer responder.Close()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		OCSPServer:   []string{responder.URL},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	origCert := &tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	stapler := NewOCSPStapler(origCert)
	defer stapler.Stop()

	// 1. Good OCSP response populates snapshot without mutating origCert in place.
	stapler.refresh()
	if len(stapler.Staple()) == 0 {
		t.Fatal("expected valid staple after Good OCSP response")
	}
	if len(origCert.OCSPStaple) != 0 {
		t.Error("OCSPStapler must not mutate caller's tls.Certificate.OCSPStaple in place")
	}

	// Concurrent refresh + Certificate reads must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				c := stapler.Certificate()
				_ = len(c.OCSPStaple)
			}
		}()
	}
	stapler.refresh()
	wg.Wait()

	// 2. Non-200, redirect (must not follow), and oversized responses are rejected.
	responderMode.Store(3)
	stapler.refresh()
	if redirectHits.Load() != 0 {
		t.Fatalf("OCSP stapler followed redirect %d times", redirectHits.Load())
	}
	responderMode.Store(2)
	stapler.refresh()
	responderMode.Store(4)
	stapler.refresh()

	// 3. Revoked response immediately clears the cached staple.
	responderMode.Store(1)
	stapler.refresh()
	if got := stapler.Staple(); len(got) != 0 {
		t.Fatalf("expected revoked OCSP response to clear staple, still had %d bytes", len(got))
	}

	// 4. Re-fetch Good, then backdate nextUpdate past expiry -> Certificate() clears it.
	responderMode.Store(0)
	stapler.refresh()
	if len(stapler.Staple()) == 0 {
		t.Fatal("expected staple after re-fetching Good")
	}
	stapler.mu.Lock()
	stapler.nextUpdate = time.Now().Add(-1 * time.Hour)
	stapler.mu.Unlock()
	if got := stapler.Staple(); len(got) != 0 {
		t.Fatalf("expected expired staple to be cleared, still had %d bytes", len(got))
	}
}
