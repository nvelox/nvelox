package tlsutil

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nvelox/core/logging"

	"golang.org/x/crypto/ocsp"
)

// maxOCSPResponseBytes caps the OCSP HTTP response body read from a responder
// so a malicious or misbehaving responder cannot exhaust memory.
const maxOCSPResponseBytes = 64 << 10

// OCSPStapler fetches and refreshes OCSP responses for TLS certificates.
// It never mutates the caller's *tls.Certificate in place; callers retrieve a
// race-free certificate snapshot with the latest valid staple via Certificate()
// or GetCertificate().
type OCSPStapler struct {
	cert       *tls.Certificate // read-only base certificate passed to NewOCSPStapler
	baseCert   tls.Certificate  // shallow copy of *cert with OCSPStaple cleared
	published  atomic.Pointer[tls.Certificate]
	issuer     *x509.Certificate
	mu         sync.Mutex
	staple     []byte    // latest validated OCSP response DER bytes
	nextUpdate time.Time // NextUpdate of the currently-stapled response; zero if none
	stopCh     chan struct{}
	stopOnce   sync.Once
	httpClient *http.Client // optional override for tests; nil uses bounded default
}

// NewOCSPStapler creates a stapler that will periodically refresh the OCSP response.
func NewOCSPStapler(cert *tls.Certificate) *OCSPStapler {
	s := &OCSPStapler{
		cert:   cert,
		stopCh: make(chan struct{}),
	}

	if cert != nil {
		s.baseCert = *cert
		s.baseCert.OCSPStaple = nil
		initial := *cert
		if len(cert.OCSPStaple) > 0 {
			initial.OCSPStaple = append([]byte(nil), cert.OCSPStaple...)
			s.staple = initial.OCSPStaple
		}
		s.published.Store(&initial)

		// Parse the issuer certificate from the chain if present.
		if len(cert.Certificate) > 1 {
			issuer, err := x509.ParseCertificate(cert.Certificate[1])
			if err == nil {
				s.issuer = issuer
			}
		}
	}

	return s
}

// Certificate returns a race-free *tls.Certificate snapshot carrying the latest
// valid OCSP staple, or without a staple if none is cached or the cached staple
// has expired.
func (s *OCSPStapler) Certificate() *tls.Certificate {
	s.mu.Lock()
	expired := len(s.staple) > 0 && !s.nextUpdate.IsZero() && time.Now().After(s.nextUpdate.Add(ocspFreshnessSkew))
	s.mu.Unlock()
	if expired {
		s.clearStaple()
	}
	if p := s.published.Load(); p != nil {
		return p
	}
	return s.cert
}

// GetCertificate satisfies tls.Config.GetCertificate using the latest race-free
// stapled certificate snapshot.
func (s *OCSPStapler) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := s.Certificate()
	if c == nil {
		return nil, fmt.Errorf("ocsp: no certificate configured")
	}
	return c, nil
}

// Staple returns a copy of the currently valid OCSP staple, or nil if absent/expired.
func (s *OCSPStapler) Staple() []byte {
	c := s.Certificate()
	if c == nil || len(c.OCSPStaple) == 0 {
		return nil
	}
	return append([]byte(nil), c.OCSPStaple...)
}

func (s *OCSPStapler) clearStaple() {
	s.mu.Lock()
	s.staple = nil
	s.nextUpdate = time.Time{}
	if s.cert != nil {
		clean := s.baseCert
		clean.OCSPStaple = nil
		s.published.Store(&clean)
	}
	s.mu.Unlock()
}

func (s *OCSPStapler) clearIfExpired(now time.Time) {
	s.mu.Lock()
	expired := !s.nextUpdate.IsZero() && now.After(s.nextUpdate.Add(ocspFreshnessSkew))
	if expired {
		s.staple = nil
		s.nextUpdate = time.Time{}
		if s.cert != nil {
			clean := s.baseCert
			clean.OCSPStaple = nil
			s.published.Store(&clean)
		}
	}
	s.mu.Unlock()
}

// Start begins periodic OCSP response fetching. The refresh cadence is
// adaptive: we refresh at NextUpdate-1h (or hourly, whichever is sooner)
// so a stapled response never drifts close to expiry in production.
func (s *OCSPStapler) Start() {
	// Initial fetch
	s.refresh()

	go func() {
		for {
			// Compute next refresh delay based on current staple's NextUpdate.
			// If we don't have a live response yet, retry in 5 minutes.
			delay := s.nextRefreshDelay()
			timer := time.NewTimer(delay)
			select {
			case <-s.stopCh:
				timer.Stop()
				return
			case <-timer.C:
				s.refresh()
			}
		}
	}()
}

// nextRefreshDelay returns how long to wait before the next refresh. It
// targets NextUpdate-1h so the staple is always rotated before expiry;
// falls back to 5 minutes if there is no valid NextUpdate yet.
func (s *OCSPStapler) nextRefreshDelay() time.Duration {
	s.mu.Lock()
	next := s.nextUpdate
	s.mu.Unlock()
	if next.IsZero() {
		return 5 * time.Minute
	}
	d := time.Until(next.Add(-1 * time.Hour))
	if d < 1*time.Minute {
		return 1 * time.Minute
	}
	if d > 24*time.Hour {
		return 24 * time.Hour
	}
	return d
}

// Stop halts the stapler.
func (s *OCSPStapler) Stop() {
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

// ocspFreshnessSkew is the tolerated clock-skew window for OCSP freshness
// checks. 5 minutes matches what most TLS clients tolerate.
const ocspFreshnessSkew = 5 * time.Minute

// validateOCSPFreshness rejects OCSP responses that are not currently valid.
// Zero ThisUpdate / NextUpdate (optional per RFC 6960) is skipped.
func validateOCSPFreshness(thisUpdate, nextUpdate, now time.Time) error {
	if !thisUpdate.IsZero() && now.Add(ocspFreshnessSkew).Before(thisUpdate) {
		return fmt.Errorf("response ThisUpdate %v is in the future — rejecting", thisUpdate)
	}
	if !nextUpdate.IsZero() && now.After(nextUpdate.Add(ocspFreshnessSkew)) {
		return fmt.Errorf("response expired at NextUpdate=%v — rejecting", nextUpdate)
	}
	return nil
}

func (s *OCSPStapler) client() *http.Client {
	if s.httpClient != nil {
		return s.httpClient
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *OCSPStapler) refresh() {
	now := time.Now()
	if s.cert == nil || len(s.cert.Certificate) == 0 {
		logging.Warn("[OCSP] No certificate chain available for OCSP refresh")
		s.clearStaple()
		return
	}

	leaf, err := x509.ParseCertificate(s.cert.Certificate[0])
	if err != nil {
		logging.Error("[OCSP] Failed to parse leaf certificate: %v", err)
		s.clearIfExpired(now)
		return
	}

	if len(leaf.OCSPServer) == 0 {
		logging.Warn("[OCSP] No OCSP server URL in certificate")
		s.clearIfExpired(now)
		return
	}

	if s.issuer == nil {
		logging.Warn("[OCSP] No issuer certificate available for OCSP request")
		s.clearIfExpired(now)
		return
	}

	ocspReq, err := ocsp.CreateRequest(leaf, s.issuer, nil)
	if err != nil {
		logging.Error("[OCSP] Failed to create OCSP request: %v", err)
		s.clearIfExpired(now)
		return
	}

	ocspURL := leaf.OCSPServer[0]
	if !strings.HasPrefix(ocspURL, "http://") && !strings.HasPrefix(ocspURL, "https://") {
		logging.Warn("[OCSP] Rejecting non-HTTP(S) OCSP responder URL %q", logging.SanitizeLogField(ocspURL))
		s.clearIfExpired(now)
		return
	}

	// POST the OCSP request with timeout, disabled redirects, and bounded read.
	httpResp, err := s.client().Post(ocspURL, "application/ocsp-request", bytes.NewReader(ocspReq))
	if err != nil {
		logging.Error("[OCSP] Failed to fetch OCSP response from %s: %v", logging.SanitizeLogField(ocspURL), err)
		s.clearIfExpired(now)
		return
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		logging.Warn("[OCSP] Responder %s returned HTTP %d", logging.SanitizeLogField(ocspURL), httpResp.StatusCode)
		s.clearIfExpired(now)
		return
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxOCSPResponseBytes+1))
	if err != nil {
		logging.Error("[OCSP] Failed to read OCSP response: %v", err)
		s.clearIfExpired(now)
		return
	}
	if len(body) > maxOCSPResponseBytes {
		logging.Warn("[OCSP] OCSP response from %s exceeds %d-byte limit — rejecting", logging.SanitizeLogField(ocspURL), maxOCSPResponseBytes)
		s.clearIfExpired(now)
		return
	}

	// ParseResponse with a non-nil issuer validates the OCSP responder's
	// signature against the issuer's public key.
	ocspResp, err := ocsp.ParseResponse(body, s.issuer)
	if err != nil {
		logging.Warn("[OCSP] Failed to parse OCSP response: %v", err)
		s.clearIfExpired(now)
		return
	}

	// Freshness: reject responses that are not currently valid.
	// Without these checks, a cached-before-revocation response keeps
	// getting stapled indefinitely (or a MITM can replay an old Good
	// response against a since-revoked cert).
	if err := validateOCSPFreshness(ocspResp.ThisUpdate, ocspResp.NextUpdate, time.Now()); err != nil {
		logging.Warn("[OCSP] %v", err)
		s.clearIfExpired(time.Now())
		return
	}

	if ocspResp.Status == ocsp.Good {
		stapleCopy := append([]byte(nil), body...)
		updated := s.baseCert
		updated.OCSPStaple = stapleCopy

		s.mu.Lock()
		s.staple = stapleCopy
		s.nextUpdate = ocspResp.NextUpdate
		s.published.Store(&updated)
		s.mu.Unlock()
		logging.Info("[OCSP] Staple refreshed, valid until %v", ocspResp.NextUpdate)
	} else {
		// Revoked or Unknown: immediately drop any previously cached staple so
		// we never keep stapling a stale Good response for a revoked cert.
		s.clearStaple()
		logging.Warn("[OCSP] Certificate status: %d (not good) — cleared staple", ocspResp.Status)
	}
}
