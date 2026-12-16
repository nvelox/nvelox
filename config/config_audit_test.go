package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidation_HealthCheckNonPositiveRejected(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval string
		timeout  string
	}{
		{"zero interval", "0s", "1s"},
		{"negative interval", "-5s", "1s"},
		{"zero timeout", "5s", "0s"},
		{"negative timeout", "5s", "-1s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Version: "2",
				Backends: []Backend{{
					Name:    "b1",
					Servers: []string{"10.0.0.1:80"},
					HealthCheck: HealthCheckConfig{
						Active: ActiveHealthCheck{
							Interval: tc.interval,
							Timeout:  tc.timeout,
						},
					},
				}},
			}
			if err := validate(cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestResolveIncludeGlob_SymlinkEscapeAndRootDir(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.yaml")
	if err := os.WriteFile(outsideFile, []byte("backends: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := t.TempDir()
	mainConfig := filepath.Join(cfgDir, "nvelox.yaml")
	if err := os.WriteFile(mainConfig, []byte("version: '2'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(cfgDir, "conf.d")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(sub, "escape.yaml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if _, err := resolveIncludeGlob("conf.d/*.yaml", mainConfig); err == nil {
		t.Fatal("symlink escaping config dir must be rejected")
	}

	// Root directory containment check must not break on "/".
	if !pathWithinDir("/", "/etc/nvelox/a.yaml") {
		t.Fatal("pathWithinDir failed for root base dir /")
	}
	if pathWithinDir("/etc/nvelox", "/etc/nvelox2/a.yaml") {
		t.Fatal("pathWithinDir falsely accepted sibling prefix dir")
	}
}

func TestValidation_StrictAuditGaps(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePEMPair(t, dir, "srv")

	// 1. Protocol whitelist
	wantErr(t, validate(baseCfg(Listener{Name: "l1", Bind: ":80", Protocol: "grpc", Backend: "be"})), "unsupported protocol")

	// 2. Duplicate listener name
	wantErr(t, validate(baseCfg(
		Listener{Name: "dup", Bind: ":80", Protocol: "http", Backend: "be"},
		Listener{Name: "dup", Bind: ":81", Protocol: "http", Backend: "be"},
	)), "duplicate listener name")

	// 3. TLS cert/key on protocol: http
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http", Backend: "be",
		TLS: TLSConfig{Cert: cert, Key: key},
	})), "tls is not supported on http")

	// 4. health_check.active.type
	cfg := baseCfg()
	cfg.Backends[0].HealthCheck.Active.Type = "icmp"
	wantErr(t, validate(cfg), "health_check.active.type")

	// 5. resolve_interval <= 0 or invalid
	for _, ri := range []string{"0s", "-2s", "bogus"} {
		cfg := baseCfg()
		cfg.Backends[0].ResolveInterval = ri
		wantErr(t, validate(cfg), "resolve_interval")
	}

	// 6. max_connections < 0
	cfg = baseCfg()
	cfg.Backends[0].MaxConnections = -1
	wantErr(t, validate(cfg), "max_connections")

	// 7. rate_limit & ip_rate_limit negative
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http", Backend: "be",
		RateLimit: RateLimitConfig{ConnectionsPerSecond: -1},
	})), "rate_limit.connections_per_second")
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http", Backend: "be",
		RateLimit: RateLimitConfig{Burst: -1},
	})), "rate_limit.burst")
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http", Backend: "be",
		IPRateLimit: IPRateLimitConfig{RequestsPerSecond: -1},
	})), "ip_rate_limit.requests_per_second")
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http", Backend: "be",
		IPRateLimit: IPRateLimitConfig{Burst: -1},
	})), "ip_rate_limit.burst")

	// 8. logging.level
	cfg = baseCfg()
	cfg.Logging.Level = "verbose"
	wantErr(t, validate(cfg), "logging.level")

	// 9. redirect.code
	wantErr(t, validate(baseCfg(Listener{
		Name: "l1", Bind: ":80", Protocol: "http",
		Routes: []RouteConfig{{
			Match:    RouteMatch{PathPrefix: "/old"},
			Redirect: RedirectConfig{URL: "/new", Code: 200},
		}},
	})), "redirect.code")
	for _, code := range []int{301, 302, 303, 307, 308} {
		if err := validate(baseCfg(Listener{
			Name: "l1", Bind: ":80", Protocol: "http",
			Routes: []RouteConfig{{
				Match:    RouteMatch{PathPrefix: "/old"},
				Redirect: RedirectConfig{URL: "/new", Code: code},
			}},
		})); err != nil {
			t.Fatalf("valid redirect code %d rejected: %v", code, err)
		}
	}

	// 10. validateBindAddress rejects malformed hosts / unbracketed IPv6
	for _, bad := range []string{":::80", "bad host:80", "999.0.0.1:80", "10.0.0.1/24:80"} {
		if err := validateBindAddress(bad); err == nil {
			t.Errorf("validateBindAddress(%q) should fail", bad)
		}
	}
	for _, good := range []string{":80", "0.0.0.0:443", "[::]:443", "[::1]:8080", "localhost:8080", "[::]:17000-17100"} {
		if err := validateBindAddress(good); err != nil {
			t.Errorf("validateBindAddress(%q) unexpected error: %v", good, err)
		}
	}

	// 11. Normalized bind-group collision (:443 vs 0.0.0.0:443 vs [::]:443)
	wantErr(t, validateBindGroups([]Listener{
		{Name: "a", Bind: ":443", Protocol: "http", DefaultServer: true},
		{Name: "b", Bind: "0.0.0.0:443", Protocol: "https", DefaultServer: true},
	}), "different protocols")
	wantErr(t, validateBindGroups([]Listener{
		{Name: "a", Bind: ":443", Protocol: "https", ServerNames: []string{"a.example.com"}},
		{Name: "b", Bind: "[::]:443", Protocol: "https", ServerNames: []string{"b.example.com"}},
	}), "bind equivalent addresses")
}

func TestCheckIncludeKeys_MergeBypassBlocked(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	mainPath := writeStrictFile(t, dir, "nvelox.yaml", "version: '2'\ninclude: \"conf.d/*.yaml\"\n")

	// Attempt to sneak `server:` or `admin:` into an included file via a YAML merge key.
	for name, mergeLine := range map[string]string{
		"mapping merge":  "<<: { server: { workers: 2 } }",
		"sequence merge": "<<: [ { admin: { enabled: true } } ]",
	} {
		t.Run(name, func(t *testing.T) {
			mergeBypass := "listeners:\n" +
				"  - name: web\n" +
				"    bind: \"127.0.0.1:18080\"\n" +
				"    protocol: http\n" +
				"    backend: be\n" +
				mergeLine + "\n" +
				"backends:\n" +
				"  - name: be\n" +
				"    servers:\n" +
				"      - \"127.0.0.1:19090\"\n"
			writeStrictFile(t, dir, filepath.Join("conf.d", "sneak.yaml"), mergeBypass)
			_, err := Load(mainPath)
			wantErr(t, err, "is read from the main config file only")
		})
	}
}

func TestStartupWarnings_BackendTLSInsecure(t *testing.T) {
	cfg := &Config{
		Backends: []Backend{
			{Name: "b1", BackendTLS: BackendTLSConfig{Enabled: true, Insecure: true}},
			{Name: "b2", BackendTLS: BackendTLSConfig{Enabled: false, Insecure: true}},
			{Name: "b3", BackendTLS: BackendTLSConfig{Enabled: true, Insecure: false}},
		},
	}
	warnings := strings.Join(StartupWarnings(cfg), "\n")
	if !strings.Contains(warnings, "backend b1") || !strings.Contains(warnings, "backend_tls.insecure") {
		t.Fatalf("expected backend_tls.insecure warning for b1, got %q", warnings)
	}
	if strings.Contains(warnings, "backend b2") || strings.Contains(warnings, "backend b3") {
		t.Fatalf("unexpected warning for b2/b3: %q", warnings)
	}
}
