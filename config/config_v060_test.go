package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBackend_RawBackendMatchesBackendFields(t *testing.T) {
	want := fieldsOf(reflect.TypeOf(Backend{}))
	got := fieldsOf(reflect.TypeOf(rawBackend{}))
	if len(got) != len(want) {
		t.Fatalf("rawBackend has %d YAML fields, Backend has %d (want=%v, got=%v)", len(got), len(want), want, got)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("rawBackend is missing YAML field %q from Backend", k)
		}
	}
}

func TestV060_M1_ServersUnmarshalAndResolvedServers(t *testing.T) {
	cfg, err := loadYAML(t, `version: "2"
listeners:
  - name: web
    bind: ":8080"
    protocol: http
    backend: app
backends:
  - name: app
    balance: weighted
    slow_start: "30s"
    servers:
      - "10.0.0.1:8080"
      - address: "10.0.0.2:8080"
        weight: 5
      - address: "10.0.0.3:8080"
      - address: "10.0.0.4:8080"
        weight: 2
        backup: true
`)
	if err != nil {
		t.Fatalf("valid weighted/backup config failed: %v", err)
	}
	be := cfg.Backends[0]
	wantAddrs := []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.3:8080", "10.0.0.4:8080"}
	if !reflect.DeepEqual(be.Servers, wantAddrs) {
		t.Errorf("Servers = %v, want %v", be.Servers, wantAddrs)
	}
	wantEntries := []ServerEntry{
		{Address: "10.0.0.1:8080", Weight: 1, Backup: false},
		{Address: "10.0.0.2:8080", Weight: 5, Backup: false},
		{Address: "10.0.0.3:8080", Weight: 1, Backup: false},
		{Address: "10.0.0.4:8080", Weight: 2, Backup: true},
	}
	if !reflect.DeepEqual(be.ServerEntries, wantEntries) {
		t.Errorf("ServerEntries = %+v, want %+v", be.ServerEntries, wantEntries)
	}
	gotResolved := be.ResolvedServers()
	if !reflect.DeepEqual(gotResolved, wantEntries) {
		t.Errorf("ResolvedServers() = %+v, want %+v", gotResolved, wantEntries)
	}
	// Mutating ResolvedServers return slice must not mutate Backend.ServerEntries.
	gotResolved[0].Weight = 999
	if be.ServerEntries[0].Weight != 1 {
		t.Errorf("ResolvedServers() did not return a defensive copy")
	}
	if d := be.ResolveSlowStart(); d != 30*time.Second {
		t.Errorf("ResolveSlowStart() = %v, want 30s", d)
	}

	// Go struct literal with only Servers set (legacy callers) resolves cleanly.
	legacy := Backend{Name: "legacy", Servers: []string{"10.0.0.1:80", "10.0.0.2:80"}}
	wantLegacy := []ServerEntry{
		{Address: "10.0.0.1:80", Weight: 1},
		{Address: "10.0.0.2:80", Weight: 1},
	}
	if got := legacy.ResolvedServers(); !reflect.DeepEqual(got, wantLegacy) {
		t.Errorf("legacy ResolvedServers() = %+v, want %+v", got, wantLegacy)
	}
	if (Backend{}).ResolvedServers() != nil {
		t.Errorf("empty backend ResolvedServers() should be nil")
	}
	if (Backend{SlowStart: "bogus"}).ResolveSlowStart() != 0 {
		t.Errorf("invalid SlowStart should resolve to 0")
	}
	if (Backend{SlowStart: "-5s"}).ResolveSlowStart() != 0 {
		t.Errorf("negative SlowStart should resolve to 0")
	}
}

func TestV060_M1_ServersYAMLAnchorsAndMerges(t *testing.T) {
	cfg, err := loadYAML(t, `version: "2"
listeners:
  - name: web
    bind: ":8080"
    protocol: http
    backend: app
backends:
  - name: app
    balance: weighted
    servers:
      - &srv
        address: "10.0.0.1:8080"
        weight: 4
      - <<: *srv
        address: "10.0.0.2:8080"
        backup: true
`)
	if err != nil {
		t.Fatalf("anchored server entries failed: %v", err)
	}
	want := []ServerEntry{
		{Address: "10.0.0.1:8080", Weight: 4, Backup: false},
		{Address: "10.0.0.2:8080", Weight: 4, Backup: true},
	}
	if got := cfg.Backends[0].ResolvedServers(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestV060_M1_ServersValidationAndStrictKeys(t *testing.T) {
	// Unknown key inside servers mapping must report line/col + typo hint.
	_, err := loadYAML(t, `version: "2"
listeners:
  - name: web
    bind: ":8080"
    protocol: http
    backend: app
backends:
  - name: app
    servers:
      - address: "10.0.0.1:8080"
        wieght: 5
`)
	wantErr(t, err, "nvelox.yaml:11:9:", `unknown setting "wieght"`, "in backends[0].servers[0]", `did you mean "weight"?`)

	// Misplaced "weight" at backend level hints where it belongs.
	_, err = loadYAML(t, `version: "2"
backends:
  - name: app
    weight: 5
    servers:
      - "10.0.0.1:8080"
`)
	wantErr(t, err, `unknown setting "weight"`, "in backends[0]", `backends[].servers[]`)

	// Explicit weight: 0, negative, > 1000, all-backup, empty address, invalid node.
	badCases := []struct {
		name string
		yaml string
		want []string
	}{
		{
			name: "explicit weight 0",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - address: '10.0.0.1:80'\n        weight: 0\n",
			want: []string{"invalid weight 0", "1 to 1000"},
		},
		{
			name: "negative weight",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - address: '10.0.0.1:80'\n        weight: -3\n",
			want: []string{"invalid weight -3"},
		},
		{
			name: "weight above 1000",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - address: '10.0.0.1:80'\n        weight: 1001\n",
			want: []string{"invalid weight 1001"},
		},
		{
			name: "all backup servers",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - address: '10.0.0.1:80'\n        backup: true\n      - address: '10.0.0.2:80'\n        backup: true\n",
			want: []string{"at least one primary (non-backup) server"},
		},
		{
			name: "empty address in mapping",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - weight: 2\n",
			want: []string{"empty server address"},
		},
		{
			name: "sequence element inside servers",
			yaml: "version: '2'\nbackends:\n  - name: b\n    servers:\n      - [1, 2]\n",
			want: []string{"server entry must be an address string or mapping"},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.yaml)
			wantErr(t, err, tc.want...)
		})
	}

	// Boundary weights 1 and 1000 pass.
	if _, err := loadYAML(t, "version: '2'\nbackends:\n  - name: b\n    servers:\n      - {address: '10.0.0.1:80', weight: 1}\n      - {address: '10.0.0.2:80', weight: 1000}\n"); err != nil {
		t.Fatalf("boundary weights 1 and 1000 should pass: %v", err)
	}
}

func TestV060_M1_BalanceHashKeyAndSlowStart(t *testing.T) {
	// All 6 balance algorithms + empty default accepted.
	for _, alg := range []string{"", "roundrobin", "weighted", "leastconn", "random", "p2c", "consistent_hash"} {
		cfg := &Config{
			Version:  "2",
			Backends: []Backend{{Name: "b", Balance: alg, Servers: []string{"10.0.0.1:80"}}},
		}
		if err := validate(cfg); err != nil {
			t.Errorf("balance %q should be valid, got: %v", alg, err)
		}
	}
	// Unknown balance rejected.
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "b", Balance: "maglev", Servers: []string{"10.0.0.1:80"}}},
	}), "invalid balance algorithm")

	// hash_key refused unless balance == consistent_hash.
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "b", Balance: "roundrobin", HashKey: "client_ip", Servers: []string{"10.0.0.1:80"}}},
	}), "hash_key requires balance: consistent_hash")

	// Valid hash_key formats on HTTP listener.
	for _, hk := range []string{"", "client_ip", "uri", "path", "header:X-Tenant", "cookie:sid", "query:shard"} {
		cfg := &Config{
			Version:   "2",
			Backends:  []Backend{{Name: "b", Balance: "consistent_hash", HashKey: hk, Servers: []string{"10.0.0.1:80"}}},
			Listeners: []Listener{{Name: "web", Bind: ":80", Protocol: "http", Backend: "b"}},
		}
		if err := validate(cfg); err != nil {
			t.Errorf("hash_key %q on http should be valid, got: %v", hk, err)
		}
	}

	// Invalid hash_key formats.
	for _, hk := range []string{"ip", "header:", "header:  ", "cookie:", "query:", "body:foo"} {
		cfg := &Config{
			Version:  "2",
			Backends: []Backend{{Name: "b", Balance: "consistent_hash", HashKey: hk, Servers: []string{"10.0.0.1:80"}}},
		}
		wantErr(t, validate(cfg), "hash_key")
	}

	// HTTP-only hash_keys refused on tcp and udp, allowed for client_ip / empty.
	for _, proto := range []string{"tcp", "udp"} {
		for _, hk := range []string{"uri", "path", "header:X-User", "cookie:sid", "query:k"} {
			cfg := &Config{
				Version:   "2",
				Backends:  []Backend{{Name: "b", Balance: "consistent_hash", HashKey: hk, Servers: []string{"10.0.0.1:80"}}},
				Listeners: []Listener{{Name: "l4", Bind: ":9000", Protocol: proto, Backend: "b"}},
			}
			wantErr(t, validate(cfg), "hash_key", "requires HTTP requests")
		}
		for _, hk := range []string{"", "client_ip"} {
			cfg := &Config{
				Version:   "2",
				Backends:  []Backend{{Name: "b", Balance: "consistent_hash", HashKey: hk, Servers: []string{"10.0.0.1:80"}}},
				Listeners: []Listener{{Name: "l4", Bind: ":9000", Protocol: proto, Backend: "b"}},
			}
			if err := validate(cfg); err != nil {
				t.Errorf("%s with hash_key %q should pass: %v", proto, hk, err)
			}
		}
	}

	// slow_start validation.
	for _, bad := range []string{"0s", "-10s", "soon"} {
		cfg := &Config{
			Version:  "2",
			Backends: []Backend{{Name: "b", SlowStart: bad, Servers: []string{"10.0.0.1:80"}}},
		}
		wantErr(t, validate(cfg), "slow_start")
	}
	if err := validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "b", SlowStart: "45s", Servers: []string{"10.0.0.1:80"}}},
	}); err != nil {
		t.Fatalf("valid slow_start failed: %v", err)
	}
}

func TestV060_M2_SNIRoutesAndTCPBackendTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePEMPair(t, dir, "srv")
	ca, _ := writePEMPair(t, dir, "ca")

	// Valid SNI passthrough without default backend, with timeouts.read_header.
	cfg, err := loadYAML(t, `version: "2"
listeners:
  - name: sni_mux
    bind: ":443"
    protocol: tcp
    timeouts:
      connect: 5s
      read_header: 5s
      idle: 5m
    sni_routes:
      - server_name: "app.example.com"
        backend: app
      - server_name: "*.api.example.com."
        backend: api
backends:
  - name: app
    servers: ["10.0.0.1:443"]
  - name: api
    servers: ["10.0.0.2:443"]
`)
	if err != nil {
		t.Fatalf("valid sni_routes failed: %v", err)
	}
	if len(cfg.Listeners[0].SNIRoutes) != 2 || cfg.Listeners[0].Backend != "" {
		t.Fatalf("unexpected sni_routes listener: %+v", cfg.Listeners[0])
	}

	// Valid SNI passthrough WITH default fallback backend.
	if err := validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "app", Servers: []string{"10.0.0.1:443"}}, {Name: "fallback", Servers: []string{"10.0.0.2:443"}}},
		Listeners: []Listener{{
			Name: "sni", Bind: ":443", Protocol: "tcp", Backend: "fallback",
			SNIRoutes: []SNIRoute{{ServerName: "app.example.com", Backend: "app"}},
		}},
	}); err != nil {
		t.Fatalf("sni_routes with fallback backend failed: %v", err)
	}

	// sni_routes rejected on udp, http, https.
	for _, proto := range []string{"udp", "http", "https"} {
		l := Listener{
			Name: "bad", Bind: ":443", Protocol: proto, Backend: "be",
			SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: "be"}},
		}
		if proto == "https" {
			l.TLS = TLSConfig{Cert: cert, Key: key}
		}
		wantErr(t, validate(baseCfg(l)), "sni_routes is only supported on tcp")
	}

	// sni_routes mutually exclusive with tls.cert / tls.key on tcp.
	wantErr(t, validate(baseCfg(Listener{
		Name: "mix", Bind: ":443", Protocol: "tcp",
		TLS:       TLSConfig{Cert: cert, Key: key},
		SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: "be"}},
	})), "sni_routes", "cannot be combined with tls.cert/tls.key")

	// Invalid server_name patterns.
	for _, bad := range []string{"", ".", ".example.com", "a..b.com", "example.com..", "*.", "*..com", "foo.*.com", "*.*.com", "a.com:443"} {
		wantErr(t, validate(baseCfg(Listener{
			Name: "sni", Bind: ":443", Protocol: "tcp",
			SNIRoutes: []SNIRoute{{ServerName: bad, Backend: "be"}},
		})), "sni_routes[0].server_name")
	}

	// Duplicate server_name after lowercase + trailing-dot normalization.
	wantErr(t, validate(baseCfg(Listener{
		Name: "sni", Bind: ":443", Protocol: "tcp",
		SNIRoutes: []SNIRoute{
			{ServerName: "API.Example.com", Backend: "be"},
			{ServerName: "api.example.com.", Backend: "be"},
		},
	})), "duplicate sni_routes server_name")

	// Unknown / empty backend in sni_routes.
	wantErr(t, validate(baseCfg(Listener{
		Name: "sni", Bind: ":443", Protocol: "tcp",
		SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: ""}},
	})), "must have a backend")
	wantErr(t, validate(baseCfg(Listener{
		Name: "sni", Bind: ":443", Protocol: "tcp",
		SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: "missing"}},
	})), "unknown backend: missing")

	// timeouts.read and timeouts.write still refused on tcp even with sni_routes.
	wantErr(t, validate(baseCfg(Listener{
		Name: "sni", Bind: ":443", Protocol: "tcp",
		Timeouts:  TimeoutConfig{Read: "5s"},
		SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: "be"}},
	})), "timeouts.read")

	// sni_routes backend with HTTP-only hash_key or protocol refused.
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "be", Balance: "consistent_hash", HashKey: "uri", Servers: []string{"10.0.0.1:443"}}},
		Listeners: []Listener{{
			Name: "sni", Bind: ":443", Protocol: "tcp",
			SNIRoutes: []SNIRoute{{ServerName: "a.example.com", Backend: "be"}},
		}},
	}), "hash_key", "requires HTTP requests")

	// TCP backend_tls with explicit server_name works on plaintext tcp listener.
	if err := validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name:       "tlsbe",
			Servers:    []string{"10.0.0.1:443"},
			BackendTLS: BackendTLSConfig{Enabled: true, CACert: ca, ServerName: "up.internal"},
		}},
		Listeners: []Listener{{Name: "l4", Bind: ":9443", Protocol: "tcp", Backend: "tlsbe"}},
	}); err != nil {
		t.Fatalf("tcp listener with backend_tls failed: %v", err)
	}

	// backend_tls.server_name: "$sni" allowed on TLS-terminating tcp listener.
	if err := validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name:       "tlsbe",
			Servers:    []string{"10.0.0.1:443"},
			BackendTLS: BackendTLSConfig{Enabled: true, CACert: ca, ServerName: "$sni"},
		}},
		Listeners: []Listener{{
			Name: "l4tls", Bind: ":9443", Protocol: "tcp", Backend: "tlsbe",
			TLS: TLSConfig{Cert: cert, Key: key},
		}},
	}); err != nil {
		t.Fatalf("TLS-terminating tcp listener with backend_tls.server_name=$sni failed: %v", err)
	}

	// backend_tls.server_name: "$sni" refused on non-TLS tcp, http, and https listeners.
	wantErr(t, validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name:       "tlsbe",
			Servers:    []string{"10.0.0.1:443"},
			BackendTLS: BackendTLSConfig{Enabled: true, ServerName: "$sni"},
		}},
		Listeners: []Listener{{Name: "l4plain", Bind: ":9443", Protocol: "tcp", Backend: "tlsbe"}},
	}), "$sni", "TLS-terminating tcp listener")

	wantErr(t, validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name:       "tlsbe",
			Servers:    []string{"10.0.0.1:443"},
			BackendTLS: BackendTLSConfig{Enabled: true, ServerName: "$sni"},
		}},
		Listeners: []Listener{{Name: "web", Bind: ":80", Protocol: "http", Backend: "tlsbe"}},
	}), "$sni", "TLS-terminating tcp listeners")

	wantErr(t, validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name:       "tlsbe",
			Servers:    []string{"10.0.0.1:443"},
			BackendTLS: BackendTLSConfig{Enabled: true, ServerName: "$sni"},
		}},
		Listeners: []Listener{{
			Name: "web", Bind: ":443", Protocol: "https",
			TLS:    TLSConfig{Cert: cert, Key: key},
			Routes: []RouteConfig{{Match: RouteMatch{PathPrefix: "/"}, Backend: "tlsbe"}},
		}},
	}), "$sni", "TLS-terminating tcp listeners")
}

func TestV060_M3_CompressionAndCache(t *testing.T) {
	// Full valid compression + cache config via YAML.
	cfg, err := loadYAML(t, `version: "2"
listeners:
  - name: web
    bind: ":8080"
    protocol: http
    backend: be
    compression:
      enabled: true
      algorithms: ["zstd", "br", "gzip"]
      level: 6
      static_precompressed: true
      min_length: 256
    cache:
      enabled: true
      max_size: "128MB"
      max_entry_size: "4MB"
      default_ttl: "10m"
      max_ttl: "12h"
      respect_origin_headers: false
      methods: ["GET", "HEAD"]
      lock: true
      lock_timeout: "3s"
      stale_while_revalidate: "30s"
      stale_if_error: "5m"
      status_header: true
      dir: "/var/cache/nvelox"
      max_disk_size: "2GB"
backends:
  - name: be
    servers: ["127.0.0.1:9000"]
`)
	if err != nil {
		t.Fatalf("valid compression+cache config failed: %v", err)
	}
	comp := cfg.Listeners[0].Compression
	if want := []string{"zstd", "br", "gzip"}; !reflect.DeepEqual(comp.ResolvedAlgorithms(), want) {
		t.Errorf("ResolvedAlgorithms = %v, want %v", comp.ResolvedAlgorithms(), want)
	}
	if !comp.StaticPrecompressed || comp.Level != 6 {
		t.Errorf("unexpected compression config: %+v", comp)
	}
	// Empty algorithms defaults to ["gzip"].
	if got := (CompressionConfig{}).ResolvedAlgorithms(); !reflect.DeepEqual(got, []string{"gzip"}) {
		t.Errorf("default ResolvedAlgorithms = %v, want [gzip]", got)
	}

	c := cfg.Listeners[0].Cache
	if c.RespectsOriginHeaders() {
		t.Error("RespectsOriginHeaders should be false when explicitly set to false")
	}
	if c.ResolveMaxSize() != 128<<20 || c.ResolveMaxEntrySize() != 4<<20 || c.ResolveMaxDiskSize() != 2<<30 {
		t.Errorf("unexpected resolved cache sizes: max=%d entry=%d disk=%d", c.ResolveMaxSize(), c.ResolveMaxEntrySize(), c.ResolveMaxDiskSize())
	}
	if c.ResolveDefaultTTL() != 10*time.Minute || c.ResolveMaxTTL() != 12*time.Hour ||
		c.ResolveLockTimeout() != 3*time.Second || c.ResolveStaleWhileRevalidate() != 30*time.Second ||
		c.ResolveStaleIfError() != 5*time.Minute {
		t.Errorf("unexpected resolved cache durations: %+v", c)
	}
	// Default cache helpers.
	def := CacheConfig{}
	if !def.RespectsOriginHeaders() || def.ResolveMaxSize() != DefaultCacheMaxSize ||
		def.ResolveMaxEntrySize() != DefaultCacheMaxEntrySize || def.ResolveDefaultTTL() != DefaultCacheDefaultTTL ||
		def.ResolveMaxTTL() != DefaultCacheMaxTTL || def.ResolveLockTimeout() != DefaultCacheLockTimeout ||
		def.ResolveStaleWhileRevalidate() != 0 || def.ResolveStaleIfError() != 0 ||
		def.ResolveMaxDiskSize() != DefaultCacheMaxDiskSize {
		t.Errorf("unexpected default cache helpers for empty CacheConfig")
	}

	// Compression errors.
	compBad := []struct {
		name string
		c    CompressionConfig
		want string
	}{
		{"unknown algorithm", CompressionConfig{Algorithms: []string{"deflate"}}, "unknown algorithm"},
		{"duplicate algorithm", CompressionConfig{Algorithms: []string{"gzip", "GZIP"}}, "duplicate algorithm"},
		{"negative level", CompressionConfig{Level: -1}, "outside 0 to 11"},
		{"level above 11", CompressionConfig{Level: 12}, "outside 0 to 11"},
		{"negative min_length", CompressionConfig{MinLength: -1}, "min_length"},
	}
	for _, tc := range compBad {
		t.Run("compression/"+tc.name, func(t *testing.T) {
			wantErr(t, validate(baseCfg(Listener{Name: "web", Bind: ":80", Protocol: "http", Backend: "be", Compression: tc.c})), "compression", tc.want)
		})
	}

	// Cache errors.
	cacheBad := []struct {
		name string
		c    CacheConfig
		want string
	}{
		{"zero max_size", CacheConfig{MaxSize: "0"}, "max_size"},
		{"bad max_entry_size", CacheConfig{MaxEntrySize: "lots"}, "max_entry_size"},
		{"zero max_entry_size", CacheConfig{MaxEntrySize: "0MB"}, "max_entry_size"},
		{"zero default_ttl", CacheConfig{DefaultTTL: "0s"}, "default_ttl"},
		{"negative max_ttl", CacheConfig{MaxTTL: "-1h"}, "max_ttl"},
		{"zero lock_timeout", CacheConfig{LockTimeout: "0s"}, "lock_timeout"},
		{"negative swr", CacheConfig{StaleWhileRevalidate: "-1s"}, "stale_while_revalidate"},
		{"negative sie", CacheConfig{StaleIfError: "-1s"}, "stale_if_error"},
		{"relative dir", CacheConfig{Dir: "cache/dir"}, "absolute path"},
		{"dotdot dir", CacheConfig{Dir: "/var/cache/../etc"}, "'..'"},
		{"nul in dir", CacheConfig{Dir: "/var/cache/\x00bad"}, "NUL"},
		{"max_disk_size without dir", CacheConfig{MaxDiskSize: "1GB"}, "max_disk_size requires dir"},
		{"zero max_disk_size", CacheConfig{Dir: "/var/cache/nvelox", MaxDiskSize: "0"}, "max_disk_size"},
	}
	for _, tc := range cacheBad {
		t.Run("cache/"+tc.name, func(t *testing.T) {
			wantErr(t, validate(baseCfg(Listener{Name: "web", Bind: ":80", Protocol: "http", Backend: "be", Cache: tc.c})), "cache", tc.want)
		})
	}

	// Zero stale durations are explicitly allowed.
	if err := validate(baseCfg(Listener{
		Name: "web", Bind: ":80", Protocol: "http", Backend: "be",
		Cache: CacheConfig{Enabled: true, StaleWhileRevalidate: "0s", StaleIfError: "0"},
	})); err != nil {
		t.Fatalf("0s stale durations should be allowed: %v", err)
	}

	// New compression/cache fields on tcp/udp listeners must be refused as HTTP-only.
	wantErr(t, validate(baseCfg(Listener{
		Name: "l", Bind: ":9000", Protocol: "tcp", Backend: "be",
		Compression: CompressionConfig{Algorithms: []string{"zstd"}},
	})), "compression", "only http and https")
	wantErr(t, validate(baseCfg(Listener{
		Name: "l", Bind: ":9000", Protocol: "udp", Backend: "be",
		Cache: CacheConfig{Lock: true},
	})), "cache", "only http and https")
}

func TestV060_M4_H2C_Protocol_GRPC_FastCGI_HTTP3(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePEMPair(t, dir, "srv")

	// 1. Listener H2C.
	if err := validate(baseCfg(Listener{Name: "h", Bind: ":80", Protocol: "http", Backend: "be", H2C: true})); err != nil {
		t.Fatalf("http listener with h2c should pass: %v", err)
	}
	for _, tc := range []Listener{
		{Name: "s", Bind: ":443", Protocol: "https", Backend: "be", H2C: true, TLS: TLSConfig{Cert: cert, Key: key}},
		{Name: "t", Bind: ":9000", Protocol: "tcp", Backend: "be", H2C: true},
		{Name: "d", Bind: ":9001", Protocol: "", Backend: "be", H2C: true},
		{Name: "u", Bind: ":9002", Protocol: "udp", Backend: "be", H2C: true},
	} {
		wantErr(t, validate(baseCfg(tc)), "h2c requires protocol 'http'")
	}

	// 2. Backend.Protocol.
	if got := (Backend{}).ResolvedProtocol(); got != "http1" {
		t.Errorf("empty backend ResolvedProtocol = %q, want http1", got)
	}
	if got := (Backend{Protocol: "grpc"}).ResolvedProtocol(); got != "grpc" {
		t.Errorf("grpc backend ResolvedProtocol = %q, want grpc", got)
	}
	validProtos := []struct {
		proto string
		tls   bool
	}{
		{"", false},
		{"http1", false},
		{"http1", true},
		{"h2", true},
		{"h2c", false},
		{"grpc", false},
		{"grpc", true},
		{"h3", true},
	}
	for _, tc := range validProtos {
		cfg := &Config{
			Version: "2",
			Backends: []Backend{{
				Name: "be", Protocol: tc.proto, Servers: []string{"10.0.0.1:443"},
				BackendTLS: BackendTLSConfig{Enabled: tc.tls},
			}},
			Listeners: []Listener{{Name: "web", Bind: ":80", Protocol: "http", Backend: "be"}},
		}
		if err := validate(cfg); err != nil {
			t.Errorf("protocol=%q tls=%v should pass, got: %v", tc.proto, tc.tls, err)
		}
	}
	// Invalid protocol combinations.
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "be", Protocol: "spdy", Servers: []string{"10.0.0.1:80"}}},
	}), "invalid protocol")
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "be", Protocol: "h2", Servers: []string{"10.0.0.1:443"}}},
	}), `protocol "h2" requires backend_tls.enabled: true`)
	wantErr(t, validate(&Config{
		Version:  "2",
		Backends: []Backend{{Name: "be", Protocol: "h3", Servers: []string{"10.0.0.1:443"}}},
	}), `protocol "h3" requires backend_tls.enabled: true`)
	wantErr(t, validate(&Config{
		Version: "2",
		Backends: []Backend{{
			Name: "be", Protocol: "h2c", Servers: []string{"10.0.0.1:80"},
			BackendTLS: BackendTLSConfig{Enabled: true},
		}},
	}), `protocol "h2c" cannot be combined with backend_tls.enabled: true`)
	// Refused on tcp and udp listeners.
	for _, lproto := range []string{"tcp", "udp"} {
		wantErr(t, validate(&Config{
			Version:   "2",
			Backends:  []Backend{{Name: "be", Protocol: "h2c", Servers: []string{"10.0.0.1:80"}}},
			Listeners: []Listener{{Name: "l4", Bind: ":9000", Protocol: lproto, Backend: "be"}},
		}), "sets protocol", "only http/https listeners")
	}

	// 3. Active health checks: https and grpc + service.
	for _, hc := range []ActiveHealthCheck{
		{Type: "https", Path: "/healthz", Interval: "5s"},
		{Type: "grpc", Interval: "5s"},
		{Type: "grpc", Service: "acme.v1.Orders", Interval: "5s"},
	} {
		cfg := &Config{
			Version: "2",
			Backends: []Backend{{
				Name: "be", Servers: []string{"10.0.0.1:443"},
				HealthCheck: HealthCheckConfig{Active: hc},
			}},
		}
		if err := validate(cfg); err != nil {
			t.Errorf("health check %+v should pass: %v", hc, err)
		}
	}
	for _, typ := range []string{"", "tcp", "http", "https"} {
		cfg := &Config{
			Version: "2",
			Backends: []Backend{{
				Name: "be", Servers: []string{"10.0.0.1:80"},
				HealthCheck: HealthCheckConfig{Active: ActiveHealthCheck{Type: typ, Service: "svc"}},
			}},
		}
		wantErr(t, validate(cfg), "health_check.active.service requires health_check.active.type: grpc")
	}

	// 4. FastCGI keepalive pooling.
	fcgiCfg := func(k int, kt string) *Config {
		return baseCfg(Listener{
			Name: "web", Bind: ":80", Protocol: "http",
			Routes: []RouteConfig{{
				Match: RouteMatch{PathRegex: `\.php$`},
				FastCGI: FastCGIConfig{
					Pass: "127.0.0.1:9000", DocumentRoot: "/var/www/html",
					Keepalive: k, KeepaliveTimeout: kt,
				},
			}},
		})
	}
	if err := validate(fcgiCfg(0, "")); err != nil {
		t.Fatalf("fastcgi keepalive 0 should pass: %v", err)
	}
	if err := validate(fcgiCfg(32, "45s")); err != nil {
		t.Fatalf("fastcgi keepalive 32 + 45s should pass: %v", err)
	}
	if err := validate(fcgiCfg(MaxFastCGIKeepalive, "")); err != nil {
		t.Fatalf("fastcgi max keepalive should pass: %v", err)
	}
	if got := (FastCGIConfig{}).ResolveKeepaliveTimeout(); got != DefaultFastCGIKeepaliveTimeout {
		t.Errorf("default ResolveKeepaliveTimeout = %v, want %v", got, DefaultFastCGIKeepaliveTimeout)
	}
	if got := (FastCGIConfig{KeepaliveTimeout: "90s"}).ResolveKeepaliveTimeout(); got != 90*time.Second {
		t.Errorf("ResolveKeepaliveTimeout = %v, want 90s", got)
	}
	wantErr(t, validate(fcgiCfg(-1, "")), "keepalive -1 is outside 0 to 4096")
	wantErr(t, validate(fcgiCfg(MaxFastCGIKeepalive+1, "")), "is outside 0 to 4096")
	wantErr(t, validate(fcgiCfg(0, "30s")), "keepalive_timeout requires keepalive > 0")
	wantErr(t, validate(fcgiCfg(8, "0s")), "keepalive_timeout", "greater than 0")
	wantErr(t, validate(fcgiCfg(8, "-5s")), "keepalive_timeout", "greater than 0")
	wantErr(t, validate(fcgiCfg(8, "bogus")), "keepalive_timeout")

	// 5. server.http3 ECN / QPACK / 0-RTT.
	cfg, err := loadWithServer(t, `server:
  http3:
    ecn: true
    qpack_max_table_capacity: "4KB"
    qpack_max_blocked_streams: 16
    zero_rtt: true
`)
	if err != nil {
		t.Fatalf("valid server.http3 new fields failed: %v", err)
	}
	lim := cfg.Server.HTTP3.Resolve()
	if !lim.ECN || lim.QPACKMaxTableCapacity != 4096 || lim.QPACKMaxBlockedStreams != 16 || !lim.ZeroRTT {
		t.Errorf("unexpected HTTP3Limits: %+v", lim)
	}
	if cfg.Server.HTTP3.ResolvedQPACKTableCapacity() != 4096 || cfg.Server.HTTP3.ResolvedQPACKBlockedStreams() != 16 {
		t.Errorf("helper methods mismatch")
	}

	// Boundary values: 0 and 64KB, blocked streams 0 and 100.
	if _, err := loadWithServer(t, "server:\n  http3:\n    qpack_max_table_capacity: \"0\"\n    qpack_max_blocked_streams: 0\n"); err != nil {
		t.Fatalf("qpack 0/0 should pass: %v", err)
	}
	if _, err := loadWithServer(t, "server:\n  http3:\n    qpack_max_table_capacity: \"64KB\"\n    qpack_max_blocked_streams: 100\n"); err != nil {
		t.Fatalf("qpack 64KB/100 should pass: %v", err)
	}

	// Invalid HTTP/3 values.
	for _, tc := range []struct {
		yaml string
		want string
	}{
		{"server:\n  http3:\n    qpack_max_table_capacity: \"65KB\"\n", "server.http3.qpack_max_table_capacity"},
		{"server:\n  http3:\n    qpack_max_table_capacity: \"bogus\"\n", "server.http3.qpack_max_table_capacity"},
		{"server:\n  http3:\n    qpack_max_table_capacity: \"4KB\"\n    qpack_max_blocked_streams: -1\n", "server.http3.qpack_max_blocked_streams"},
		{"server:\n  http3:\n    qpack_max_table_capacity: \"4KB\"\n    qpack_max_blocked_streams: 101\n", "server.http3.qpack_max_blocked_streams"},
		{"server:\n  http3:\n    qpack_max_blocked_streams: 10\n", "requires a non-zero server.http3.qpack_max_table_capacity"},
		{"server:\n  http3:\n    qpack_max_table_capacity: \"0\"\n    qpack_max_blocked_streams: 1\n", "requires a non-zero server.http3.qpack_max_table_capacity"},
	} {
		_, err := loadWithServer(t, tc.yaml)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("http3 yaml %q: err=%v, want %q", tc.yaml, err, tc.want)
		}
	}

	// Unchecked config resolves safely.
	badH3 := HTTP3Config{QPACKMaxTableCapacity: "1MB", QPACKMaxBlockedStreams: 50}
	if badH3.ResolvedQPACKTableCapacity() != 0 || badH3.ResolvedQPACKBlockedStreams() != 0 {
		t.Errorf("out-of-range QPACK should resolve to 0/0, got %d/%d", badH3.ResolvedQPACKTableCapacity(), badH3.ResolvedQPACKBlockedStreams())
	}
}
