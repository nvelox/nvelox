![Source license](https://img.shields.io/badge/source-MIT-blue) ![Binary license](https://img.shields.io/badge/binaries%20and%20images-PolyForm%20Internal%20Use%201.0.0-blue)
![Go Version](https://img.shields.io/github/go-mod/go-version/nvelox/nvelox)
![Latest Release](https://img.shields.io/github/v/release/nvelox/nvelox?include_prereleases&label=latest%20release&color=blue)
![Build Status](https://github.com/nvelox/nvelox/actions/workflows/release.yml/badge.svg)

# Nvelox

![logo](image.png)

**High-Performance L4/L7 Load Balancer, Reverse Proxy & Web Server**

Nvelox is a lightweight, high-performance load balancer and reverse proxy written in Go. It handles TCP/UDP (L4) and HTTP/HTTPS (L7) traffic with features comparable to nginx and HAProxy — in a single static binary with simple YAML configuration.

## Why Nvelox?

* **L4 + L7 in one binary** — TCP/UDP proxy, HTTP reverse proxy, static file server, FastCGI (PHP-FPM)
* **ngx engine** — on Linux, HTTP/1.1, HTTP/2, HTTP/3, TCP and UDP traffic run on the ngx engine, one epoll loop per core, with a zero-allocation HTTP parser and nvelox's own QUIC transport ([benchmark](docs/PERFORMANCE.md))
* **Massive Scale** — Bind 10,000+ ports with a single config line (port ranges)
* **HTTP/1.1 + HTTP/2 + HTTP/3** — Full protocol support including QUIC
* **nginx-compatible features** — try_files, expires, FastCGI, regex routes, URL rewrite
* **Simple YAML config** — No complex directive syntax

## Performance

nvelox 2.0.0-rc.3 against nginx 1.31.8, HAProxy 3.4.7, Envoy 1.40.2, Traefik 3.7.18, Caddy 2.11.9 and nvelox 1.3.0, each as a reverse proxy on the same 4 CPU cores (2026-11-18):

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.3/charts/lead-dark.svg"><img alt="nvelox and the fastest other proxy, per test" src="bench/results/v2.0.0-rc.3/charts/lead.svg"></picture>

- **Against nginx:** faster in all 11 tests (nvelox / nginx: 1.05x to 1.85x) and in 130 of the 132 rounds; 5% to 46% less CPU per request.
- **Against every proxy:** the most requests per second in all 11 tests, and the least CPU per request in all 11 tests.
- **Memory:** 4 MiB idle and at most 64 MiB under load.
- **Large files:** 1 GiB downloads at 5.70 GB/s and uploads at 3.53 GB/s; a client that reads slowly makes nvelox hold 6 MiB, not the file.

Every table and chart, latency, CPU and memory of each proxy, the setup and how to run it yourself: [docs/PERFORMANCE.md](docs/PERFORMANCE.md). The scripts and the raw results: [bench/](bench/).

## Features

### Core Proxy
- **L4 TCP/UDP Proxy** — TCP relay (on the event loops on Linux) with standard half-close semantics (back-pressured; when either side closes first, everything already read is delivered before the FIN is passed on), **L4 SNI passthrough** (`sni_routes` routes encrypted TLS connections by ClientHello SNI without terminating TLS, exact names before leftmost wildcards, optional fallback `backend`), **upstream L4 TLS** (`backend_tls` on `tcp` listeners, with `server_name: "$sni"` on TLS-terminating TCP listeners), and UDP on the event loops on Linux (one socket per loop on a port, datagrams read and replies sent in batches) with bounded sessions (at most 16,384, and 512 per client IP; a session its backend never answers ends after 10 s)
- **L7 HTTP Reverse Proxy** — HTTP/1.1, HTTP/2 and HTTP/3 run on the event loops on Linux (strict zero-allocation parser, per-loop keep-alive pools to HTTP/1.1 backends, event-loop fast-path response cache HITs across H1/H2/H3, one write per loop pass for all of a connection's HTTP/2 streams); cache misses, compression, WebSocket, static files, FastCGI and non-HTTP/1.1 upstream protocols (`h2`, `h2c`, `grpc`, `h3`) run through Go's `net/http`. Both paths apply the same routing, access rules, headers and access-log format
- **HTTP/1.1 + HTTP/2 + h2c + gRPC + Upstream H2/H3** — automatic HTTP/2 via ALPN on HTTPS listeners, opt-in prior-knowledge cleartext HTTP/2 (`h2c: true`) on HTTP listeners, and configurable upstream `backends[].protocol`: `http1` (default), `h2` (HTTP/2 over TLS), `h2c` (cleartext HTTP/2), `grpc` (gRPC over HTTP/2 with or without TLS) and `h3` (HTTP/3 over QUIC and TLS)
- **HTTP/3 (QUIC)** — on Linux served by the event loops on nvelox's own QUIC transport (CUBIC with pacing, optional ECN, dynamic QPACK header table, path MTU discovery, clients that change address or network, Retry under load); via quic-go on other platforms. Alt-Svc header advertisement. 0-RTT is off by default; `server.http3.zero_rtt: true` opts in to early data for idempotent methods (`GET`, `HEAD`, `OPTIONS`) and answers non-idempotent early requests with `425 Too Early`. A request header section above `server.http3.max_header_size` (64 KiB default) is answered 431 (HTTP/1.1 and HTTP/2 keep their 1 MiB limit), and one that is not complete within the header timeout is answered 408
- **WebSocket Proxying** — transparent upgrade detection and bidirectional relay
- **Port Ranges** — bind `:10000-20000` with 1:1 port mapping for gaming/VoIP

### Load Balancing
- **Round Robin & Weighted Round Robin** — `roundrobin` and Nginx-style Smooth Weighted Round-Robin (`weighted`, per-server `weight: 1..1000`)
- **Least Connections & P2C** — accurate per-connection tracking (`leastconn`, weighted-aware) and Power of Two Random Choices (`p2c`)
- **Consistent Hashing (Maglev)** — `consistent_hash` using Maglev lookup tables (`M=65537`), keyed by `client_ip`, `uri`, `path`, `header:<name>`, `cookie:<name>` or `query:<param>`
- **Backup Servers & Slow Start** — mark failover-only servers with `backup: true` (used only when all primaries are down) and ramp recovered servers gradually with `slow_start`
- **Random** — random server selection
- **Sticky Sessions** — cookie, header, or IP-hash based session persistence
- **Connection Draining** — mark servers as draining (no new connections, existing continue)
- **Max Connections** — per-backend concurrency limit: 503 on HTTP when full, new TCP connections / UDP sessions refused

### Routing (L7)
- **Multi-server-per-port** — multiple HTTPS sites share one bind address (nginx-style); each picks its own TLS cert via SNI and dispatches by Host header. `server_names` + `default_server` control matching, leftmost wildcards (`*.foo.com`) supported.
- **Host-based routing** — route by `Host` header (first-match-wins)
- **Path prefix routing** — route by URL path prefix
- **Regex routing** — regex path matching with capture groups
- **URL Rewriting** — `$1`-style substitution from regex captures
- **Redirect Rules** — 301/302 with variable substitution (`${host}`, `${path}`, `${uri}`, `${scheme}`, `${query}`, `${port}`)

### Static Files & PHP
- **Static File Serving** — serve from document root with directory index support, optional directory listings (`autoindex`), and pre-compressed `.zst` / `.br` / `.gz` sidecar files (`compression.static_precompressed`)
- **try_files** — nginx-style `$uri`, `$uri/`, `/fallback$is_args$args`
- **expires** — `1y`, `30d`, `1h`, `-1` (no-cache), sets Cache-Control/Expires headers
- **FastCGI (PHP-FPM)** — forward to PHP-FPM via TCP or Unix socket with `split_path_info`, custom params, and persistent connection pooling (`keepalive`, `keepalive_timeout`)

### Security
- **TLS Termination** — on any TCP or HTTPS listener
- **Client Certificate Auth (mTLS)** — `client_auth: require` / `request` with `client_ca` verification on TLS-terminating TCP, HTTPS and HTTP/3 listeners; per site (by SNI) when sites share a port
- **ACLs** — match by source IP/CIDR, HTTP method, path, headers; allow/deny actions (TCP/UDP listeners: source IP only)
- **IP Allowlist/Denylist** — CIDR-based per-listener filtering on HTTP, TCP and UDP listeners (behind a trusted PROXY v2 relay, on the client it names)
- **Signed PROXY v2 headers** — relays and receivers share a key so a forged header (a spoofed UDP source) cannot name a client; each header is bound to both ends of its connection or datagram and numbered, so a copy of a datagram, or a header sent from or to another address, is dropped (`accept_proxy_replay_window: required` takes numbered headers only; no address translation between a relay and nvelox), across a restart of nvelox too with `server.state_dir`; keys rotate on reload
- **Interface-bound relay trust** — for UDP relays that cannot sign: trust their PROXY headers only on datagrams that arrived on chosen network interfaces (`accept_proxy_interfaces`, Linux)
- **Per-IP Rate Limiting** — token bucket per client IP with LRU cleanup
- **Per-Listener Rate Limiting** — global connection rate limit
- **Request Body Size Limit** — reject oversized request bodies
- **SSL to Backend** — TLS when connecting to upstream servers from HTTP, HTTPS and TCP listeners (mTLS supported; `server_name` sets the name sent and checked on the certificate, with `$sni` forwarding the client's SNI on TLS-terminating TCP listeners); a broken `backend_tls` config fails startup / the reload, never falls back to plaintext

### Resilience
- **Active Health Checks** — TCP connect, HTTP GET, HTTPS GET, or standard gRPC health check (`grpc`, with optional `service`) at a configurable interval/timeout
- **Passive Health Checks** — mark down after N consecutive failures
- **Retries / Failover** — retry on connect failure, 502, 503; skip failed servers
- **Circuit Breaker** — closed/open/half-open state machine per backend
- **Configurable Timeouts** — per listener: `read_header`, `idle`, and `read` / `write`, which limit how long a client may stall, not how long a transfer may take (a quiet event stream, or a long upload or download that keeps moving, is never cut); applied per request after Host-based routing, so sites sharing a bind port can differ. Per backend: `connect`, `response_header` (time to start answering, else 504) and `read` (longest silence once answering); per `fastcgi` route: `connect` and `response_header`, as on a backend
- **Graceful Shutdown** — on `SIGINT` or `SIGTERM` nvelox accepts nothing new and answers the HTTP requests in flight (HTTP/1.1, HTTP/2 and HTTP/3) before it exits; `server.shutdown_timeout` sets how long it waits for them (default 10 s)

### Response Processing
- **Header Manipulation** — add/set/remove on request and response (per-listener and per-route)
- **X-Forwarded-For/X-Real-IP** — automatic proxy header injection
- **Zstd, Brotli & Gzip Compression** — configurable `algorithms` preference order (`zstd`, `br`, `gzip`), compression `level` (0–11), `static_precompressed` sidecars (`.zst`/`.br`/`.gz`), content types, and minimum size
- **Response Caching (RFC 9111)** — 64-shard memory cache with event-loop fast-path HITs (HTTP/1.1, HTTP/2 and HTTP/3), origin `Cache-Control`/`Expires` support (`respect_origin_headers`, `max_entry_size`, `max_ttl`), singleflight stampede `lock`, `stale_while_revalidate`, `stale_if_error`, `X-Cache-Status` (`status_header`), optional disk tier (`dir`, `max_disk_size`), and hot SIGHUP survival
- **Request/Response Buffering** — sync.Pool-based buffer pool for reverse proxy
- **Custom Error Pages** — styled HTML error pages (403, 404, 429, 502, 503, etc.)

### Observability & Management
- **Per-Request Access Logging** — method, path, status, bytes, latency, backend in CLF format
- **Prometheus Metrics** — `/metrics` endpoint with counters, gauges, histograms
- **Admin REST API** — runtime stats, backend inspection (`balance`, `server_details`), drain/enable/disable servers, dynamic IP denylist, and cache purge (`POST /api/v1/cache/purge`)
- **Hot Reload** — SIGHUP reloads the whole config without dropping in-flight connections: backends (with sticky / CB / LeastConn state preserved, and balancers reconciled on algorithm/weight changes), hot response caches (preserved when cache settings are unchanged), per-listener routes / ACL / headers / error pages, TLS certs (Let's Encrypt rotation), and bind addresses (added or removed with 10s graceful drain). Pre-flight port-availability check ensures all-or-nothing apply. Open WebSocket tunnels are checked against the new rules: a tunnel the new config would refuse (IP lists, ACL, route, backend server) is closed, the others keep running.

### Extensibility
- **PROXY Protocol v2** — pass client IP to TCP, UDP and HTTP backends in HAProxy format (`send_proxy_v2`; for HTTP, every backend connection serves one client connection); accept it from trusted relays (`accept_proxy_from`) on TCP, UDP, HTTP and HTTPS listeners (HTTP/1.1, HTTP/2 and HTTP/3); a listed relay must send it, and is never taken for the client of what it relays
- **DNS Service Discovery** — periodic hostname resolution with auto-update
- **Modular Config** — split configs via `include` glob patterns
- **Config Validation** — comprehensive validation at load time. A key that no setting reads is refused with the file, the line and the nearest real key (`nvelox.yaml:42:5: unknown setting "ip_denylst" in listeners[0] (did you mean "ip_denylist"?)`), in the main file and in every included one, so a misspelled setting cannot start and quietly do nothing. Keys that are parsed but not implemented (`tracing`, and on a listener `zero_copy`, `grpc`, `root`, `tls.auto_cert`, `tls.ocsp_stapling`, `throttle`, `buffering.request_body_buffer`, `routes[].scripts`, `routes[].fastcgi.index`) are rejected with an error naming the key, and so are the settings only http and https listeners read when a tcp or udp listener sets them, and `timeouts` on a udp listener. Started as root with `server.user` / `group`, nvelox binds its ports, writes `server.pid_file` when one is set, and then switches to that user
- **Config Check** — `nvelox --check --config FILE` prints `FILE: configuration is valid` and exits 0, or prints what a start would refuse and exits 1; it binds no port and writes nothing
- **Workers** — `server.workers` sets how many event loops run (default: one per CPU core the process may use), so nvelox can share a machine; the start log names the count

## Architecture

```mermaid
graph TD
    Client -->|TCP/UDP/HTTP| Listeners
    subgraph Nvelox
        Listeners -->|IP Filter| ACL{ACL + Rate Limit}
        ACL -->|L4 TCP| L4Relay[TCP relay on the event loops, half-close]
        ACL -->|L4 UDP| UDPSessions[UDP sessions on the event loops]
        ACL -->|HTTP/1.1, HTTP/2| FastPath[HTTP/1.1 and HTTP/2 on the event loops]
        ACL -->|L7| HTTPServer[net/http Server]
        FastPath -->|hand-over: upgrades, static, cache...| HTTPServer
        FastPath -->|per-loop keep-alive| BackendPool
        ACL -->|FastCGI| FCGIClient[FastCGI Client]
        HTTPServer -->|Route Match| Router
        Router -->|Static| FileServer[Static Files]
        Router -->|Proxy| ReverseProxy[httputil.ReverseProxy]
        Router -->|Redirect| RedirectHandler
        L4Relay -->|Dial| BackendPool
        UDPSessions -->|Dial| BackendPool
        ReverseProxy -->|Shared Transport| BackendPool[Backend Pool]
        FCGIClient --> PHPFPM[PHP-FPM]
    end
    BackendPool -->|Connection Pool| Backends(Backend Servers)
```

## Nvelox vs. nginx vs. HAProxy

| Feature | Nvelox | HAProxy | Nginx |
| :--- | :--- | :--- | :--- |
| **L4 + L7** | Both (+ SNI passthrough, upstream L4 TLS) | Both | Both |
| **HTTP/3** | Yes (own QUIC transport on Linux; upstream `h3`) | Yes (quictls) | Yes (quic) |
| **Load Balancing** | RR, SWRR, LeastConn, P2C, Maglev, backup, slow_start | RR, LeastConn, Hash, backup | RR, Weighted, LeastConn, Hash, backup |
| **Compression & Cache** | Zstd/Brotli/Gzip + RFC 9111 memory/disk cache | Gzip + small cache | Gzip (+ modules) + disk cache |
| **FastCGI (PHP)** | Yes (with keepalive pool) | No | Yes |
| **Static Files** | Yes | No | Yes |
| **try_files** | Yes | No | Yes |
| **Lua Scripting** | No | Yes (SPOE) | Yes |
| **Port Ranges** | `:10000-20000` | Individual | Individual |
| **Config Format** | YAML | Custom | Directives |
| **Binary** | Static (Go) | Dynamic (C) | Dynamic (C) |
| **Hot Reload** | SIGHUP | Hitless | SIGHUP |
| **Memory (10k)** | ~40MB | ~150MB | ~100MB |

## Quick Start

```bash
# Build. The ngx engine is the module github.com/nvelox/ngx, whose
# repository is private: a build from source needs access to it. Without
# that access, take a binary from https://github.com/nvelox/nvelox/releases
# or the image ghcr.io/nvelox/nvelox.
GOPRIVATE=github.com/nvelox/ngx go build -o nvelox main.go

# Run with example config
./nvelox -config examples/01-basic-tcp-proxy.yaml

# See all 35 examples
cat examples/README.md
```

## Configuration

Every setting, what it does and its default: [docs/reference/configuration.md](docs/reference/configuration.md). A configuration that shows them: [nvelox.example.yaml](nvelox.example.yaml).

### Basic HTTP Proxy
```yaml
version: "2"
listeners:
  - name: "web"
    bind: ":80"
    protocol: "http"
    backend: "servers"
backends:
  - name: "servers"
    balance: "roundrobin"
    servers:
      - "10.0.0.1:8080"
      - "10.0.0.2:8080"
```

### HTTPS + HTTP/2 + Routing + Compression
```yaml
listeners:
  - name: "secure"
    bind: ":443"
    protocol: "https"
    tls:
      cert: "/etc/ssl/cert.pem"
      key: "/etc/ssl/key.pem"
    backend: "web"
    compression:
      enabled: true
    headers:
      response_add:
        Strict-Transport-Security: "max-age=31536000"
    routes:
      - match:
          host: "api.example.com"
        backend: "api"
      - match:
          path_prefix: "/static"
        static:
          root: "/var/www/html"
        expires: "1y"
```

### PHP-FPM with Static Files (nginx-equivalent)
```yaml
listeners:
  - name: "php-app"
    bind: ":80"
    protocol: "http"
    routes:
      - match:
          path_regex: "\\.(css|js|png|jpg|gif|ico)$"
        static:
          root: "/var/www/html"
        try_files:
          files: ["$uri"]
          fallback: "=404"
        expires: "1y"

      - match:
          path_regex: "\\.php(/|$)"
        fastcgi:
          pass: "127.0.0.1:9000"
          document_root: "/var/www/html"
          split_path_info: "^(.+\\.php)(/.*)$"
          timeouts:
            connect: 5s           # unset: the listener's timeouts.connect, else 10s
            send: 60s             # unset: 60s; "0": no limit
            response_header: 60s  # unset: 60s

      - match:
          path_prefix: "/"
        static:
          root: "/var/www/html"
        try_files:
          files: ["$uri", "$uri/"]
          fallback: "/index.php$is_args$args"
```

A `try_files` fallback that the route's own root has (a file, or a directory
with an index, such as an SPA's `/`) is served by that route. Any other
fallback is an internal redirect, as in nginx: `/index.php` (with the query
string as `QUERY_STRING`) goes through the ACL and the routes again and lands
on the PHP route. Static routes never serve `.php`, `.phtml`
or `.phar` files as files. A `fastcgi` route needs `document_root`, and
nvelox hands PHP-FPM only an existing `.php` file inside it — nvelox must see
the document root at the same path as PHP-FPM. Its `timeouts`: the dial
gives up after `connect` (502); PHP-FPM may pause in taking the request
body for `send` at most (504; an upload it keeps taking is never cut), and
has `response_header` to start answering once it has the request body
(504). A response head over 64 KiB is answered 500.

### Full Production (all features)
```yaml
version: "2"
metrics:
  enabled: true
  bind: "127.0.0.1:9090"   # no auth: bind a private IP + firewall it to scrape remotely
admin:
  enabled: true
  bind: "127.0.0.1:9091"
  api_key: "<output of: openssl rand -hex 32>"   # required
logging:
  level: "info"
  access: on        # off: no access-log lines; a listener's access_log: on|off wins
  access_log: "/var/log/nvelox/access.log"
  error_log: "/var/log/nvelox/error.log"

listeners:
  - name: "https"
    bind: ":443"
    protocol: "https"
    http3: true
    tls:
      cert: "/etc/ssl/cert.pem"
      key: "/etc/ssl/key.pem"
    backend: "web"
    compression: { enabled: true }
    ip_rate_limit: { requests_per_second: 100, burst: 50 }
    routes:
      - match: { host: "api.example.com" }
        backend: "api"

  - name: "http-redirect"
    bind: ":80"
    protocol: "http"
    routes:
      - match: { path_prefix: "/" }
        redirect: { url: "https://${host}${uri}", code: 301 }

backends:
  - name: "web"
    balance: "roundrobin"
    max_connections: 200
    retry: { attempts: 2, on: "connect_failure,502" }
    sticky_session: { type: "cookie", cookie_name: "SRV", ttl: "1h" }
    health_check:
      active: { type: "http", path: "/health", interval: "5s", timeout: "2s" }
      passive: { max_fails: 3 }
    circuit_breaker: { enabled: true, threshold: 5, timeout: "30s" }
    servers:
      - "10.0.0.1:8080"
      - "10.0.0.2:8080"

  - name: "api"
    balance: "leastconn"
    timeouts: { connect: "2s", response_header: "10s" }
    servers:
      - "10.0.1.1:8080"
```

### Weighted & Consistent-Hash Load Balancing
```yaml
backends:
  - name: "sharded-api"
    balance: "consistent_hash"         # or: roundrobin, weighted, leastconn, random, p2c
    hash_key: "header:X-Tenant-ID"     # client_ip, uri, path, header:<k>, cookie:<k>, query:<k>
    slow_start: "15s"
    servers:
      - { address: "10.0.0.1:8080", weight: 3 }
      - { address: "10.0.0.2:8080", weight: 2 }
      - { address: "10.0.0.3:8080", backup: true }
```

### L4 SNI Passthrough & Upstream L4 TLS
```yaml
listeners:
  - name: "tcp-sni-passthrough"
    bind: ":443"
    protocol: "tcp"
    timeouts: { read_header: "5s", idle: "5m" }
    sni_routes:
      - { server_name: "api.example.com", backend: "api-tls" }
      - { server_name: "*.app.example.com", backend: "app-tls" }
    backend: "default-tls"             # optional fallback

backends:
  - name: "upstream-tls-tcp"
    servers: ["10.0.2.1:5432"]
    backend_tls:
      enabled: true
      ca_cert: "/etc/nvelox/certs/ca.pem"
      server_name: "db.internal"       # or "$sni" on a TLS-terminating TCP listener
```

### Compression (Zstd / Brotli / Gzip) & RFC 9111 Caching
```yaml
listeners:
  - name: "edge"
    bind: ":443"
    protocol: "https"
    tls: { cert: "/etc/ssl/cert.pem", key: "/etc/ssl/key.pem" }
    backend: "web"
    compression:
      enabled: true
      algorithms: ["zstd", "br", "gzip"]
      level: 4
      static_precompressed: true
    cache:
      enabled: true
      max_size: "256MB"
      max_entry_size: "8MB"
      default_ttl: "5m"
      max_ttl: "24h"
      respect_origin_headers: true
      lock: true
      stale_while_revalidate: "30s"
      stale_if_error: "5m"
      status_header: true
      # dir: "/var/cache/nvelox"
      # max_disk_size: "2GB"
```

### Cleartext HTTP/2 (h2c), gRPC & Upstream HTTP/2 / HTTP/3
```yaml
listeners:
  - name: "internal-h2c"
    bind: ":8080"
    protocol: "http"
    h2c: true
    backend: "grpc-pool"
backends:
  - name: "grpc-pool"
    balance: "p2c"
    protocol: "grpc"                   # http1 (default), h2, h2c, grpc, h3
    servers: ["10.0.1.1:50051", "10.0.1.2:50051"]
    health_check:
      active: { type: "grpc", service: "myapp.v1.UserService", interval: "5s", timeout: "2s" }
```

### HTTP/3 settings & limits

HTTP/3 transport options and limits live under `server.http3`, for every listener with `http3: true`. The values below are the defaults.

```yaml
server:
  http3:
    max_header_size: "64KB"                # largest request header section; 431 above it
    max_send_buffer: "16MB"                # most one connection holds of answers not yet acknowledged
    max_stream_receive_window: "6MB"       # how far the upload window of one request grows (from 1 MiB)
    max_connection_receive_window: "15MB"  # the same for all requests of a connection together
    # max_send_memory: "2GB"               # all connections together: what they hold to send
    # max_receive_memory: "2GB"            # all connections together: upload windows beyond the first
    socket_buffer: "4MB"                   # asked for each UDP socket (one per event loop), to receive and to send
    handshakes_per_source: 32              # QUIC handshakes one client address may have running on each loop; 0: no limit
    ecn: false                             # QUIC ECN marking and reporting when supported by the kernel
    qpack_max_table_capacity: "0"          # dynamic QPACK table size (e.g. "4KB", up to "64KB"); "0" = static only
    qpack_max_blocked_streams: 0           # max streams waiting on QPACK updates (0..100); needs non-zero capacity
    zero_rtt: false                        # opt-in 0-RTT early data for GET/HEAD/OPTIONS (others get 425 Too Early)
```

The two totals default to an eighth of the memory nvelox may use (64 MiB at the least). `handshakes_per_source` counts an IPv4 address, or an IPv6 /64, and behind a trusted relay the client it names: the first packets of further clients are dropped (they send them again) and counted in `nvelox_h3_handshakes_refused_total{reason="per_source"}`, and clients behind one address, a company's NAT say, share it. It counts the clients that proved their address (they came back with the token of the server's Retry packet), so first packets with a made-up source cannot keep an address out. A reload applies changes: the totals and `handshakes_per_source` at once, `socket_buffer` to bind addresses started after it, and the connection settings to connections opened after it. `nvelox.example.yaml` says what each one costs and gains.

The kernel grants a socket buffer up to `net.core.rmem_max` and `net.core.wmem_max` (208 KiB each by default), and all of it to a process started with `CAP_NET_ADMIN`. With a small receive buffer a fast upload loses datagrams before nvelox reads them. A listener whose sockets got less than `socket_buffer` says so in a startup warning; raising the two kernel limits to the value of `socket_buffer` or more settles it.

## Admin API, Metrics and Log Files

### Admin API
- `admin.api_key` is **required** when `admin.enabled` is true: nvelox refuses to start without it. Clients send it as the `X-API-Key` header; it is compared in constant time. Use a long random key (`openssl rand -hex 32`).
- An empty `admin.bind` means `127.0.0.1:9091`. On a loopback bind only loopback clients are served. On any other bind, firewall the port to the hosts that manage nvelox.
- Call the API by its bind address: a request whose `Host` header is not the bind IP (or hostname) is refused with 403, so a DNS-rebinding web page cannot reach it. `localhost` also works on a loopback bind; a wildcard bind (`:9091`) accepts any IP literal.
- `POST` requests need `Content-Type: application/json` (the body-less backend actions too), and browser cross-site requests (`Sec-Fetch-Site` / `Origin`) are refused with 403.
- A valid key is always served. After 10 failed attempts from one IP within 10 minutes, that IP's further *failures* get `429` (with `Retry-After`) for 15 minutes.
- The denylist refuses ranges wider than an IPv4 `/8` or an IPv6 `/16` (`0.0.0.0/0`, `::/0`, `::ffff:0:0/96`, …). `ttl_seconds` ≤ 0 keeps an entry until restart.
- Adding an entry also closes what that client has open: WebSocket tunnels, L4 TCP and TLS connections and UDP sessions.

```bash
KEY=...   # admin.api_key
curl -H "X-API-Key: $KEY" http://127.0.0.1:9091/api/v1/stats
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  "http://127.0.0.1:9091/api/v1/backends/web/drain?server=10.0.0.1:8080"
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"ip":"203.0.113.7","ttl_seconds":3600}' http://127.0.0.1:9091/api/v1/denylist
curl -X DELETE -H "X-API-Key: $KEY" "http://127.0.0.1:9091/api/v1/denylist?cidr=203.0.113.7"
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  "http://127.0.0.1:9091/api/v1/cache/purge?prefix=/api/"
```

### Metrics
The `/metrics` endpoint has no authentication. An empty `metrics.bind` means `127.0.0.1:9090`. To scrape from another host, bind a private interface IP and firewall the port to your Prometheus servers; never bind it to a public address. Inside a container loopback is unreachable from outside, so bind `0.0.0.0:9090` there and publish the port to trusted networks only. Slow or oversized requests are cut off (5 s header / 10 s read and write timeouts, 8 KiB of headers).

### Signals and log rotation

| Signal | Effect |
|--------|--------|
| `SIGHUP` | Reopen the log files, then reload the config and TLS certificates |
| `SIGUSR1` | Reopen the log files |
| `SIGINT`, `SIGTERM` | Graceful shutdown: no new connections, the HTTP requests in flight are answered (for up to `server.shutdown_timeout`, 10 s by default), L4 sessions are closed, then nvelox exits. A second signal ends it at once |

Log files are created with mode `0640` (directories `0750`); an existing file is tightened to `0640` when nvelox opens it. After logrotate renames the files, signal nvelox so it writes to the new ones:

```
/var/log/nvelox/*.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    create 0640
    sharedscripts
    postrotate
        systemctl kill -s USR1 nvelox.service 2>/dev/null || true
        # without systemd: kill -USR1 $(pidof nvelox)
    endscript
}
```

Only the files nvelox opens itself are reopened. If a service manager appends nvelox's stdout/stderr to the same files, send that output to the journal instead.

## Examples

See [`examples/`](examples/) for 35 ready-to-run configs with test commands:

| # | Feature | Config |
|---|---------|--------|
| 01 | Basic TCP proxy | `01-basic-tcp-proxy.yaml` |
| 02 | Load balancing (weighted + backup) | `02-load-balancing.yaml` |
| 03 | Health checks (TCP/HTTP/HTTPS/gRPC) | `03-health-checks.yaml` |
| 04 | Rate limiting | `04-rate-limiting.yaml` |
| 05 | TLS termination | `05-tls-termination.yaml` |
| 06 | HTTPS + HTTP/2 | `06-https-http2.yaml` |
| 07 | HTTP/3 QUIC (ECN, QPACK, 0-RTT) | `07-http3-quic.yaml` |
| 08 | Host routing | `08-host-routing.yaml` |
| 09 | Path routing | `09-path-routing.yaml` |
| 10 | Regex + rewrite | `10-regex-rewrite.yaml` |
| 11 | Redirects | `11-redirects.yaml` |
| 12 | Header manipulation | `12-header-manipulation.yaml` |
| 13 | Compression (Zstd, Brotli, Gzip) | `13-compression.yaml` |
| 14 | Retries / failover | `14-retries-failover.yaml` |
| 15 | Sticky sessions | `15-sticky-sessions.yaml` |
| 16 | Max connections | `16-max-connections.yaml` |
| 17 | ACL access control | `17-acl-access-control.yaml` |
| 18 | IP allowlist/denylist | `18-ip-allowlist-denylist.yaml` |
| 19 | Body size limit | `19-body-size-limit.yaml` |
| 20 | Circuit breaker | `20-circuit-breaker.yaml` |
| 21 | Prometheus metrics | `21-metrics-prometheus.yaml` |
| 22 | Admin API (+ cache purge) | `22-admin-api.yaml` |
| 23 | Timeouts | `23-timeouts.yaml` |
| 24 | Caching (RFC 9111, lock, stale, disk) | `24-caching.yaml` |
| 25 | Port range | `25-port-range.yaml` |
| 26 | PROXY protocol | `26-proxy-protocol.yaml` |
| 27 | UDP proxy | `27-udp-proxy.yaml` |
| 28 | Full production | `28-full-production.yaml` |
| 29 | Static files + try_files | `29-static-files.yaml` |
| 30 | PHP-FPM FastCGI (+ keepalive pool) | `30-php-fpm-fastcgi.yaml` |
| 31 | Multi-site per port | `31-multisite-per-port.yaml` |
| 32 | SIGHUP hot reload | `32-hot-reload.yaml` |
| 33 | Consistent hash (Maglev), P2C, slow_start | `33-consistent-hash-weighted-lb.yaml` |
| 34 | L4 SNI passthrough & upstream L4 TLS | `34-sni-passthrough-l4-tls.yaml` |
| 35 | Cleartext h2c, gRPC & upstream H2/H3 | `35-h2c-grpc-upstream-h3.yaml` |

## Testing

```bash
go test ./...                    # All tests
go test -race ./...              # Race detector
go test -v ./integration/...     # Integration tests
go test -coverprofile=c.out ./... && go tool cover -html=c.out  # Coverage
```

See [`examples/README.md`](examples/README.md) for manual real-world testing with curl.

## Project Structure

```
core/
  engine.go          — Engine orchestration, lifecycle
  handler.go         — L4 accept gating + UDP sessions
  udpsock.go         — UDP listener sockets where event loops are not supported
  l4tcp.go           — L4 TCP accept loop + per-connection proxying
  l4fast.go          — L4 TCP on the event loops (Linux): admission, backend choice and access record for the relay of the ngx module
  relay.go           — L4 TCP relay (half-close semantics, idle timeout)
  httpproxy/
    server.go        — L7 HTTP reverse proxy
    bindgroup.go     — One socket per bind address: sites by SNI and Host
    fasthost.go      — On Linux: the sites, relays and hooks given to the HTTP server of the ngx module (event loops)
    router.go        — Route matching (host/path/regex)
    static.go        — Static files, try_files, expires, pre-compressed sidecars
    fastcgi.go       — FastCGI client (PHP-FPM) with keepalive connection pool
    compress.go      — Zstd, Brotli and Gzip compression
    cache.go         — 64-shard RFC 9111 memory cache, stampede lock, stale serving
    cache_disk.go    — Optional disk cache tier
    errorhtml/       — Styled error pages
  acl/               — Access control lists
  admin/             — Admin REST API (stats, backends, denylist, cache purge)
  circuitbreaker/    — Circuit breaker state machine
  discovery/         — DNS service discovery
  health/            — Active health checks (TCP, HTTP, HTTPS, gRPC)
  metrics/           — Prometheus metrics
  middleware/        — Per-IP rate limiting
  scripting/         — Lua VM pool (not wired into the engine)
  sni/               — L4 SNI passthrough TLS ClientHello router
  sticky/            — Sticky session store
  throttle/          — Bandwidth throttling (not wired into the engine)
  tlsutil/           — TLS versions/ciphers, client cert auth, SNI matching
config/              — YAML config parsing + validation
lb/                  — Load balancing (roundrobin, SWRR weighted, leastconn, random, P2C, Maglev consistent_hash)
proxy/               — PROXY Protocol v2
```

## License

The source code in this repository is licensed under the [MIT License](LICENSE).

The nvelox binaries and container images are licensed under the
[PolyForm Internal Use License 1.0.0](LICENSE-BINARY). They contain the ngx engine, which is not
part of this repository. In short (the license text is what counts):

- You may use the binaries and images for the internal business operations of you and your company, free of charge.
- You may not distribute them, changed or unchanged.

The source code in this repository does not build without the engine module.

The licenses of the third-party software in the binaries and images are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
