![Source license](https://img.shields.io/badge/source-MIT-blue) ![Binary license](https://img.shields.io/badge/binaries%20and%20images-PolyForm%20Internal%20Use%201.0.0-blue)
![Go Version](https://img.shields.io/github/go-mod/go-version/nvelox/nvelox)
![Latest Release](https://img.shields.io/github/v/release/nvelox/nvelox?include_prereleases&label=latest%20release&color=blue)
![Build Status](https://github.com/nvelox/nvelox/actions/workflows/release.yml/badge.svg)
[![Docs](https://img.shields.io/badge/docs-ngris.com%2Fnvelox-blue)](https://ngris.com/nvelox/docs)

# Nvelox

![logo](image.png)

**High-Performance L4/L7 Load Balancer, Reverse Proxy & Web Server (`v2.0` / `v2.0.0-rc.7`)**

[Documentation](https://ngris.com/nvelox/docs) · [Benchmarks](#performance--benchmarks) · [Proxy Comparison](#nvelox-vs-other-proxies) · [Configuration Reference](docs/reference/configuration.md) · [Architecture](docs/ARCHITECTURE.md) · [Examples](examples/)

Nvelox is a lightweight, high-performance load balancer, reverse proxy, and web server written in Go. Built as a single static binary (`CGO_ENABLED=0`) with strict YAML configuration, it delivers L4 TCP/TLS/UDP proxying, L7 HTTP/1.1, HTTP/2, `h2c`, gRPC, and HTTP/3 (QUIC) reverse proxying, static file serving, and FastCGI (PHP-FPM) — powered on Linux by the `ngx` per-core `epoll` engine.

## Why Nvelox?

* **Single Static Go Binary (`CGO_ENABLED=0`)** — Zero runtime library dependencies, `4.8 MiB` idle RAM, and `28–57 MiB` under peak 128-connection load across all 11 benchmark tests
* **`ngx` Per-Core Linux `epoll` Engine** — One thread-pinned `epoll` event loop per core with `EPOLLEXCLUSIVE` accept distribution, a zero-allocation HTTP/1.1 parser, coalesced single-write-per-pass HTTP/2 framing, batched UDP and HTTP/3 datagram I/O, and Nvelox's own userspace QUIC/HTTP/3 transport (CUBIC with pacing, optional ECN, dynamic QPACK, path MTU discovery, connection migration, and Retry under load)
* **L4 + L7 + Static + FastCGI in One Binary** — Plain TCP with half-close relay, L4 TLS SNI passthrough (`sni_routes`), upstream L4 TLS (`$sni`), batched L4 UDP, HTTP/1.1 + HTTP/2 + `h2c` + HTTP/3 + gRPC reverse proxy, RFC 9111 response caching, Zstd/Brotli/Gzip compression, static files (`try_files`, `expires`, pre-compressed sidecars), and pooled FastCGI (PHP-FPM)
* **Massive Port Scale** — Bind `:10000-20000` with 1:1 port mapping in a single config line for gaming, VoIP, and relay workloads
* **Signed, Replay-Proof PROXY Protocol v2** — HMAC-SHA256 signed v2 headers bound to both connection/datagram endpoints with monotonic replay windows, persistent across restarts via `server.state_dir`, plus Linux interface-bound trust (`accept_proxy_interfaces`)
* **Atomic Versioned ETag Denylist Sync (`v2.0.0-rc.7`)** — Single-lock full-table replacement via `HEAD`/`PUT /api/v1/denylist/sync` with canonical SHA-256 `ETag`, `If-None-Match` `304 Not Modified` short-circuiting, up to 16 MiB payloads, and instant teardown of active L4 TCP/TLS/UDP & WebSocket sessions for newly blocked CIDRs
* **Strict Typo-Checking YAML Config (`--check`)** — Refuses unknown or unimplemented keys at load time with file, line, and nearest-key suggestions, preventing silent misconfiguration
* **Hitless `SIGHUP` Hot Reloads** — Reloads TLS certificates, sites, routes, ACLs, headers, response caches, and backend pools (preserving sticky, circuit-breaker, and least-connection state) with pre-flight port verification and live WebSocket tunnel re-validation

## Performance & Benchmarks

> **Measured release note:** The benchmark results below are exact, unmodified medians from [`bench/results/v2.0.0-rc.7`](bench/results/v2.0.0-rc.7/REPORT.md), measured on **2026-12-23** comparing **`nvelox 2.0.0-rc.7`** against **`nginx 1.31.8`**, **`HAProxy 3.4.7`**, **`Envoy 1.40.2`**, **`Traefik 3.7.18`**, **`Caddy 2.11.9`**, and **`nvelox 1.3.0`**.

### Test Environment

* **Machine:** 20-vCPU VM, AMD EPYC 7401P 24-Core Processor (KVM), 11.7 GiB RAM, Linux 6.8 (every process in its own Docker container with host networking over `127.0.0.1`)
* **CPU Isolation:** 4 vCPUs pinned (`cpuset`) to the proxy under test, 4 vCPUs for the `nginx 1.31.8` origin (plus UDP echo server / upload sink), and 8 vCPUs for load generation (`wrk` for HTTP/1.1, HTTPS, and TCP; `h2load` nghttp2+ngtcp2 for HTTP/2 and HTTP/3; 128 connections/flows for request & UDP tests; Go client with 2–64 connections for large objects)
* **TLS:** TLS 1.3 with AES-128-GCM and an ECDSA P-256 certificate for every proxy
* **Protocol & Rounds:** 3 s warm-up + 10 s measured; **12 paired back-to-back rounds** for `nvelox 2.0.0-rc.7` vs `nginx 1.31.8`, and **5 rounds** across all 7 proxies; large objects measured for 12 s across 3 rounds; all tables report medians
* **Full Report & Raw Data:** [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) · [`bench/results/v2.0.0-rc.7/REPORT.md`](bench/results/v2.0.0-rc.7/REPORT.md) · [`bench/`](bench/)

### Overview: Nvelox vs. the Fastest Other Proxy

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/lead-dark.svg"><img alt="nvelox and the fastest other proxy, per test" src="bench/results/v2.0.0-rc.7/charts/lead.svg"></picture>

* **Against `nginx 1.31.8`:** Faster in **all 11 tests** (`1.01×` to `1.98×`) and in **127 of 132** paired rounds (12 of 12 in 10 tests; level at 7 of 12 in TCP relay), using **1.6% to 49.7% less CPU per request** and lower median latency in all 11 tests (lower p99 latency in 9 of 11).
* **Against all 7 proxies:** Highest throughput and lowest CPU per request in **all 11 tests** — peaking at **128,103 req/s** on HTTP/2 (10× mux), **101,455 req/s** on HTTP/3 (10× mux), and **193,932 replies/s** on 64-byte UDP (5-round medians; **129,116** H2 and **100,866** H3 in the 12-round head-to-head).
* **Memory:** **4.8 MiB** idle (vs `37.3 MiB` for `nginx 1.31.8`) and **28 to 57 MiB** under load (vs `56–89 MiB` for `nginx 1.31.8` and peaks of `71–395 MiB` across the other proxies).
* **Large objects & slow clients:** Downloads at **3.60 GB/s** (`1 MiB`), **3.63 GB/s** (`16 MiB`, behind tuned `nginx 1.31.8` at `3.74 GB/s`), and **3.78 GB/s** (`1 GiB`); uploads at **3.52 GB/s** (`16 MiB`) and **2.09 GB/s** (`1 GiB`, behind `Envoy 1.40.2` at `2.23 GB/s`). Under a `20 MiB/s` slow reader on a `1 GiB` file, Nvelox lets the origin get at most **7 MiB** ahead using **4.3 MiB** of own RAM (default `nginx 1.31.8` buffers **980 MiB** into **1,019 MiB** of temp files).

### Head-to-Head: `nvelox 2.0.0-rc.7` vs `nginx 1.31.8` (12 Paired Rounds)

Both proxies are measured back-to-back in each of the 12 rounds. *Ratio* is the median of per-round ratios; *Faster in* counts rounds won by `nvelox 2.0.0-rc.7` (**127 of 132** total; level, with rounds split, in TCP relay).

| Test | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio | Faster in | 99th percentile, ms | CPU per request, µs |
|---|---:|---:|---:|---:|---:|---:|
| HTTP, 1 KiB | 78,623 | 70,291 | 1.12× | 12 of 12 | 2.52 vs 2.66 | 49.9 vs 56.3 |
| HTTP, 64 KiB | 31,678 | 19,634 | 1.61× | 12 of 12 | 32.16 vs 20.86 | 123.8 vs 201.6 |
| HTTPS, 1 KiB | 69,196 | 50,988 | 1.35× | 12 of 12 | 2.86 vs 3.73 | 56.7 vs 77.6 |
| TCP relay, 1 KiB | 109,613 | 108,864 | 1.01× | 7 of 12 | 1.81 vs 1.88 | 35.9 vs 36.3 |
| HTTP, 1 KiB, access log written | 78,113 | 66,752 | 1.17× | 12 of 12 | 2.58 vs 2.82 | 50.3 vs 59.3 |
| HTTP/2, one request at a time | 74,631 | 47,693 | 1.55× | 12 of 12 | 2.76 vs 4.06 | 53.3 vs 83.8 |
| HTTP/2, ten requests at a time | 129,116 | 64,677 | 1.98× | 12 of 12 | 16.17 vs 28.61 | 30.7 vs 61.8 |
| HTTP/3, one request at a time | 63,227 | 40,006 | 1.58× | 12 of 12 | 3.77 vs 4.64 | 62.7 vs 99.9 |
| HTTP/3, ten requests at a time | 100,866 | 60,586 | 1.66× | 12 of 12 | 22.49 vs 135.44 | 39.2 vs 65.9 |
| UDP, 1,024-byte datagrams | 168,204 | 139,304 | 1.20× | 12 of 12 | 1.47 vs 1.43 | 22.9 vs 28.2 |
| UDP, 64-byte datagrams | 192,505 | 158,008 | 1.21× | 12 of 12 | 1.24 vs 1.32 | 19.9 vs 25.0 |

*Rates are requests per second (UDP: replies per second); latency and CPU are `nvelox` vs `nginx`; all values are medians across 12 rounds.*

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/ratio-dark.svg"><img alt="nvelox against nginx: the ratio of every round, per test" src="bench/results/v2.0.0-rc.7/charts/ratio.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/latency-dark.svg"><img alt="99th percentile latency of nvelox and nginx per test" src="bench/results/v2.0.0-rc.7/charts/latency.svg"></picture>

### Multi-Proxy Throughput (All 7 Proxies, Median of 5 Rounds)

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/requests-dark.svg"><img alt="Requests per second of every proxy, per test" src="bench/results/v2.0.0-rc.7/charts/requests.svg"></picture>

**HTTP/1.1, HTTPS, and TCP** (requests per second; best in each column is bold):

| Proxy | HTTP 1 KiB | HTTP 64 KiB | HTTPS 1 KiB | TCP relay | HTTP, log written |
|---|---:|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **79,408** | **31,631** | **69,146** | **109,625** | **77,162** |
| nginx 1.31.8 | 70,546 | 19,553 | 51,522 | 108,702 | 66,704 |
| HAProxy 3.4.7 | 56,700 | 24,113 | 45,132 | 88,881 | 50,746 |
| Envoy 1.40.2 | 20,199 | 13,809 | 18,680 | 78,659 | 19,520 |
| Traefik 3.7.18 | 18,560 | 11,705 | 17,740 | 80,469 | 14,394 |
| Caddy 2.11.9 | 14,447 | 10,566 | 13,801 | n/a | 13,725 |
| nvelox 1.3.0 | 13,060 | 9,103 | 12,367 | 75,153 | 13,079 |

**HTTP/2 and HTTP/3** (requests per second; best in each column is bold):

| Proxy | HTTP/2, one at a time | HTTP/2, ten at a time | HTTP/3, one at a time | HTTP/3, ten at a time |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **74,788** | **128,103** | **62,963** | **101,455** |
| nginx 1.31.8 | 47,655 | 65,679 | 40,191 | 60,640 |
| HAProxy 3.4.7 | 41,321 | 47,559 | 34,330 | 39,281 |
| Envoy 1.40.2 | 16,720 | 20,759 | 8,214 | 9,449 |
| Traefik 3.7.18 | 11,960 | 10,728 | 10,583 | 9,680 |
| Caddy 2.11.9 | 10,243 | 10,154 | 8,520 | 8,996 |
| nvelox 1.3.0 | 9,048 | 8,824 | 7,853 | 8,696 |

**UDP** (replies per second; HAProxy and Caddy's stock image have no UDP proxy):

| Proxy | UDP 1,024 B | UDP 64 B |
|---|---:|---:|
| **nvelox 2.0.0-rc.7** | **167,960** | **193,932** |
| nginx 1.31.8 | 139,682 | 156,572 |
| Envoy 1.40.2 | 109,077 | 117,093 |
| Traefik 3.7.18 | 68,256 (0.09% lost) | 74,636 |
| nvelox 1.3.0 | 60,063 (0.87% lost) | 65,048 |

### CPU Efficiency & Memory Footprint

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/cpu-all-dark.svg"><img alt="CPU time per request of every proxy, per test" src="bench/results/v2.0.0-rc.7/charts/cpu-all.svg"></picture>

**CPU per request — HTTP/1.1, HTTPS, and TCP** (µs, user + kernel, median of 5 rounds; lowest is bold):

| Proxy | HTTP 1 KiB | HTTP 64 KiB | HTTPS 1 KiB | TCP relay | HTTP, log written |
|---|---:|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **49.5** | **124.3** | **56.8** | **35.9** | **50.9** |
| nginx 1.31.8 | 56.1 | 202.5 | 76.7 | 36.4 | 59.3 |
| HAProxy 3.4.7 | 69.8 | 164.2 | 87.7 | 44.6 | 78.1 |
| Envoy 1.40.2 | 196.3 | 287.0 | 211.8 | 50.4 | 203.0 |
| Traefik 3.7.18 | 212.2 | 336.4 | 221.0 | 49.0 | 272.9 |
| Caddy 2.11.9 | 270.2 | 370.2 | 282.8 | n/a | 283.3 |
| nvelox 1.3.0 | 293.6 | 423.7 | 311.7 | 52.6 | 292.2 |

**CPU per request — HTTP/2 and HTTP/3** (µs, median of 5 rounds; lowest is bold):

| Proxy | HTTP/2, one at a time | HTTP/2, ten at a time | HTTP/3, one at a time | HTTP/3, ten at a time |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **53.0** | **30.9** | **62.9** | **39.1** |
| nginx 1.31.8 | 83.8 | 60.8 | 99.4 | 65.8 |
| HAProxy 3.4.7 | 96.7 | 84.0 | 116.3 | 101.7 |
| Envoy 1.40.2 | 239.2 | 192.7 | 486.9 | 422.8 |
| Traefik 3.7.18 | 331.3 | 370.5 | 376.4 | 409.6 |
| Caddy 2.11.9 | 386.2 | 390.8 | 466.7 | 441.6 |
| nvelox 1.3.0 | 431.2 | 447.4 | 499.9 | 453.1 |

**CPU per reply — UDP** (µs, median of 5 rounds; lowest is bold):

| Proxy | UDP 1,024 B | UDP 64 B |
|---|---:|---:|
| **nvelox 2.0.0-rc.7** | **23.0** | **19.9** |
| nginx 1.31.8 | 28.2 | 25.0 |
| Envoy 1.40.2 | 36.6 | 34.1 |
| nvelox 1.3.0 | 43.5 | 39.9 |
| Traefik 3.7.18 | 48.7 | 44.1 |

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/memory-dark.svg"><img alt="Memory of every proxy, idle and under load" src="bench/results/v2.0.0-rc.7/charts/memory.svg"></picture>

**Memory & Threads** (cgroup anonymous memory peak across tests, and 10 s idle):

| Proxy | Memory under load, MiB | Idle memory, MiB | Idle CPU, % of one core | Threads or processes under load |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | 28 to 57 | 4.8 | 0.01 | 20 |
| nginx 1.31.8 | 56 to 89 | 37.3 | 0.00 | 5 |
| HAProxy 3.4.7 | 60 to 71 | 19.5 | 0.01 | 5 |
| Envoy 1.40.2 | 98 to 100 | 17.0 | 0.32 | 14 |
| Traefik 3.7.18 | 60 to 395 | 15.4 | 0.00 | 12 |
| Caddy 2.11.9 | 52 to 170 | 10.2 | 0.01 | 11 |
| nvelox 1.3.0 | 24 to 107 | 3.9 | 0.01 | 12 |

### Large-Object Streaming & Slow-Client Backpressure

Plain HTTP/1.1, median of 3 rounds (12 s each). Values are **GB/s** with proxy **CPU seconds per GB** in parentheses.

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/large-dark.svg"><img alt="Large downloads and uploads: gigabytes per second of every proxy" src="bench/results/v2.0.0-rc.7/charts/large.svg"></picture>

| Downloads | 1 MiB, 64 connections | 16 MiB, 16 connections | 1 GiB, 4 connections |
|---|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **3.60 (1.10)** | 3.63 (1.10) | **3.78 (1.05)** |
| Traefik 3.7.18 | 2.81 (1.42) | 2.91 (1.36) | 2.96 (1.28) |
| HAProxy 3.4.7 | 2.70 (1.48) | 2.97 (1.34) | 2.88 (1.39) |
| nginx 1.31.8, tuned for large files | 2.66 (1.50) | **3.74 (1.07)** | 3.50 (0.86) |
| Envoy 1.40.2 | 2.64 (1.52) | 3.17 (1.26) | 3.06 (0.97) |
| Caddy 2.11.9 | 2.54 (1.56) | 2.88 (1.36) | 2.96 (1.27) |
| nvelox 1.3.0 | 2.50 (1.57) | 2.83 (1.38) | 2.74 (1.32) |
| nginx 1.31.8, defaults | 1.64 (2.43) | 1.65 (2.42) | 1.32 (2.27) |
| *the origin alone* | *12.27* | *16.97* | *11.33* |

| Uploads | 16 MiB, 16 connections | 1 GiB, 2 connections |
|---|---:|---:|
| **nvelox 2.0.0-rc.7** | **3.52 (1.13)** | 2.09 (0.93) |
| Traefik 3.7.18 | 3.11 (1.27) | 1.81 (1.16) |
| Caddy 2.11.9 | 2.99 (1.30) | 1.75 (1.21) |
| nvelox 1.3.0 | 2.96 (1.31) | 1.76 (1.20) |
| Envoy 1.40.2 | 2.91 (1.37) | **2.23 (0.90)** |
| HAProxy 3.4.7 | 2.33 (1.72) | 1.15 (1.74) |
| nginx 1.31.8, streaming | 1.80 (2.22) | 0.93 (2.15) |
| nginx 1.31.8, buffering (its default) | 1.59 (2.51) | 0.33 (3.11) |
| *the sink alone* | *8.17* | *2.81* |

**Memory, Socket Buffers & Temp Files during Large-Object Transfers** (highest test median per proxy):

| Proxy | Own memory, MiB | Kernel socket buffers, MiB | Temp files (in memory here), MiB |
|---|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | 6 | 64 | none |
| nginx 1.31.8 (the four setups) | 52 | 85 | 2044 |
| HAProxy 3.4.7 | 20 | 37 | none |
| Envoy 1.40.2 | 63 | 88 | none |
| Traefik 3.7.18 | 44 | 53 | none |
| Caddy 2.11.9 | 25 | 66 | none |
| nvelox 1.3.0 | 14 | 58 | none |

**Slow-Client Backpressure** — one client reading a `1 GiB` file at `20 MiB/s`:

<picture><source media="(prefers-color-scheme: dark)" srcset="bench/results/v2.0.0-rc.7/charts/slow-dark.svg"><img alt="A slow client: what each proxy holds ahead of the client" src="bench/results/v2.0.0-rc.7/charts/slow.svg"></picture>

| Proxy | Origin ahead of the client, at most | Own memory, at most | Temp files, at most | CPU for the whole download |
|---|---:|---:|---:|---:|
| HAProxy 3.4.7 | 5 MiB | 19.1 MiB | none | 1.01 s |
| Caddy 2.11.9 | 5 MiB | 12.4 MiB | none | 1.00 s |
| Traefik 3.7.18 | 6 MiB | 14.5 MiB | none | 1.15 s |
| nvelox 1.3.0 | 6 MiB | 2.3 MiB | none | 0.99 s |
| **nvelox 2.0.0-rc.7** | 7 MiB | 4.3 MiB | none | 1.34 s |
| Envoy 1.40.2 | 7 MiB | 17.3 MiB | none | 0.99 s |
| nginx 1.31.8, tuned for large files | 9 MiB | 37.4 MiB | none | 3.01 s |
| nginx 1.31.8, defaults | 980 MiB (the whole file after 2 s) | 36.5 MiB | 1,019 MiB | 4.19 s |

**Reproduce it yourself:**

```bash
cd bench && ./bench.sh setup && ./bench.sh run && ./bench.sh report results/<name>
```

See [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) for full methodology, proxy configs, and measurement notes, and [`bench/`](bench/) for all scripts and raw data.

## Features

### Core Proxy
- **L4 TCP/UDP Proxy** — TCP relay (on the event loops on Linux) with standard half-close semantics (back-pressured; when either side closes first, everything already read is delivered before the FIN is passed on), **L4 SNI passthrough** (`sni_routes` routes encrypted TLS connections by ClientHello SNI without terminating TLS, exact names before leftmost wildcards, optional fallback `backend`), **upstream L4 TLS** (`backend_tls` on `tcp` listeners, with `server_name: "$sni"` on TLS-terminating TCP listeners), and UDP on the event loops on Linux (one socket per loop on a port, datagrams read and replies sent in batches) with bounded sessions (at most 16,384, and 512 per client IP; a session its backend never answers ends after 10 s)
- **L7 HTTP Reverse Proxy** — HTTP/1.1, HTTP/2 and HTTP/3 run on the event loops on Linux (strict zero-allocation parser, per-loop keep-alive pools to HTTP/1.1 backends, event-loop fast-path response cache HITs across H1/H2/H3, one write per loop pass for all of a connection's HTTP/2 streams); cache misses, compression, WebSocket, static files, FastCGI and non-HTTP/1.1 upstream protocols (`h2`, `h2c`, `grpc`, `h3`) run through Go's `net/http`. Both paths apply the same routing, access rules, headers and access-log format
- **HTTP/1.1 + HTTP/2 + h2c + gRPC + Upstream H2/H3** — automatic HTTP/2 via ALPN on HTTPS listeners, opt-in prior-knowledge cleartext HTTP/2 (`h2c: true`) on HTTP listeners, and configurable upstream `backends[].protocol`: `http1` (default), `h2` (HTTP/2 over TLS), `h2c` (cleartext HTTP/2), `grpc` (gRPC over HTTP/2 with or without TLS) and `h3` (HTTP/3 over QUIC and TLS)
- **HTTP/3 (QUIC)** — on Linux served by the event loops on Nvelox's own QUIC transport (CUBIC with pacing, optional ECN, dynamic QPACK header table, path MTU discovery, clients that change address or network, Retry under load); via `quic-go` on other platforms. `Alt-Svc` header advertisement. 0-RTT is off by default; `server.http3.zero_rtt: true` opts in to early data for idempotent methods (`GET`, `HEAD`, `OPTIONS`) and answers non-idempotent early requests with `425 Too Early`. A request header section above `server.http3.max_header_size` (64 KiB default) is answered `431` (HTTP/1.1 and HTTP/2 keep their 1 MiB limit), and one that is not complete within the header timeout is answered `408`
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
- **Max Connections** — per-backend concurrency limit: `503` on HTTP when full, new TCP connections / UDP sessions refused

### Routing (L7)
- **Multi-server-per-port** — multiple HTTPS sites share one bind address (nginx-style); each picks its own TLS cert via SNI and dispatches by `Host` header. `server_names` + `default_server` control matching, leftmost wildcards (`*.foo.com`) supported
- **Host-based routing** — route by `Host` header (first-match-wins)
- **Path prefix routing** — route by URL path prefix
- **Regex routing** — regex path matching with capture groups
- **URL Rewriting** — `$1`-style substitution from regex captures
- **Redirect Rules** — 301/302 with variable substitution (`${host}`, `${path}`, `${uri}`, `${scheme}`, `${query}`, `${port}`)

### Static Files & PHP
- **Static File Serving** — serve from document root with directory index support, optional directory listings (`autoindex`), and pre-compressed `.zst` / `.br` / `.gz` sidecar files (`compression.static_precompressed`)
- **try_files** — nginx-style `$uri`, `$uri/`, `/fallback$is_args$args`
- **expires** — `1y`, `30d`, `1h`, `-1` (no-cache), sets `Cache-Control`/`Expires` headers
- **FastCGI (PHP-FPM)** — forward to PHP-FPM via TCP or Unix socket with `split_path_info`, custom params, and persistent connection pooling (`keepalive`, `keepalive_timeout`)

### Security
- **TLS Termination** — on any TCP or HTTPS listener
- **Client Certificate Auth (mTLS)** — `client_auth: require` / `request` with `client_ca` verification on TLS-terminating TCP, HTTPS and HTTP/3 listeners; per site (by SNI) when sites share a port
- **ACLs** — match by source IP/CIDR, HTTP method, path, headers; allow/deny actions (TCP/UDP listeners: source IP only)
- **IP Allowlist/Denylist & Runtime Dynamic Denylist** — static CIDR-based per-listener filtering on HTTP, TCP and UDP listeners (behind a trusted PROXY v2 relay, on the client it names), plus a process-wide TTL-aware dynamic IP/CIDR denylist (`MaxEntries = 100,000`, finite TTL cap `MaxDenylistTTLSeconds = 315,360,000` / 10 years, `0` = permanent until restart) that survives `SIGHUP` reloads and immediately closes open WebSocket tunnels and L4 TCP/TLS/UDP sessions for newly blocked clients
- **Atomic Versioned Denylist Sync (`v2.0.0-rc.7`)** — `HEAD` and `PUT /api/v1/denylist/sync` let external security controllers push full denylist snapshots atomically (up to `16 MiB` JSON body) with a canonical 32-hex SHA-256 `ETag` (or sanitized `revision`), conditional `If-None-Match` / `X-Denylist-ETag` short-circuiting with `304 Not Modified`, pre-lock validation and deduplication (keeping the longest TTL), zero-gap single-lock replacement, active L4/WebSocket teardown triggered only for newly added CIDRs (`added > 0`), and structured delta reporting (`{"status":"synced","total":...,"added":...,"updated":...,"removed":...,"etag":"..."}`)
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
- **Configurable Timeouts** — per listener: `read_header`, `idle`, and `read` / `write`, which limit how long a client may stall, not how long a transfer may take (a quiet event stream, or a long upload or download that keeps moving, is never cut); applied per request after Host-based routing, so sites sharing a bind port can differ. Per backend: `connect`, `response_header` (time to start answering, else `504`) and `read` (longest silence once answering); per `fastcgi` route: `connect`, `send`, and `response_header`
- **Graceful Shutdown** — on `SIGINT` or `SIGTERM` nvelox accepts nothing new and answers the HTTP requests in flight (HTTP/1.1, HTTP/2 and HTTP/3) before it exits; `server.shutdown_timeout` sets how long it waits for them (default `10s`)

### Response Processing
- **Header Manipulation** — add/set/remove on request and response (per-listener and per-route)
- **X-Forwarded-For / X-Real-IP** — automatic proxy header injection
- **Zstd, Brotli & Gzip Compression** — configurable `algorithms` preference order (`zstd`, `br`, `gzip`), compression `level` (`0`–`11`), `static_precompressed` sidecars (`.zst`/`.br`/`.gz`), content types, and minimum size
- **Response Caching (RFC 9111)** — 64-shard memory cache with event-loop fast-path HITs (HTTP/1.1, HTTP/2 and HTTP/3), origin `Cache-Control`/`Expires` support (`respect_origin_headers`, `max_entry_size`, `max_ttl`), singleflight stampede `lock`, `stale_while_revalidate`, `stale_if_error`, `X-Cache-Status` (`status_header`), optional disk tier (`dir`, `max_disk_size`), API purge (`POST /api/v1/cache/purge`), and hot `SIGHUP` survival
- **Request/Response Buffering** — `sync.Pool`-based buffer pool for reverse proxy
- **Custom Error Pages** — styled HTML error pages (403, 404, 429, 502, 503, etc.)

### Observability & Management
- **Per-Request Access Logging** — method, path, status, bytes, latency, backend, and gateway ID in CLF format (HTTP and L4 records)
- **Prometheus Metrics** — `/metrics` endpoint with counters, gauges, histograms
- **Admin REST API** — runtime stats, backend inspection (`balance`, `server_details`), drain/enable/disable servers, single-entry dynamic IP denylist (`GET`/`POST`/`DELETE /api/v1/denylist`), atomic versioned ETag denylist sync (`HEAD`/`PUT /api/v1/denylist/sync`), and JSON cache purge (`POST /api/v1/cache/purge`)
- **Hot Reload** — `SIGHUP` reloads the whole config without dropping in-flight connections: backends (with sticky / CB / LeastConn state preserved, and balancers reconciled on algorithm/weight changes), hot response caches (preserved when cache settings are unchanged), per-listener routes / ACL / headers / error pages, TLS certs (Let's Encrypt rotation), and bind addresses (added or removed with 10s graceful drain). Pre-flight port-availability check ensures all-or-nothing apply. Open WebSocket tunnels are checked against the new rules: a tunnel the new config would refuse (IP lists, ACL, route, backend server) is closed, the others keep running

### Extensibility
- **PROXY Protocol v2** — pass client IP to TCP, UDP and HTTP backends in HAProxy format (`send_proxy_v2`; for HTTP, every backend connection serves one client connection); accept it from trusted relays (`accept_proxy_from`) on TCP, UDP, HTTP and HTTPS listeners (HTTP/1.1, HTTP/2 and HTTP/3); a listed relay must send it, and is never taken for the client of what it relays
- **DNS Service Discovery** — periodic hostname resolution with auto-update
- **Modular Config** — split configs via `include` glob patterns
- **Config Validation** — comprehensive validation at load time. A key that no setting reads is refused with the file, the line and the nearest real key (`nvelox.yaml:42:5: unknown setting "ip_denylst" in listeners[0] (did you mean "ip_denylist"?)`), in the main file and in every included one, so a misspelled setting cannot start and quietly do nothing. Keys that are parsed but not implemented (`tracing`, and on a listener `zero_copy`, `grpc`, `root`, `tls.auto_cert`, `tls.ocsp_stapling`, `throttle`, `buffering.request_body_buffer`, `routes[].scripts`, `routes[].fastcgi.index`) are rejected with an error naming the key, and so are the settings only `http` and `https` listeners read when a `tcp` or `udp` listener sets them, and `timeouts` on a `udp` listener. Started as root with `server.user` / `group`, nvelox binds its ports, writes `server.pid_file` when one is set, and then switches to that user
- **Config Check** — `nvelox --check --config FILE` prints `FILE: configuration is valid` and exits `0`, or prints what a start would refuse and exits `1`; it binds no port and writes nothing
- **Workers** — `server.workers` sets how many event loops run (default: one per CPU core the process may use), so nvelox can share a machine; the start log names the count

## Architecture

```mermaid
graph TD
    Client -->|TCP/UDP/HTTP| Listeners
    subgraph Nvelox
        Listeners -->|IP Filter| ACL{ACL + Rate Limit}
        ACL -->|L4 TCP| L4Relay[TCP relay on the event loops, half-close]
        ACL -->|L4 UDP| UDPSessions[UDP sessions on the event loops]
        ACL -->|HTTP/1.1, HTTP/2, HTTP/3| FastPath[HTTP/1.1, HTTP/2 & HTTP/3 on the event loops]
        ACL -->|L7| HTTPServer[net/http Server]
        FastPath -->|hand-over: upgrades, static, cache miss...| HTTPServer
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

For deep-dive internals, concurrency model, timeouts, and failure modes, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Nvelox vs. Other Proxies

| Capability | Nvelox 2.0 | nginx 1.31 | HAProxy 3.4 | Envoy 1.40 | Traefik 3.7 | Caddy 2.11 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Runtime & Packaging** | Single static Go binary (`CGO_ENABLED=0`) | C binary (dynamic libs) | C binary (dynamic libs) | C++ binary | Single static Go binary | Single static Go binary |
| **Linux Data-Plane Engine** | `ngx` per-core `epoll` (`EPOLLEXCLUSIVE`, zero-alloc H1, custom QUIC) | Multi-process `epoll` workers | Multi-threaded `epoll` event loop | Multi-worker `libevent` / `epoll` | Go `net/http` + `quic-go` (goroutine/conn) | Go `net/http` + `quic-go` (goroutine/conn) |
| **Config Format & Typo Validation** | YAML + strict unknown-key & suggestion check (`--check`) | Directive DSL (`nginx -t`) | Custom DSL (`haproxy -c`) | YAML / JSON / xDS (`--mode validate`) | YAML / TOML + dynamic providers | Caddyfile / JSON (`caddy validate`) |
| **L4 TCP Proxy & Half-Close Relay** | Yes (event-loop relay + half-close) | Yes (`stream` module) | Yes (`mode tcp`, half-close) | Yes (`tcp_proxy`, half-close) | Yes (TCP routers) | Plugin (`caddy-l4`) |
| **L4 TLS SNI Passthrough & Upstream L4 TLS** | Yes (`sni_routes` + `backend_tls` with `$sni`) | Yes (`ssl_preread` + `proxy_ssl`) | Yes (`tcp-request` + `ssl`) | Yes (`tls_inspector` + upstream TLS) | Yes (`HostSNI` + `serversTransport`) | Plugin (`caddy-l4`) |
| **L4 UDP Proxy** | Yes (event-loop batched sessions) | Yes (`stream` UDP) | No (QUIC/H3 only) | Yes (`udp_proxy`) | Yes (UDP routers) | Plugin (`caddy-l4`) |
| **Port Ranges (`:10000-20000`)** | Yes (1:1 mapping in one bind line) | No (per-port `listen`) | Yes (`bind` port range) | No (per-port listener) | No (per-port `entryPoints`) | Yes (address port ranges) |
| **Downstream HTTP/1.1, HTTP/2 & `h2c`** | Yes (H1, H2 ALPN, opt-in `h2c`) | Yes (H1, H2, plain `http2`) | Yes (H1, H2, `h2c`) | Yes (H1, H2, `h2c`) | Yes (H1, H2, `h2c`) | Yes (H1, H2, `h2c`) |
| **Downstream HTTP/3 (QUIC)** | Yes (own QUIC transport on Linux: CUBIC, ECN, QPACK, PMTUD, Retry, 0-RTT) | Yes (built-in QUIC) | Yes (built-in QUIC) | Yes (QUICHE) | Yes (`quic-go`) | Yes (`quic-go`) |
| **Upstream Protocols** | `http1`, `h2`, `h2c`, `grpc`, `h3` | `http1`, `grpc` (no upstream `h3`) | `http1`, `h2`, `h2c`, `grpc` | `http1`, `h2`, `h2c`, `grpc`, `h3` | `http1`, `h2`, `h2c`, `grpc` | `http1`, `h2`, `h2c`, `grpc`, `h3` |
| **Load Balancing Algorithms** | RR, SWRR, LeastConn, P2C, Maglev, Random, `backup`, `slow_start` | RR, SWRR, LeastConn, Hash, Random Two, `backup` (`slow_start` Plus) | RR, Weighted, LeastConn, Random (P2C), Hash, `backup`, `slowstart` | RR, Weighted, LeastRequest (P2C), Maglev, Ring Hash, `slow_start` | WRR, P2C, HRW | RR, Weighted, LeastConn, Random, P2C, Hash |
| **Health Checks & Circuit Breaker** | Active TCP/HTTP/HTTPS/gRPC + passive + circuit breaker | Passive (active checks in nginx Plus / modules) | Active TCP/HTTP/HTTPS/gRPC + passive | Active TCP/HTTP/HTTPS/gRPC + outlier detection + circuit breakers | Active HTTP/gRPC + passive + circuit breaker | Active HTTP + passive (CB via plugin) |
| **RFC 9111 Response Cache** | Built-in 64-shard RAM + disk tier, event-loop HITs, lock, stale, API purge | Disk `proxy_cache` (lock, stale; purge via Plus / module) | Small in-memory cache (no disk tier) | Experimental HTTP cache filter | Plugin | Plugin (e.g. Souin) |
| **Compression (`zstd`, `br`, `gzip` + sidecars)** | Built-in `zstd`, `br`, `gzip` + `.zst`/`.br`/`.gz` sidecars | Built-in `gzip` + `gzip_static` (`br`/`zstd` via modules) | `gzip` (and `br`/`zstd` if compiled with libs); no sidecars | `gzip`, `br`, `zstd` filters; no sidecars | `gzip`, `br`, `zstd` middleware; no sidecars | `zstd`, `gzip` (`br` plugin) + pre-compressed sidecars |
| **Static Files, `try_files` & `expires`** | Yes (`static`, `try_files`, `expires`, `autoindex`) | Yes | No | No | No | Yes (`file_server`, `try_files`) |
| **Native FastCGI / PHP-FPM** | Yes (TCP/Unix + `keepalive` pool) | Yes (`fastcgi_pass` + `fastcgi_keep_conn`) | Yes (`fcgi-app`) | No | No | Yes (`php_fastcgi`) |
| **Mutual TLS (Downstream per-SNI + Upstream)** | Yes (TCP, HTTPS, H3 per-SNI + upstream mTLS) | Yes | Yes | Yes | Yes | Yes |
| **PROXY Protocol v2** | Accept & send across TCP, UDP, HTTP/1.1, H2, H3 | Accept TCP/UDP/HTTP; send TCP/UDP stream | Accept & send TCP, HTTP/1.1, H2, H3 (no generic UDP) | Accept & send TCP/HTTP/H2 (limited UDP) | Accept TCP/HTTP only (no send) | Plugin |
| **Signed Replay-Proof PROXY v2** | Yes (HMAC-SHA256 v2, replay windows, `server.state_dir`, `accept_proxy_interfaces`) | No | No | No | No | No |
| **Admin API & Atomic ETag Denylist Sync** | Built-in REST API + `HEAD`/`PUT /api/v1/denylist/sync` with ETag `304` & live L4/WS teardown | Commercial API (nginx Plus); no atomic ETag denylist sync | CLI socket / Data Plane API sidecar; no HTTP ETag sync | Admin API + xDS RBAC; no ETag denylist sync | Read-only API; dynamic providers | JSON Config Admin API; no ETag denylist sync |
| **Embedded Lua / Wasm Scripting** | No | Via OpenResty / `njs` / modules | Yes (Lua + SPOE) | Yes (Lua + Proxy-Wasm) | Yes (Yaegi / Wasm plugins) | Go plugins (`xcaddy`) / Wasm |
| **Automatic ACME Client** | No (external `certbot` / `cert-manager` + `SIGHUP`) | External (`certbot`) or module | Built-in (3.2+) / external | No (external / `cert-manager` + SDS) | Yes (built-in) | Yes (built-in) |
| **Hitless Hot Reload (`SIGHUP`)** | Yes (`SIGHUP`, pre-flight checks, cache & LB state preserved) | Yes (`SIGHUP`) | Yes (seamless reload `-sf`) | Hot restart + live xDS | Dynamic reload (binds need restart) | Yes (`caddy reload` / Admin API) |
| **Prometheus Metrics & Kubernetes Ingress** | Built-in `/metrics` + Nvelox Ingress Controller | Exporter module + Ingress controllers | Built-in exporter + Ingress controller | Built-in `/stats/prometheus` + Envoy Gateway / Contour | Built-in Prometheus + native Ingress / Gateway API | Built-in `/metrics` + community Ingress |
| **Measured Idle / Loaded Memory (4 vCPUs, 128 conns)¹** | **4.8 MiB** / **28–57 MiB** | 37.3 MiB / 56–89 MiB | 19.5 MiB / 60–71 MiB | 17.0 MiB / 98–100 MiB | 15.4 MiB / 60–395 MiB | 10.2 MiB / 52–170 MiB |
| **Measured Peak H2 / H3 Throughput (4 vCPUs, 10× mux)¹** | **128,103** / **101,455** req/s | 65,679 / 60,640 req/s | 47,559 / 39,281 req/s | 20,759 / 9,449 req/s | 10,728 / 9,680 req/s | 10,154 / 8,996 req/s |

*¹ Measured medians (5-round all-proxy run, 2026-12-23) on exact versions `nvelox 2.0.0-rc.7`, `nginx 1.31.8`, `HAProxy 3.4.7`, `Envoy 1.40.2`, `Traefik 3.7.18`, and `Caddy 2.11.9` — see [Performance & Benchmarks](#performance--benchmarks) and [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).*

## Quick Start

```bash
# Build. The ngx engine is the module github.com/nvelox/ngx, whose
# repository is private: a build from source needs access to it. Without
# that access, take a binary from https://github.com/nvelox/nvelox/releases
# or the image ghcr.io/nvelox/nvelox.
GOPRIVATE=github.com/nvelox/ngx go build -o nvelox main.go

# Validate a configuration file without binding ports
./nvelox --check --config examples/01-basic-tcp-proxy.yaml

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

The two totals default to an eighth of the memory nvelox may use (64 MiB at the least). `handshakes_per_source` counts an IPv4 address, or an IPv6 `/64`, and behind a trusted relay the client it names: the first packets of further clients are dropped (they send them again) and counted in `nvelox_h3_handshakes_refused_total{reason="per_source"}`, and clients behind one address, a company's NAT say, share it. It counts the clients that proved their address (they came back with the token of the server's Retry packet), so first packets with a made-up source cannot keep an address out. A reload applies changes: the totals and `handshakes_per_source` at once, `socket_buffer` to bind addresses started after it, and the connection settings to connections opened after it. `nvelox.example.yaml` says what each one costs and gains.

The kernel grants a socket buffer up to `net.core.rmem_max` and `net.core.wmem_max` (208 KiB each by default), and all of it to a process started with `CAP_NET_ADMIN`. With a small receive buffer a fast upload loses datagrams before nvelox reads them. A listener whose sockets got less than `socket_buffer` says so in a startup warning; raising the two kernel limits to the value of `socket_buffer` or more settles it.

## Admin API, Metrics and Log Files

### Admin API
- `admin.api_key` is **required** when `admin.enabled` is true: nvelox refuses to start without it. Clients send it as the `X-API-Key` header; it is compared in constant time. Use a long random key (`openssl rand -hex 32`).
- An empty `admin.bind` means `127.0.0.1:9091`. On a loopback bind only loopback clients are served. On any other bind, firewall the port to the hosts that manage nvelox.
- Call the API by its bind address: a request whose `Host` header is not the bind IP (or hostname) is refused with `403`, so a DNS-rebinding web page cannot reach it. `localhost` also works on a loopback bind; a wildcard bind (`:9091`) accepts any IP literal.
- State-changing requests (`POST`, `PUT`, and `DELETE` with a body) require `Content-Type: application/json` (the body-less backend actions too), and browser cross-site requests (`Sec-Fetch-Site` / `Origin`) are refused with `403`. Standard JSON bodies are capped at `4 KiB`; `PUT /api/v1/denylist/sync` allows up to `16 MiB`.
- A valid key is always served. After 10 failed attempts from one IP within 10 minutes, that IP's further *failures* get `429` (with `Retry-After`) for 15 minutes.
- The denylist refuses ranges wider than an IPv4 `/8` or an IPv6 `/16` (`0.0.0.0/0`, `::/0`, `::ffff:0:0/96`, …). `ttl_seconds: 0` (or `<= 0` on `POST /api/v1/denylist`) keeps an entry until restart; finite TTLs are capped at `MaxDenylistTTLSeconds` (`315360000`, 10 years).
- Adding an entry closes what that client has open: WebSocket tunnels, L4 TCP and TLS connections, and UDP sessions.
- **Atomic Versioned Denylist Sync (`HEAD` & `PUT /api/v1/denylist/sync`):**
  - `HEAD /api/v1/denylist/sync` returns the current `ETag` header (`200 OK`), or `304 Not Modified` when `If-None-Match` or `X-Denylist-ETag` matches.
  - `PUT /api/v1/denylist/sync` validates and deduplicates the entire snapshot before acquiring the write lock, performs a zero-gap single-lock swap, triggers live L4/WebSocket teardown only when `added > 0`, and responds with `ETag` plus `{"status":"synced","total":...,"added":...,"updated":...,"removed":...,"etag":"..."}` (or `304 Not Modified` if the request's `If-None-Match` / `X-Denylist-ETag` matches the active ETag).

```bash
KEY=...   # admin.api_key

# Runtime stats & backend draining
curl -H "X-API-Key: $KEY" http://127.0.0.1:9091/api/v1/stats
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  "http://127.0.0.1:9091/api/v1/backends/web/drain?server=10.0.0.1:8080"

# Single-entry dynamic denylist add / remove
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"ip":"203.0.113.7","ttl_seconds":3600}' http://127.0.0.1:9091/api/v1/denylist
curl -X DELETE -H "X-API-Key: $KEY" "http://127.0.0.1:9091/api/v1/denylist?cidr=203.0.113.7"

# Atomic versioned denylist sync (ETag check + full-table swap)
curl -I -H "X-API-Key: $KEY" -H 'If-None-Match: "rev-2026-12-23"' \
  http://127.0.0.1:9091/api/v1/denylist/sync
curl -X PUT -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"revision":"rev-2026-12-23","entries":[{"ip":"203.0.113.7","ttl_seconds":3600},{"ip":"198.51.100.0/24","ttl_seconds":0}]}' \
  http://127.0.0.1:9091/api/v1/denylist/sync

# Response cache purge (JSON body: prefix or all, optionally scoped to one listener)
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"prefix":"/api/"}' http://127.0.0.1:9091/api/v1/cache/purge
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"all":true,"listener":"edge"}' http://127.0.0.1:9091/api/v1/cache/purge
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
| 22 | Admin API (+ atomic denylist sync & cache purge) | `22-admin-api.yaml` |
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
  admin/             — Admin REST API (stats, backends, denylist, atomic ETag sync, cache purge)
  circuitbreaker/    — Circuit breaker state machine
  denylist/          — Process-wide TTL-aware dynamic IP/CIDR denylist & atomic sync store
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
