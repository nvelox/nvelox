# Performance

## How nvelox moves traffic

On Linux, nvelox runs one event loop per CPU it may use (`GOMAXPROCS`). Each loop is a goroutine that drives its own epoll instance over non-blocking sockets. HTTP/1.1 (with or without TLS), HTTP/2, HTTP/3, and plain TCP and UDP listeners run on these loops:
- a strict parser handles requests without allocating;
- each loop keeps its own keep-alive connections to the backends, shared by the three HTTP versions;
- HTTP/2 output is encrypted and written once per pass of a loop, and HTTP/3 and UDP datagrams are read and sent in batches;
- HTTP/3 runs on nvelox's own QUIC transport, one UDP socket per loop;
- the access log is written once per loop iteration.

WebSocket and the site features that need Go's `net/http` (response cache, compression, client certificates, static files, FastCGI and a few more) run through `net/http`, as on other platforms: an HTTP/1.1 connection is handed over, an HTTP/2 or HTTP/3 request is passed to a handler while its connection stays on its loop. [ARCHITECTURE.md](ARCHITECTURE.md#http11-on-the-event-loops-linux) lists exactly what runs where.

## Benchmark

nvelox 2.0.0-rc.7 against nginx 1.31.8, HAProxy 3.4.7, Envoy 1.40.2, Traefik 3.7.18, Caddy 2.11.9 and nvelox 1.3.0 as reverse proxies in front of the same origin, each on the same 4 CPU cores, one proxy under load at a time. Measured on 2026-12-23 with the kit in [`bench/`](../bench/); every table and chart below is made from the raw results in [`bench/results/v2.0.0-rc.7/`](../bench/results/v2.0.0-rc.7/), which also holds the full report of the run.

### Summary

- **Requests against nginx:** nvelox was the faster of the two in all 11 tests and in 127 of the 132 rounds (12 of 12 in 10 tests; level at 7 of 12 in TCP relay). The margin is 1.01x to 1.98x: HTTP/1.1 1.12x with 1 KiB responses (1.17x with access log written) and 1.61x with 64 KiB, HTTPS 1.35x, TCP 1.01x, HTTP/2 1.55x and 1.98x, HTTP/3 1.58x and 1.66x, UDP 1.20x and 1.21x.
- **Requests against every proxy:** of the 7 proxies measured, nvelox served the most requests in all 11 tests.
- **Latency at full load:** nvelox's median latency was lower than nginx's in all 11 tests, its 99th percentile in 9 of them.
- **CPU:** nvelox used 1.6% to 49.7% less CPU per request than nginx, and the least of all proxies in all 11 tests.
- **Memory:** nvelox used 4.8 MiB when idle (nginx: 37.3 MiB) and 28 to 57 MiB under load (nginx: 56 to 89 MiB); the other proxies peaked between 71 and 395 MiB under load.
- **Large objects through nvelox:** downloads of 1 MiB 3.60 GB/s (next: Traefik 3.7.18, 2.81); 16 MiB 3.63 GB/s (faster: nginx tuned for large files, 3.74); 1 GiB 3.78 GB/s (next: nginx tuned for large files, 3.50); uploads of 16 MiB 3.52 GB/s (next: Traefik 3.7.18, 3.11); 1 GiB 2.09 GB/s (faster: Envoy 1.40.2, 2.23). In parentheses, the fastest other proxy or nginx setup.
- **A slow client:** while one client read a 1 GiB file at 20 MiB/s, nvelox let the origin get at most 7 MiB ahead of it and used 4.3 MiB of memory; nginx with its defaults held 980 MiB.

### Setting

| Setting | Value |
|---|---|
| Machine | 20 vCPU VM, AMD EPYC 7401P 24-Core Processor (KVM), 11.7 GiB RAM, Linux 6.8 |
| Proxy | 4 vCPUs (cpuset). nginx `worker_processes`, HAProxy `nbthread` and Envoy `--concurrency` are set to that; the Go proxies take the count from the CPUs they may run on |
| Origin | nginx 1.31.8 on 4 other vCPUs, serving static files: 1 KiB and 64 KiB, and 1 MiB, 16 MiB and 1 GiB held in memory for the large-object tests. For UDP, an echo server; for uploads, a sink that reads every body to its end |
| Load | On the remaining 8 vCPUs, 8 threads. wrk with 128 keep-alive connections for HTTP/1.1, HTTPS and TCP; h2load (nghttp2 with ngtcp2) with 128 connections for HTTP/2 and HTTP/3; for UDP, 128 flows that each keep one datagram in flight; for large objects, a Go client with 2 to 64 connections |
| Runs | 3 s warm-up, then 10 s measured. 12 rounds of nvelox and nginx, measured back to back; the other proxies in the first 5 rounds. Large objects: 12 s measured, 3 rounds, every proxy in each. The tables show medians |
| Packaging | Every process in its own Docker container with host networking, everything over 127.0.0.1. nvelox is the release's static binary in `ubuntu:24.04`, running as an unprivileged user |
| TLS | TLS 1.3 with AES-128-GCM and an ECDSA P-256 certificate, for every proxy |
| Versions | nvelox 2.0.0-rc.7, nginx 1.31.8, HAProxy 3.4.7, Envoy 1.40.2, Traefik 3.7.18, Caddy 2.11.9, nvelox 1.3.0 |

The tests:

- **HTTP 1 KiB, HTTP 64 KiB:** a GET of a static file through the proxy.
- **HTTPS 1 KiB:** the same over TLS, with keep-alive.
- **TCP relay:** HTTP 1 KiB through a TCP (layer 4) listener. Caddy's stock image has no TCP proxy.
- **HTTP 1 KiB, access log written:** every proxy formats and writes one access-log line per request, to a sink that discards it. nvelox writes its access log in every HTTP test; the other proxies only in this one.
- **HTTP/2, HTTP/3:** a GET of the 1 KiB file over TLS, with one request at a time on each connection, and with ten.
- **UDP:** datagrams of 1,024 and of 64 bytes to an origin that sends each one back; replies per second. HAProxy and Caddy's stock image have no UDP proxy.
- **Large objects (plain HTTP/1.1):** downloads of 1 MiB (64 connections), 16 MiB (16) and 1 GiB (4); uploads of 16 MiB (16 connections) and 1 GiB (2); and one 1 GiB download by a client that reads 20 MiB/s.

Every proxy keeps a keep-alive pool to the origin and speaks HTTP/1.1 to it. Each runs its stable release from its official image with what a careful operator would set for this job; [`bench/README.md`](../bench/README.md#the-proxies-configuration) lists what differs from each proxy's defaults, and [`bench/conf/`](../bench/conf/) has the files.

<!-- bench:begin -->
<!-- made by bench/report.py from ../bench/results/v2.0.0-rc.7: do not edit by hand -->

### nvelox 2.0.0-rc.7 against nginx 1.31.8

Both are measured back to back in each of the 12 rounds, so every round gives one ratio. *Ratio* is the median of those ratios; *faster in* counts the rounds in which nvelox was the faster of the two. nvelox was the faster in 127 of the 132 paired measurements. Level, with the rounds split between the two: TCP relay.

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

Rates are requests per second (UDP: replies per second), latency and CPU are nvelox vs nginx; all are medians of the rounds.

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/ratio-dark.svg"><img alt="nvelox against nginx: the ratio of every round, per test" src="../bench/results/v2.0.0-rc.7/charts/ratio.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/latency-dark.svg"><img alt="99th percentile latency of nvelox and nginx per test" src="../bench/results/v2.0.0-rc.7/charts/latency.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/cpu-dark.svg"><img alt="CPU time per request of nvelox and nginx per test" src="../bench/results/v2.0.0-rc.7/charts/cpu.svg"></picture>

### All proxies

Medians of the 5 rounds in which every proxy was measured (the first rounds of the same run). The best of each column is bold.

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/lead-dark.svg"><img alt="nvelox and the fastest other proxy, per test" src="../bench/results/v2.0.0-rc.7/charts/lead.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/requests-dark.svg"><img alt="Requests per second of every proxy, per test" src="../bench/results/v2.0.0-rc.7/charts/requests.svg"></picture>

HTTP/1.1, HTTPS and TCP. Requests per second, median of 5 rounds:

| Proxy | HTTP 1 KiB | HTTP 64 KiB | HTTPS 1 KiB | TCP relay | HTTP, log written |
|---|---:|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **79,408** | **31,631** | **69,146** | **109,625** | **77,162** |
| nginx 1.31.8 | 70,546 | 19,553 | 51,522 | 108,702 | 66,704 |
| HAProxy 3.4.7 | 56,700 | 24,113 | 45,132 | 88,881 | 50,746 |
| Envoy 1.40.2 | 20,199 | 13,809 | 18,680 | 78,659 | 19,520 |
| Traefik 3.7.18 | 18,560 | 11,705 | 17,740 | 80,469 | 14,394 |
| Caddy 2.11.9 | 14,447 | 10,566 | 13,801 | n/a | 13,725 |
| nvelox 1.3.0 | 13,060 | 9,103 | 12,367 | 75,153 | 13,079 |

HTTP/2 and HTTP/3. Requests per second, median of 5 rounds:

| Proxy | HTTP/2, one at a time | HTTP/2, ten at a time | HTTP/3, one at a time | HTTP/3, ten at a time |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **74,788** | **128,103** | **62,963** | **101,455** |
| nginx 1.31.8 | 47,655 | 65,679 | 40,191 | 60,640 |
| HAProxy 3.4.7 | 41,321 | 47,559 | 34,330 | 39,281 |
| Envoy 1.40.2 | 16,720 | 20,759 | 8,214 | 9,449 |
| Traefik 3.7.18 | 11,960 | 10,728 | 10,583 | 9,680 |
| Caddy 2.11.9 | 10,243 | 10,154 | 8,520 | 8,996 |
| nvelox 1.3.0 | 9,048 | 8,824 | 7,853 | 8,696 |

UDP. Replies per second, median of 5 rounds:

| Proxy | UDP 1,024 B | UDP 64 B |
|---|---:|---:|
| **nvelox 2.0.0-rc.7** | **167,960** | **193,932** |
| nginx 1.31.8 | 139,682 | 156,572 |
| Envoy 1.40.2 | 109,077 | 117,093 |
| Traefik 3.7.18 | 68,256 (0.09% lost) | 74,636 |
| nvelox 1.3.0 | 60,063 (0.87% lost) | 65,048 |

### CPU and memory of every proxy

CPU time per request is the proxy's CPU time (user and kernel) over the measured window, divided by the requests it served; microseconds (UDP: per reply), median of the same 5 rounds. The lowest of each column is bold.

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/cpu-all-dark.svg"><img alt="CPU time per request of every proxy, per test" src="../bench/results/v2.0.0-rc.7/charts/cpu-all.svg"></picture>

HTTP/1.1, HTTPS and TCP. CPU per request, µs:

| Proxy | HTTP 1 KiB | HTTP 64 KiB | HTTPS 1 KiB | TCP relay | HTTP, log written |
|---|---:|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **49.5** | **124.3** | **56.8** | **35.9** | **50.9** |
| nginx 1.31.8 | 56.1 | 202.5 | 76.7 | 36.4 | 59.3 |
| HAProxy 3.4.7 | 69.8 | 164.2 | 87.7 | 44.6 | 78.1 |
| Envoy 1.40.2 | 196.3 | 287.0 | 211.8 | 50.4 | 203.0 |
| Traefik 3.7.18 | 212.2 | 336.4 | 221.0 | 49.0 | 272.9 |
| Caddy 2.11.9 | 270.2 | 370.2 | 282.8 | n/a | 283.3 |
| nvelox 1.3.0 | 293.6 | 423.7 | 311.7 | 52.6 | 292.2 |

HTTP/2 and HTTP/3. CPU per request, µs:

| Proxy | HTTP/2, one at a time | HTTP/2, ten at a time | HTTP/3, one at a time | HTTP/3, ten at a time |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | **53.0** | **30.9** | **62.9** | **39.1** |
| nginx 1.31.8 | 83.8 | 60.8 | 99.4 | 65.8 |
| HAProxy 3.4.7 | 96.7 | 84.0 | 116.3 | 101.7 |
| Envoy 1.40.2 | 239.2 | 192.7 | 486.9 | 422.8 |
| Traefik 3.7.18 | 331.3 | 370.5 | 376.4 | 409.6 |
| Caddy 2.11.9 | 386.2 | 390.8 | 466.7 | 441.6 |
| nvelox 1.3.0 | 431.2 | 447.4 | 499.9 | 453.1 |

UDP. CPU per request, µs:

| Proxy | UDP 1,024 B | UDP 64 B |
|---|---:|---:|
| **nvelox 2.0.0-rc.7** | **23.0** | **19.9** |
| nginx 1.31.8 | 28.2 | 25.0 |
| Envoy 1.40.2 | 36.6 | 34.1 |
| nvelox 1.3.0 | 43.5 | 39.9 |
| Traefik 3.7.18 | 48.7 | 44.1 |

*Memory under load* is the proxy's own memory (anonymous memory of its cgroup, the peak of each measurement), the lowest and the highest test median. *Idle* is 10 seconds of the freshly started proxy with no traffic.

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/memory-dark.svg"><img alt="Memory of every proxy, idle and under load" src="../bench/results/v2.0.0-rc.7/charts/memory.svg"></picture>

| Proxy | Memory under load, MiB | Idle memory, MiB | Idle CPU, % of one core | Threads or processes under load |
|---|---:|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | 28 to 57 | 4.8 | 0.01 | 20 |
| nginx 1.31.8 | 56 to 89 | 37.3 | 0.00 | 5 |
| HAProxy 3.4.7 | 60 to 71 | 19.5 | 0.01 | 5 |
| Envoy 1.40.2 | 98 to 100 | 17.0 | 0.32 | 14 |
| Traefik 3.7.18 | 60 to 395 | 15.4 | 0.00 | 12 |
| Caddy 2.11.9 | 52 to 170 | 10.2 | 0.01 | 11 |
| nvelox 1.3.0 | 24 to 107 | 3.9 | 0.01 | 12 |

### Large objects

Plain HTTP/1.1, every proxy in each of 3 rounds. Downloads are files the origin holds in memory; uploads go to a sink that reads every body to its end. The figures are gigabytes per second (median of the rounds), with the proxy's CPU seconds per gigabyte in parentheses; the best of each column is bold.

nginx is measured twice in each direction. With its defaults it buffers: a response in temp files when the client is the slower side, and a whole request body before any of it goes upstream (its temp files are in memory in this test, so they cost no disk writes). *Tuned for large files* is `proxy_max_temp_file_size 0` with 16 buffers of 64k; *streaming* is `proxy_request_buffering off`. The other proxies run with the configuration of the request tests.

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

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/large-dark.svg"><img alt="Large downloads and uploads: gigabytes per second of every proxy" src="../bench/results/v2.0.0-rc.7/charts/large.svg"></picture>

What the proxies held while they did this: for each figure the highest of the tests' medians (the proxies are freshly started before these tests).

| Proxy | Own memory, MiB | Kernel socket buffers, MiB | Temp files (in memory here), MiB |
|---|---:|---:|---:|
| **nvelox 2.0.0-rc.7** | 6 | 64 | none |
| nginx 1.31.8 (the four setups) | 52 | 85 | 2044 |
| HAProxy 3.4.7 | 20 | 37 | none |
| Envoy 1.40.2 | 63 | 88 | none |
| Traefik 3.7.18 | 44 | 53 | none |
| Caddy 2.11.9 | 25 | 66 | none |
| nvelox 1.3.0 | 14 | 58 | none |

**A client that reads slowly.** One 1 GiB download read at 20 MiB/s through each proxy, freshly started. A proxy that reads from the origin only as fast as its client takes the data holds a few megabytes; one that buffers holds the file.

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

<picture><source media="(prefers-color-scheme: dark)" srcset="../bench/results/v2.0.0-rc.7/charts/slow-dark.svg"><img alt="A slow client: what each proxy holds ahead of the client" src="../bench/results/v2.0.0-rc.7/charts/slow.svg"></picture>

<!-- bench:end -->

### Reading these numbers

- Everything ran on one VM over the loopback interface, with no network in between. The numbers show what the proxies cost in CPU, not what a network link allows.
- The VM's speed changes from minute to minute: the origin alone served 120,022 to 125,621 requests per second at the start of the rounds. So nvelox and nginx are compared within each round, and the tables give medians. Numbers from different days are not comparable.
- The origin itself was above 85% of its cores in TCP relay (behind nginx and nvelox); HTTP/2, ten at a time (behind nvelox). There it may have held the proxy back, so nvelox's lead in those tests may be larger than measured.
- The run's own checks (how busy the origin and the load generator were, proxies that did not use their cores, errors, lost datagrams) are in [`REPORT.md`](../bench/results/v2.0.0-rc.7/REPORT.md#checks-on-the-test-setup), with every round.
- WebSocket and the site features that run through Go's `net/http` (response cache, compression, static files, FastCGI and a few more) are not measured here.

### Measuring it yourself

```sh
cd bench
./bench.sh setup        # builds the load tools, fetches the nvelox release binaries, creates the containers
./bench.sh run          # about 3 hours with the defaults
./bench.sh report results/<name>
```

- Give the proxy, the origin and the load generator their own cores (`ORIGIN_CPUS`, `PROXY_CPUS`, `LOAD_CPUS`).
- Check that the proxy is what is being measured: its CPU near its core count, the origin and the load generator with headroom. The report says so for every test.
- Compare within a round and look at medians: a single number from a virtual machine means little.
