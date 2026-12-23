# nvelox 2.0.0-rc.7 against nginx 1.31.8 and 5 other proxies: results

Made by `bench.sh report` from the files in this directory. ../../README.md describes the tests.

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

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/ratio-dark.svg"><img alt="nvelox against nginx: the ratio of every round, per test" src="charts/ratio.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/latency-dark.svg"><img alt="99th percentile latency of nvelox and nginx per test" src="charts/latency.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/cpu-dark.svg"><img alt="CPU time per request of nvelox and nginx per test" src="charts/cpu.svg"></picture>

### All proxies

Medians of the 5 rounds in which every proxy was measured (the first rounds of the same run). The best of each column is bold.

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/lead-dark.svg"><img alt="nvelox and the fastest other proxy, per test" src="charts/lead.svg"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/requests-dark.svg"><img alt="Requests per second of every proxy, per test" src="charts/requests.svg"></picture>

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

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/cpu-all-dark.svg"><img alt="CPU time per request of every proxy, per test" src="charts/cpu-all.svg"></picture>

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

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/memory-dark.svg"><img alt="Memory of every proxy, idle and under load" src="charts/memory.svg"></picture>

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

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/large-dark.svg"><img alt="Large downloads and uploads: gigabytes per second of every proxy" src="charts/large.svg"></picture>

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

<picture><source media="(prefers-color-scheme: dark)" srcset="charts/slow-dark.svg"><img alt="A slow client: what each proxy holds ahead of the client" src="charts/slow.svg"></picture>

## Checks on the test setup

- **The origin alone, HTTP 1 KiB**, at the start of every round: median 123,645 requests per second, from 120,022 to 125,621. It shows how much the machine's speed moves between rounds, which is why nvelox and nginx are compared within a round.
- **The UDP echo origin alone, 1,024 bytes:** median 324,632 replies per second, from 317,306 to 337,220.
- **Headroom:** the load generator used at most 507% of a core in any measurement, the origin at most 387%.
- **The origin was above 85% of its cores** while these ran, so their figures may be held back by the origin: nginx 1.31.8, TCP relay (354%); nvelox 2.0.0-rc.7, HTTP/2, ten at a time (387%); nvelox 2.0.0-rc.7, TCP relay (351%).
- **Proxies that did not use 90% of their cores** (median CPU of the measurements below that): nvelox 1.3.0, UDP 1,024 B (262%); nvelox 1.3.0, UDP 64 B (262%); Traefik 3.7.18, UDP 1,024 B (333%); Traefik 3.7.18, UDP 64 B (328%).
- **Errors:** none: no failed request, no answer other than 2xx.
- **UDP datagrams lost:** Traefik 3.7.18, UDP 1,024 B, round 1: 0.11%; nvelox 1.3.0, UDP 1,024 B, round 1: 0.86%; nvelox 1.3.0, UDP 1,024 B, round 2: 0.86%; Traefik 3.7.18, UDP 1,024 B, round 2: 0.06%; Traefik 3.7.18, UDP 1,024 B, round 3: 0.08%; nvelox 1.3.0, UDP 1,024 B, round 3: 0.87%; Traefik 3.7.18, UDP 1,024 B, round 4: 0.10%; nvelox 1.3.0, UDP 1,024 B, round 4: 0.89%; Traefik 3.7.18, UDP 1,024 B, round 5: 0.09%; nvelox 1.3.0, UDP 1,024 B, round 5: 0.87%.
- **Protocol negotiated** in the HTTP/2 and HTTP/3 tests: h2 and h3 as asked, in every measurement.
- **Large objects, kernel socket buffers:** the highest single reading of any proxy was 519 MiB (Traefik 3.7.18, downloads of 1 MiB, round 2); the table shows medians of the rounds.
- **Large objects, failed transfers:** none.

## Setup

| | |
|---|---|
| Date | 2026-12-23T10:45:19Z |
| Machine | 20 CPUs, AMD EPYC 7401P 24-Core Processor (KVM), 11.7 GiB RAM, Linux 6.8.0-163-generic |
| Cores | origin 4-7, proxy 8-11, load 12-19 |
| Settings | ROUNDS=12 FIELD_ROUNDS=5 DUR=10s WARM=3s BURNIN=180s CONNS=128 THREADS=8 WORKERS=4 LARGE_ROUNDS=3 LARGE_DUR=12s SLOW=1 |
| Proxies | nvelox 2.0.0-rc.7, nginx 1.31.8, HAProxy 3.4.7, Envoy 1.40.2, Traefik 3.7.18, Caddy 2.11.9, nvelox 1.3.0 |
| Load tools | wrk debian/4.1.0-4+b1 [epoll] Copyright (C) 2012 Will Glozer; h2load nghttp2/1.71.0; udptool (in this kit) |

`env.txt` has the image digests and the checksums of the binaries, the configs and the scripts of this run; `results.jsonl` one line per measurement (`large.jsonl` for the large objects, `slow.jsonl` the samples of the slow downloads); `tools.log` what the load tools printed.

## Every round

Requests (UDP: replies) per second. The origin alone is measured at the start of the round (for UDP: the echo origin, before the UDP tests).

**HTTP, 1 KiB**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 77,254 | 70,832 | 1.09 |
| 2 | 124,379 | 79,408 | 68,769 | 1.15 |
| 3 | 123,181 | 79,489 | 70,546 | 1.13 |
| 4 | 121,541 | 76,873 | 70,660 | 1.09 |
| 5 | 123,697 | 80,021 | 69,854 | 1.15 |
| 6 | 123,593 | 80,298 | 69,995 | 1.15 |
| 7 | 125,045 | 78,149 | 70,901 | 1.10 |
| 8 | 124,177 | 79,098 | 72,082 | 1.10 |
| 9 | 120,022 | 76,667 | 72,742 | 1.05 |
| 10 | 121,423 | 77,710 | 70,036 | 1.11 |
| 11 | 125,621 | 80,942 | 68,425 | 1.18 |
| 12 | 122,442 | 77,911 | 68,877 | 1.13 |

**HTTP, 64 KiB**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 31,631 | 19,553 | 1.62 |
| 2 | 124,379 | 30,914 | 19,033 | 1.62 |
| 3 | 123,181 | 32,162 | 19,116 | 1.68 |
| 4 | 121,541 | 32,314 | 19,879 | 1.63 |
| 5 | 123,697 | 31,228 | 19,695 | 1.59 |
| 6 | 123,593 | 31,724 | 20,038 | 1.58 |
| 7 | 125,045 | 31,332 | 19,606 | 1.60 |
| 8 | 124,177 | 32,205 | 19,983 | 1.61 |
| 9 | 120,022 | 30,881 | 19,661 | 1.57 |
| 10 | 121,423 | 32,105 | 19,580 | 1.64 |
| 11 | 125,621 | 31,507 | 19,466 | 1.62 |
| 12 | 122,442 | 31,980 | 20,018 | 1.60 |

**HTTPS, 1 KiB**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 69,146 | 50,667 | 1.36 |
| 2 | 124,379 | 68,409 | 51,772 | 1.32 |
| 3 | 123,181 | 69,596 | 51,698 | 1.35 |
| 4 | 121,541 | 69,246 | 50,902 | 1.36 |
| 5 | 123,697 | 67,099 | 51,522 | 1.30 |
| 6 | 123,593 | 68,679 | 49,590 | 1.38 |
| 7 | 125,045 | 71,373 | 51,687 | 1.38 |
| 8 | 124,177 | 68,770 | 51,073 | 1.35 |
| 9 | 120,022 | 68,331 | 50,803 | 1.35 |
| 10 | 121,423 | 72,447 | 53,931 | 1.34 |
| 11 | 125,621 | 69,410 | 50,356 | 1.38 |
| 12 | 122,442 | 71,134 | 49,703 | 1.43 |

**TCP relay, 1 KiB**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 107,284 | 109,026 | 0.98 |
| 2 | 124,379 | 110,020 | 108,702 | 1.01 |
| 3 | 123,181 | 109,601 | 117,212 | 0.94 |
| 4 | 121,541 | 109,625 | 102,936 | 1.06 |
| 5 | 123,697 | 112,074 | 106,988 | 1.05 |
| 6 | 123,593 | 110,709 | 108,017 | 1.02 |
| 7 | 125,045 | 106,546 | 111,314 | 0.96 |
| 8 | 124,177 | 113,299 | 109,154 | 1.04 |
| 9 | 120,022 | 109,210 | 110,538 | 0.99 |
| 10 | 121,423 | 111,618 | 112,007 | 1.00 |
| 11 | 125,621 | 108,456 | 106,855 | 1.01 |
| 12 | 122,442 | 109,354 | 103,458 | 1.06 |

**HTTP, 1 KiB, access log written**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 78,154 | 66,704 | 1.17 |
| 2 | 124,379 | 75,656 | 66,007 | 1.15 |
| 3 | 123,181 | 76,523 | 62,283 | 1.23 |
| 4 | 121,541 | 77,162 | 67,836 | 1.14 |
| 5 | 123,697 | 78,395 | 67,648 | 1.16 |
| 6 | 123,593 | 74,196 | 66,501 | 1.12 |
| 7 | 125,045 | 78,018 | 67,206 | 1.16 |
| 8 | 124,177 | 79,806 | 67,416 | 1.18 |
| 9 | 120,022 | 78,072 | 69,194 | 1.13 |
| 10 | 121,423 | 78,395 | 66,531 | 1.18 |
| 11 | 125,621 | 83,263 | 66,799 | 1.25 |
| 12 | 122,442 | 79,265 | 66,594 | 1.19 |

**HTTP/2, one request at a time**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 74,914 | 46,472 | 1.61 |
| 2 | 124,379 | 71,451 | 49,678 | 1.44 |
| 3 | 123,181 | 75,780 | 47,655 | 1.59 |
| 4 | 121,541 | 74,489 | 46,645 | 1.60 |
| 5 | 123,697 | 74,788 | 48,289 | 1.55 |
| 6 | 123,593 | 71,961 | 46,634 | 1.54 |
| 7 | 125,045 | 74,119 | 47,693 | 1.55 |
| 8 | 124,177 | 74,010 | 48,628 | 1.52 |
| 9 | 120,022 | 73,600 | 48,102 | 1.53 |
| 10 | 121,423 | 75,038 | 48,525 | 1.55 |
| 11 | 125,621 | 77,280 | 46,635 | 1.66 |
| 12 | 122,442 | 74,772 | 47,693 | 1.57 |

**HTTP/2, ten requests at a time**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 128,103 | 65,679 | 1.95 |
| 2 | 124,379 | 128,703 | 66,138 | 1.95 |
| 3 | 123,181 | 123,910 | 63,476 | 1.95 |
| 4 | 121,541 | 127,359 | 64,735 | 1.97 |
| 5 | 123,697 | 130,445 | 65,920 | 1.98 |
| 6 | 123,593 | 126,464 | 63,878 | 1.98 |
| 7 | 125,045 | 126,203 | 65,933 | 1.91 |
| 8 | 124,177 | 130,784 | 62,029 | 2.11 |
| 9 | 120,022 | 129,960 | 63,824 | 2.04 |
| 10 | 121,423 | 129,899 | 64,676 | 2.01 |
| 11 | 125,621 | 131,643 | 64,677 | 2.04 |
| 12 | 122,442 | 129,530 | 64,094 | 2.02 |

**HTTP/3, one request at a time**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 62,963 | 39,678 | 1.59 |
| 2 | 124,379 | 64,537 | 40,812 | 1.58 |
| 3 | 123,181 | 62,881 | 41,005 | 1.53 |
| 4 | 121,541 | 63,491 | 40,160 | 1.58 |
| 5 | 123,697 | 62,440 | 40,191 | 1.55 |
| 6 | 123,593 | 63,509 | 39,987 | 1.59 |
| 7 | 125,045 | 61,959 | 37,234 | 1.66 |
| 8 | 124,177 | 64,958 | 39,839 | 1.63 |
| 9 | 120,022 | 63,550 | 39,478 | 1.61 |
| 10 | 121,423 | 64,973 | 40,987 | 1.59 |
| 11 | 125,621 | 61,601 | 39,552 | 1.56 |
| 12 | 122,442 | 62,924 | 40,025 | 1.57 |

**HTTP/3, ten requests at a time**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 123,930 | 101,455 | 60,706 | 1.67 |
| 2 | 124,379 | 100,782 | 60,640 | 1.66 |
| 3 | 123,181 | 102,256 | 61,838 | 1.65 |
| 4 | 121,541 | 100,843 | 60,567 | 1.66 |
| 5 | 123,697 | 102,420 | 58,441 | 1.75 |
| 6 | 123,593 | 99,402 | 59,806 | 1.66 |
| 7 | 125,045 | 101,597 | 61,272 | 1.66 |
| 8 | 124,177 | 100,066 | 59,656 | 1.68 |
| 9 | 120,022 | 100,307 | 62,224 | 1.61 |
| 10 | 121,423 | 100,889 | 60,605 | 1.66 |
| 11 | 125,621 | 102,017 | 58,564 | 1.74 |
| 12 | 122,442 | 100,062 | 59,824 | 1.67 |

**UDP, 1,024-byte datagrams**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 325,138 | 173,161 | 135,689 | 1.28 |
| 2 | 319,833 | 167,960 | 139,682 | 1.20 |
| 3 | 326,982 | 170,097 | 140,178 | 1.21 |
| 4 | 324,404 | 166,851 | 144,343 | 1.16 |
| 5 | 337,220 | 163,942 | 137,982 | 1.19 |
| 6 | 324,861 | 159,088 | 138,927 | 1.15 |
| 7 | 326,802 | 167,938 | 137,523 | 1.22 |
| 8 | 326,312 | 171,367 | 142,935 | 1.20 |
| 9 | 321,491 | 173,667 | 140,122 | 1.24 |
| 10 | 318,829 | 168,447 | 145,319 | 1.16 |
| 11 | 317,306 | 161,200 | 137,378 | 1.17 |
| 12 | 317,562 | 168,689 | 135,725 | 1.24 |

**UDP, 64-byte datagrams**

| Round | Origin alone | nvelox 2.0.0-rc.7 | nginx 1.31.8 | Ratio |
|---:|---:|---:|---:|---:|
| 1 | 325,138 | 193,932 | 158,745 | 1.22 |
| 2 | 319,833 | 195,609 | 156,572 | 1.25 |
| 3 | 326,982 | 188,295 | 158,271 | 1.19 |
| 4 | 324,404 | 185,555 | 154,472 | 1.20 |
| 5 | 337,220 | 197,366 | 150,335 | 1.31 |
| 6 | 324,861 | 193,520 | 160,164 | 1.21 |
| 7 | 326,802 | 199,369 | 154,081 | 1.29 |
| 8 | 326,312 | 190,920 | 159,316 | 1.20 |
| 9 | 321,491 | 187,862 | 159,144 | 1.18 |
| 10 | 318,829 | 194,334 | 151,645 | 1.28 |
| 11 | 317,306 | 191,489 | 161,853 | 1.18 |
| 12 | 317,562 | 191,072 | 157,744 | 1.21 |
