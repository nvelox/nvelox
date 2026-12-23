# Configuration reference

Every setting nvelox reads from its configuration file, under the key it is written as. `[]` stands for each item of a list, `<name>` for each key of a map. The page is made from nvelox's source, so it names every setting of the version it comes with; nvelox.example.yaml shows them in a configuration.

## The top level

- **`version`** (text): The version of the configuration format: "2". Any other value is refused.
- **`server`** (section): Settings of the process: the user it runs as, its event loops, how it stops, the limits of HTTP/3.
- **`logging`** (section): Where the access log and the error log go, and how much the error log says.
- **`metrics`** (section): The Prometheus metrics endpoint.
- **`admin`** (section): The admin API: statistics, backends and their servers, cache purge, and the runtime denylist (including atomic ETag sync via `HEAD`/`PUT /api/v1/denylist/sync`), changed at run time.
- **`tracing`** (section): Not built yet: a configuration that sets any of its keys is refused at load.
- **`include`** (text): More configuration files whose listeners and backends are added to this file's, as a file pattern such as "conf.d/*.yaml". The pattern is read from this file's directory, and every file it matches must lie under that directory: a pattern with ".." is refused. An included file holds listeners, backends and version only (the same version as this file's); any other key in it is refused.
- **`listeners`** (list of sections): The ports nvelox listens on, and what it does with what comes in.
- **`backends`** (list of sections): The servers nvelox passes traffic to, in named groups that listeners and routes refer to.

## `server`

- **`user`** (text): The user nvelox runs as once it has bound its ports, when it is started as root. Empty: it keeps the user it was started as. Started as another user, nvelox cannot switch, and says so at start.
- **`group`** (text): The group nvelox runs as once it has bound its ports, when it is started as root. Empty: the group of user.
- **`pid_file`** (text): Where nvelox writes its process ID, once every port is bound and before it switches to user, so that the file can lie in a directory only root writes to; a clean stop removes it. Empty (the default): no file. Read at start: a reload does not move it.
- **`state_dir`** (text): A directory of nvelox's own, in which it notes what must outlive a restart: for each key its relays sign with, the newest signed time of the datagrams it took (udp listeners, and HTTP/3 through a relay; a connection's header, and a header signed without a counter, are neither noted nor refused for a note). The nvelox that starts next takes no datagram signed with that key at or before that time: a copy of one taken before the restart does not pass, whatever the clocks did meanwhile. A note belongs to its key, whichever listeners have it: a listener that is renamed, or moved to another port, keeps its notes, and listeners that share a key share its note. Empty (the default): nothing is noted, and a restart goes by the clock alone (accept_proxy_clock_skew). The notes hold however nvelox ends, killed too: they are written before what they are for is taken. From the first datagram that is signed with a key after a start, nvelox writes that key's note once a second, 5 s ahead of its clock as far as the key's relays have signed by it, whether datagrams come or not, and it takes no datagram signed later than the note reaches. Such a datagram has its note extended by a write that is made at once, to 5 s past the time it was signed at; until the write that holds it is through, which is the next one, or the one after a write that is under way (milliseconds; up to about 4 s on a disk where a write takes 2 s), the key's datagrams signed past its note wait (reason signed_past_note in nvelox_udp_dropped_total; for HTTP/3, signature in nvelox_proxy_header_rejected_total): the first datagram signed with each key after each start of nvelox, or after the reload that first brought the key, which its sender sends again (for a key, nvelox does not go by its own clock before a relay has signed by it with that key: a clock that is wrong at a start leaves no note, and the relays of one key do not move the notes of another); one from a relay whose clock runs more than about 4 s ahead of nvelox's, or of the key's other relays where those run behind it (less where a write of the notes takes more than a second); the first after nvelox's clock was set forward by as much; and one signed with a key in the moment after a reload brought it back. So keep the relays' clocks within 4 s of nvelox's (NTP): a relay that runs further ahead loses its first datagram after every pause of 5 s or more, and all of them if it sends less often than that. After a restart, a relay's datagrams are refused until its clock has passed the noted time: after a stop that is the newest time a datagram was signed at, after a kill 5 s past nvelox's clock or past that time, whichever is later. With the clocks in step that is under a second after a stop and up to 6 s after a kill; a relay whose clock runs behind nvelox's, or behind another relay's, waits that much longer. When the notes cannot be written (a full disk, one that hangs, or one so slow that a write takes more than 2 s), nvelox goes on taking its relays' datagrams, logs it and counts it (nvelox_state_dir_write_errors_total). What it takes meanwhile, signed past the last notes written, is in no note: if nvelox stops or is killed before a write goes through in time, copies of those datagrams pass after the restart as they do without state_dir. A path from the root. The directory must be there, belong to the user nvelox runs as (server.user) or to root, and be writable by nobody else; so must every directory on the way to it, the one a link on that way lies in as well (a directory that everyone may write but only an entry's owner may rename, as /tmp, may be on the way). One nvelox uses it at a time; in a container it is a volume that outlives the container. A directory that does not meet this, and notes that cannot be read, stop the start; so does the setting on a system that is not a Unix. Where a note is ahead of the clock, the relays that sign with its key are refused until the clock has passed it, restart or not, and the log says for how long, at the start and at a reload that brings such a key: after the clock was set back, and where relays signed by clocks that were ahead. A new key ends that. Read at start: a reload does not move it.
- **`workers`** (number): How many event loops nvelox runs, and so how many CPU cores it uses for traffic: 1 to 1024. 0 (the default): one for each CPU core the process may use. Read at start: a reload does not change it.
- **`gateway_id`** (text): A name for this nvelox, written on every line of the HTTP access log as gw=<name>, so that a request can be traced to the gateway that first received it. Empty (the default): the machine's host name.
- **`shutdown_timeout`** (text): How long a stop (SIGINT or SIGTERM) lets the HTTP requests in flight finish before what is left is closed: a duration greater than 0, such as 30s. Default 10s. A reload applies it.
- **`http3`** (section): The limits of HTTP/3 connections, for every listener that serves HTTP/3.

## `server.http3`

- **`max_header_size`** (text): The largest header section a request may have, counted as HTTP/3 counts it (names, values and 32 bytes a field); a larger one is answered 431. A connection may have 100 requests open and so hold 100 heads on their way: 6.4 MiB with the default, 100 MiB with 1MB. 1KB to 1MB, default 64KB.
- **`max_send_buffer`** (text): The most one connection holds of its answers that the client has not acknowledged: what it holds follows what its path carries, up to this, so it is also the most a download moves per round trip. 256KB to 1GB, default 16MB.
- **`max_stream_receive_window`** (text): How far the window for one request's body grows. A window starts at 1 MiB and doubles while the backend takes an upload as fast as the path brings it, so this is the most one upload moves per round trip, and the most nvelox holds of it when the backend stops taking. 1MB (nothing grows) to 1GB, default 6MB.
- **`max_connection_receive_window`** (text): How far the window for all the request bodies of one connection together grows, as max_stream_receive_window does for one: the most a connection's uploads move per round trip. 1MB (nothing grows) to 1GB, default 15MB.
- **`max_send_memory`** (text): The most all connections together hold to send; past it a connection takes 16 KiB at a time. 1MB to 1024GB. Default: an eighth of the memory nvelox may use (the machine's, or its control group's limit), 64 MiB at the least.
- **`max_receive_memory`** (text): The most all connections together are granted to receive beyond their first windows; past it no window grows. 1MB to 1024GB. Default: an eighth of the memory nvelox may use, 64 MiB at the least.
- **`socket_buffer`** (text): What nvelox asks the kernel for as the receive and as the send buffer of each UDP socket of an HTTP/3 listener: there is one socket per event loop. A burst of a fast client's datagrams waits in the receive buffer until its loop reads it, and what does not fit is dropped, which slows an upload down. The kernel grants up to net.core.rmem_max and wmem_max, and the whole of it to a process started with CAP_NET_ADMIN; a listener whose sockets got less says so in a startup warning. 64KB to 64MB, default 4MB.
- **`handshakes_per_source`** (number): How many QUIC handshakes one client address (an IPv4 address, or an IPv6 /64) may have running at once on each event loop; behind a trusted relay, the address the relay names. It counts the clients that proved their address: they came back with the token of the server's Retry packet (through a relay, a token made for the client the relay names). A client taken on trust is not counted, so first packets with a made-up source take no address's places; the server runs at most 128 handshakes with clients taken on trust (shared out among its event loops) and sends further new clients a Retry. The first packets of an address's further clients are dropped, and counted in nvelox_h3_handshakes_refused_total{reason="per_source"}, until one of its handshakes completes or is given up (after 10 s); a client sends them again. Clients behind one address, a company's NAT say, share it. 0 (no limit) to 4096 (all of a loop's handshakes), default 32.
- **`ecn`** (true or false): Enables QUIC Explicit Congestion Notification (ECN) marking and reporting on UDP sockets when the kernel supports it. Off by default.
- **`qpack_max_table_capacity`** (text): Maximum size of the QPACK dynamic header table for HTTP/3 connections, such as "4KB" (up to 64KB). Empty or "0" uses the static QPACK table only.
- **`qpack_max_blocked_streams`** (number): Maximum number of HTTP/3 streams on a connection that may wait on QPACK dynamic table updates (0 to 100, default 0). Requires a non-zero qpack_max_table_capacity.
- **`zero_rtt`** (true or false): Opts in to QUIC 0-RTT early data for idempotent requests (GET, HEAD and OPTIONS); non-idempotent requests sent in 0-RTT are answered 425 Too Early. Off by default.

## `logging`

- **`level`** (text): How much the error log says: debug, info, warning or error. Default info.
- **`access_log`** (text): The file the access log is written to. Empty (the default): standard output. nvelox opens the file again on SIGUSR1 or SIGHUP, after log rotation has moved it away.
- **`error_log`** (text): The file the error log is written to. Empty (the default): standard error. nvelox opens the file again on SIGUSR1 or SIGHUP.
- **`access`** (true or false): Turns the access log on or off for every listener; on when not set. A listener's own access_log wins over it.

## `metrics`

- **`enabled`** (true or false): Turns the metrics endpoint on.
- **`bind`** (text): The address the metrics endpoint listens on. Default 127.0.0.1:9090: the loopback interface only.
- **`path`** (text): The path the metrics are served at. Default /metrics.

## `admin`

Exposes the runtime management REST API for statistics (`GET /api/v1/stats`), backend inspection and drain/enable/disable actions (`/api/v1/backends`), response cache purge (`POST /api/v1/cache/purge`), single-entry dynamic denylist management (`GET`/`POST`/`DELETE /api/v1/denylist`), and atomic versioned ETag denylist sync (`HEAD`/`PUT /api/v1/denylist/sync`).

- **`enabled`** (true or false): Turns the admin API on. It needs api_key: without one nvelox does not start.
- **`bind`** (text): The address the admin API listens on. Default 127.0.0.1:9091: the loopback interface only.
- **`api_key`** (text): The key every request to the admin API sends in its X-API-Key header. Required when the admin API is on.

## `tracing`

- **`enabled`** (true or false): Not built yet: a configuration that sets it is refused at load.
- **`endpoint`** (text): Not built yet: a configuration that sets it is refused at load.
- **`service`** (text): Not built yet: a configuration that sets it is refused at load.

## `listeners[]`

- **`name`** (text): The listener's name, in log lines and in metrics. Required, and one to a listener.
- **`bind`** (text): The address and port to listen on, such as ":80", "10.0.0.1:443" or "[::]:443", or a range of ports, such as ":17000-17100", served from one socket each. Required.
- **`protocol`** (text): What the listener speaks: tcp (the default) and udp relay connections and datagrams to a backend as they are; http and https serve HTTP, https behind TLS.
- **`zero_copy`** (true or false): Not built yet: a listener that sets it to true is refused at load.
- **`backend`** (text): The backend to pass traffic to, by its name. A udp listener passes every session to it, and needs one. A tcp listener passes every connection to it, and needs one unless sni_routes is set, where backend is optional and serves as the fallback for unmatched connections. An http or https listener with routes passes it the requests no route takes; without routes, every request.
- **`default_backend`** (text): The former name of backend. A listener that uses it loads, with a warning that names the new key; one that sets both is refused.
- **`server_names`** (list of text): The host names this listener answers for when several http or https listeners share one bind address: matched against the TLS server name and the Host header, an exact name first, then one with a wildcard in its leftmost label ("*.example.com"). A listener alone on its address answers for every name. Refused on tcp and udp.
- **`default_server`** (true or false): Makes this listener the one that answers a request whose name no listener on its bind address lists. At most one to a bind address. Refused on tcp and udp.
- **`rate_limit`** (section): A limit for the whole listener: new connections a second on tcp, new sessions on udp, requests on http and https.
- **`timeouts`** (section): How long the listener waits for its clients, and how long it gives a backend to accept a connection. Refused on a udp listener: a udp session ends after 60 seconds without a datagram from its client, or 10 seconds without a reply from its backend.
- **`tls`** (section): The certificate an https listener, or a tcp listener that ends TLS, presents, and how it treats client certificates.
- **`sni_routes`** (list of sections): Routes TLS connections on a tcp listener to different backends by inspecting the TLS server name (SNI) without terminating TLS. Exact names match before leftmost wildcards ("*.example.com"). Mutually exclusive with tls.cert and tls.key. Refused on udp, http and https listeners.
- **`ip_allowlist`** (list of text): Addresses and ranges ("10.0.0.0/8") allowed in: any other client is refused. Empty: every client. On http and https it is the client of each request (behind trusted_proxies, the client they name); on tcp and udp, of each connection or session (behind a relay of accept_proxy_from, the client its header names).
- **`ip_denylist`** (list of text): Addresses and ranges refused, with the same client as ip_allowlist.
- **`max_body_size`** (text): The largest request body an http or https listener takes, such as "10MB"; a larger one is answered 413. Empty: no limit. Refused on tcp and udp listeners.
- **`ip_rate_limit`** (section): A limit of requests a second for each client address, on http and https listeners: past it a request is answered 429. Refused on tcp and udp listeners.
- **`acl`** (list of sections): Rules that allow or refuse requests by their client, method, path and headers, checked in order: the first that matches decides, and a request no rule matches is allowed. On tcp and udp a rule matches the client address only.
- **`trusted_proxies`** (list of text): Addresses and ranges of the proxies in front of an http or https listener whose X-Forwarded-For, X-Real-IP and X-Forwarded-Proto are believed: for a request from one of them, the client those headers name is the client for the access log, ip_allowlist, ip_denylist, ip_rate_limit and acl, and nvelox adds to the headers. From any other address the headers are replaced, so a client cannot claim another address. Empty: nobody is trusted. List only the proxies themselves: behind a Kubernetes Service with externalTrafficPolicy: Cluster, every packet comes from a node's address, so a range of node addresses would trust every client. Refused on tcp and udp listeners, which learn the client from a relay's header (accept_proxy_from).
- **`accept_proxy_from`** (list of text): Addresses and ranges of the relays (another nvelox, HAProxy) whose PROXY protocol version 2 header names the client: the client it names is the client for every address-based control. A listed relay must send the header, on every connection and in every datagram: a connection without a valid one is closed, a datagram dropped (the relay's own traffic, such as health checks, sends a LOCAL header). Anyone else is the client itself, header or not. Empty (the default): nobody. A datagram's source address can be forged, so a udp listener should also set accept_proxy_key_file or accept_proxy_interfaces; one that trusts by address alone starts with a warning. Listeners on one bind address set the same.
- **`accept_proxy_key_file`** (text): A file of keys, one to a line (32 characters at least; "#" begins a comment), that a relay's PROXY header must be signed with: a header without a valid signature closes its connection or drops its datagram. A sending nvelox signs with send_proxy_key_file. Every key in the file is accepted, so a key is rotated without a gap: add the new one here, sign with it on the relays, then remove the old one.
- **`accept_proxy_replay_window`** (text): What a signed header must carry. A header signed with a counter (signature version 2) is bound to both ends of its connection or datagram (the relay's address and port, and the address and port it was sent to) and refused when its counter was taken before, is older than that relay socket's last 64, or is more than 30 s ahead of the header's time: a copy of it, sent again while nvelox runs, from another address or port, or to another, does not pass (across a restart: accept_proxy_clock_skew and server.state_dir). Both sides must see the same addresses: no address translation between a relay and nvelox. "when_present" (the default) also takes a header signed without one (version 1, from a relay not updated yet); "required" takes only headers with a counter, once every relay sends them. A signed header passes within 30 s of nvelox's clock: keep the clocks of the relays and of nvelox in step (NTP). If nvelox's clock is set back by more than 30 s, a relay whose clock went back with it can have its datagrams refused until both clocks have passed the time they were set back from. Without server.state_dir a restart of nvelox ends that, and lets each datagram it took in that time pass once more: change the key before such a restart. With server.state_dir a restart does not end it: the relays are refused until the clocks have passed that time, or the key is changed. Needs accept_proxy_key_file.
- **`accept_proxy_clock_skew`** (text): How long before nvelox's start a relay's datagram may have been signed and still be taken: "1s" when not set, from "0s" to "30s". nvelox keeps the counters it took in memory, so after a start it holds none, and a copy of a datagram signed before the start would pass once. For as long as it runs, nvelox therefore refuses a datagram whose header was signed with a counter more than this long before nvelox started, by nvelox's clock at its start (udp listeners, and HTTP/3 through a relay; a connection's header is bound to its connection). A header's time is in whole seconds, which "1s" allows for: a relay whose clock agrees with nvelox's loses nothing. A relay whose clock runs further behind loses its datagrams for that much longer after each start of nvelox. Start nvelox once the host's clock is set: if its clock is ahead at the start and set right afterwards, the relays' datagrams are refused until the clock has passed the time it showed at the start, or until nvelox is restarted. What the start cannot refuse, server.state_dir does: a copy signed less than this before the start, one signed by a relay whose clock runs ahead, and what nvelox took after the time its clock showed at the start, when that clock was set back before the restart. Without server.state_dir each of these passes once. Needs accept_proxy_key_file. Refused on a tcp listener, and on an http or https listener whose address serves no http3.
- **`accept_proxy_interfaces`** (list of text): On a udp listener (Linux): network interfaces, such as a second network card, a VLAN or a tunnel only the relays reach, on which a relay's header counts. A datagram from a listed relay that arrived on another interface is an ordinary client's. For relays that cannot sign their headers. The interfaces and their addresses are read at start.
- **`http3`** (true or false): Serves HTTP/3 too, on an https listener: over UDP, on the listener's port, with its certificate.
- **`h2c`** (true or false): Allows prior-knowledge cleartext HTTP/2 (h2c) on an http listener. Refused on https, tcp and udp listeners.
- **`routes`** (list of sections): Rules that pick, for each request of an http or https listener, the backend, the files or the FastCGI server that answers it, checked in order: the first route that matches takes the request. Refused on tcp and udp listeners.
- **`headers`** (section): Request and response headers added, set or removed for every request of an http or https listener. Refused on tcp and udp listeners.
- **`compression`** (section): Compresses responses with gzip, brotli or zstd, for the clients that accept them, on http and https listeners. Refused on tcp and udp listeners.
- **`error_pages`** (map of number to text): Pages of your own for error answers, by status code, such as 404: "/etc/nvelox/404.html": a file read at start and at each reload (one that cannot be read is logged, and the built-in page is used). Refused on tcp and udp listeners.
- **`root`** (text): Not built for a listener: a listener that sets it is refused at load. A route's static.root serves files.
- **`buffering`** (section): The size of the buffer response bodies are copied through. Refused on tcp and udp listeners.
- **`cache`** (section): A cache of responses in memory, and optionally on disk, on http and https listeners. Refused on tcp and udp listeners.
- **`grpc`** (true or false): Not built yet: a listener that sets it to true is refused at load. gRPC is proxied to backends with backend_tls without it.
- **`throttle`** (section): Not built yet: a listener that sets it is refused at load.
- **`request_id`** (section): A request ID (X-Request-ID) for every request: kept from the client when it is trusted, else made, passed to the backend, returned to the client and written in the access log. Refused on tcp and udp listeners.
- **`access_log`** (true or false): Turns this listener's access-log lines on or off, whatever logging.access says.

## `listeners[].rate_limit`

- **`connections_per_second`** (number): What the listener takes a second over time: new connections (tcp), new sessions (udp) or requests (http, https). Past it a connection is closed, a session's datagrams dropped, a request answered 429. 0 (the default): no limit.
- **`burst`** (number): How many the listener takes at once before the rate counts. Default 1.

## `listeners[].timeouts`

- **`connect`** (text): How long opening a connection to a server may take, such as "5s": a backend's own, else its listener's, else 10s. When it fails a request is answered 502, a tcp client's connection closed. "0": no limit.
- **`read_header`** (text): On an http or https listener: how long a client may take to send a request's head. Default 10s. The listeners on one bind address share one value, the largest they set. On a tcp listener with sni_routes: how long SNI inspection waits for the TLS client hello. "0": no limit. Refused on a plain tcp listener without sni_routes, on a backend and on a fastcgi route.
- **`read`** (text): On an http or https listener: how long a client may pause while it sends a request body (default 60s). On a backend: how long a server may stay silent once it has started to answer (no limit unless set). A transfer that keeps moving is never cut. "0": no limit. Refused on a tcp listener and on a fastcgi route.
- **`write`** (text): On an http or https listener: how long a client may pause while it takes a response. Default 60s. A download that keeps moving is never cut. "0": no limit. Refused on a tcp listener, on a backend and on a fastcgi route.
- **`idle`** (text): How long a connection may stay idle on a listener: on http and https a kept-alive connection between requests (default 120s; the listeners on one bind address share the largest they set); on tcp, with tls or without, a connection with no traffic either way (default 5m). "0": no limit. Refused on a backend and on a fastcgi route.
- **`response_header`** (text): On a backend, or a fastcgi route: how long a server may take to start answering once it has the request. Default 60s, then 504. Refused on a listener. "0": no limit.
- **`send`** (text): On a fastcgi route: how long a FastCGI server may pause in taking the request body. Default 60s; past it the exchange ends, with a 504 if the server had not begun to answer. An upload it keeps taking is never cut. "0": no limit. Refused on a listener and on a backend.

## `listeners[].tls`

- **`cert`** (text): The certificate file (PEM), with its chain. Read again on a reload, so a renewed certificate is taken without a restart.
- **`key`** (text): The private key file (PEM) of the certificate.
- **`auto_cert`** (true or false): Not built yet: a listener that sets it to true is refused at load.
- **`ocsp_stapling`** (true or false): Not built yet: a listener that sets it to true is refused at load.
- **`client_auth`** (text): Client certificates: require (the handshake fails without one that client_ca verifies), request (asked for, not required) or none (the default). On a bind address shared by several https listeners, each listener has its own, chosen by the server name; a request whose Host names a listener that requires one, on a connection that began with another's name, is answered 421.
- **`client_ca`** (text): The file (PEM) of the certificate authorities that client certificates are verified with. Required by client_auth: require; refused without client_auth.
- **`min_version`** (text): The lowest TLS version accepted: 1.2 (the default) or 1.3.
- **`max_version`** (text): The highest TLS version accepted: 1.2 or 1.3 (the default).
- **`cipher_suites`** (list of text): The cipher suites allowed for TLS 1.2, by their standard names, such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256. Empty: a safe default list. TLS 1.3 has fixed suites.

## `listeners[].sni_routes[]`

- **`server_name`** (text): The TLS server name (SNI) to match: an exact host name or a leftmost wildcard such as "*.example.com".
- **`backend`** (text): The backend matching connections are relayed to, by its name.

## `listeners[].ip_rate_limit`

- **`requests_per_second`** (number): The requests a second each client address may make over time; past it a request is answered 429. 0 (the default): no limit.
- **`burst`** (number): How many requests a client address may make at once before the rate counts. Default 1.

## `listeners[].acl[]`

- **`match`** (section): What a request must be for the rule to apply: every condition set must hold.
- **`action`** (text): What the rule does to a request it matches: allow or deny.
- **`status`** (number): The status a deny rule answers with. Default 403; 404 hides that the path exists. Not used by an allow rule.

## `listeners[].acl[].match`

- **`source_ip`** (list of text): Client addresses and ranges ("10.0.0.0/8"); the client as ip_allowlist sees it.
- **`method`** (list of text): Request methods, such as GET or POST. Not on tcp and udp listeners.
- **`headers`** (map of text to text): Request headers and the values they must have. Not on tcp and udp listeners.
- **`path_prefix`** (text): The start of the request path, such as "/admin". The path is read as the backend reads it ("//admin" and "/x/../admin" are "/admin"), and case matters. Not on tcp and udp listeners.
- **`path_regex`** (text): A regular expression (RE2) the request path must match, such as "^/admin(/|$)", which leaves "/administrator" alone. Not on tcp and udp listeners.

## `listeners[].routes[]`

- **`match`** (section): The requests the route takes: every condition set must hold.
- **`backend`** (text): The backend the route's requests go to, by its name. Required unless the route redirects, serves files or passes to FastCGI.
- **`headers`** (section): Request and response headers added, set or removed for the route's requests, after the listener's.
- **`rewrite`** (section): A new path for the request on its way to the backend.
- **`redirect`** (section): Answers the route's requests with a redirect.
- **`scripts`** (section): Not built yet: a route that sets it is refused at load.
- **`static`** (section): Serves the route's requests from files.
- **`try_files`** (section): Files tried in turn for a request, as nginx's try_files does.
- **`expires`** (text): Cache-Control and Expires of the route's answers: a time such as "1y", "30d", "1h" or "10m"; "-1" for never kept; "epoch" for already expired; "off" or empty to leave the headers as they are.
- **`fastcgi`** (section): Passes the route's requests to a FastCGI server, such as PHP-FPM.

## `listeners[].routes[].match`

- **`host`** (text): The request's host name, exactly, in any case.
- **`path_prefix`** (text): The start of the request path, such as "/api/".
- **`path_regex`** (text): A regular expression (RE2) the request path must match; its groups can be used as $1, $2 in rewrite.path and redirect.url.

## `listeners[].routes[].headers`

- **`request_add`** (map of text to text): Headers added to the request on its way to the backend, next to those of the same name it has.
- **`request_set`** (map of text to text): Headers set on the request on its way to the backend, in place of those of the same name.
- **`request_remove`** (list of text): Headers removed from the request on its way to the backend.
- **`response_add`** (map of text to text): Headers added to the response on its way to the client.
- **`response_set`** (map of text to text): Headers set on the response on its way to the client, in place of those of the same name.
- **`response_remove`** (list of text): Headers removed from the response on its way to the client.

## `listeners[].routes[].rewrite`

- **`path`** (text): The path the backend is asked for instead of the request's, with $1, $2 for the groups of match.path_regex, such as "/v2/$1".

## `listeners[].routes[].redirect`

- **`url`** (text): Where the redirect points, with ${scheme}, ${host}, ${port}, ${path}, ${query} and ${uri} of the request, and $1, $2 for the groups of match.path_regex: "https://${host}${uri}", say.
- **`code`** (number): The redirect's status code. Default 302.

## `listeners[].routes[].scripts`

- **`request_script`** (text): Not built yet: a route that sets it is refused at load.
- **`response_script`** (text): Not built yet: a route that sets it is refused at load.

## `listeners[].routes[].static`

- **`root`** (text): The directory files are served from: a request's path names a file under it, and never one outside it.
- **`index`** (list of text): The files served for a directory, in order. Default index.html.
- **`autoindex`** (true or false): Lists a directory that has no index file.

## `listeners[].routes[].try_files`

- **`files`** (list of text): The files tried in order under static.root, the first that exists served: $uri is the request path, $uri/ the directory with its index, $args the query, $is_args "?" when there is one. Such as ["$uri", "$uri/", "/index.php$is_args$args"].
- **`fallback`** (text): What answers when no file exists: "=404" (a status), or a path, such as "/index.php", served by the same route.

## `listeners[].routes[].fastcgi`

- **`pass`** (text): The FastCGI server's address: "127.0.0.1:9000", or a socket file as "unix:/run/php/php-fpm.sock".
- **`document_root`** (text): The directory the scripts lie in, as the FastCGI server sees it, and nvelox at the same path. Required: only a .php file that exists in it is run.
- **`script_name`** (text): SCRIPT_NAME as the script is told it. Default: from the request path.
- **`split_path_info`** (text): A regular expression that splits the path into the script and PATH_INFO, as nginx's fastcgi_split_path_info does, such as "^(.+\.php)(/.+)$".
- **`params`** (map of text to text): More FastCGI parameters, by name.
- **`index`** (text): Not built yet: a route that sets it is refused at load. try_files names the script a request falls back to.
- **`timeouts`** (section): Three timeouts apply to a FastCGI server: connect (how long the connection to it may take: default the listener's, else 10s; 502 when it fails), send (how long it may pause in taking the request body: default 60s, then 504) and response_header (how long it may take to start answering once it has the request: default 60s, then 504). The others are refused here.
- **`keepalive`** (number): Maximum number of idle pooled connections kept open per FastCGI server (0 to 4096). 0 (the default) closes each connection after its request.
- **`keepalive_timeout`** (text): How long an idle pooled FastCGI connection stays open before it is closed, such as "60s". Default 60s when keepalive is enabled; requires keepalive greater than 0.

## `listeners[].routes[].fastcgi.timeouts`

- **`connect`** (text): How long opening a connection to a server may take, such as "5s": a backend's own, else its listener's, else 10s. When it fails a request is answered 502, a tcp client's connection closed. "0": no limit.
- **`read_header`** (text): On an http or https listener: how long a client may take to send a request's head. Default 10s. The listeners on one bind address share one value, the largest they set. On a tcp listener with sni_routes: how long SNI inspection waits for the TLS client hello. "0": no limit. Refused on a plain tcp listener without sni_routes, on a backend and on a fastcgi route.
- **`read`** (text): On an http or https listener: how long a client may pause while it sends a request body (default 60s). On a backend: how long a server may stay silent once it has started to answer (no limit unless set). A transfer that keeps moving is never cut. "0": no limit. Refused on a tcp listener and on a fastcgi route.
- **`write`** (text): On an http or https listener: how long a client may pause while it takes a response. Default 60s. A download that keeps moving is never cut. "0": no limit. Refused on a tcp listener, on a backend and on a fastcgi route.
- **`idle`** (text): How long a connection may stay idle on a listener: on http and https a kept-alive connection between requests (default 120s; the listeners on one bind address share the largest they set); on tcp, with tls or without, a connection with no traffic either way (default 5m). "0": no limit. Refused on a backend and on a fastcgi route.
- **`response_header`** (text): On a backend, or a fastcgi route: how long a server may take to start answering once it has the request. Default 60s, then 504. Refused on a listener. "0": no limit.
- **`send`** (text): On a fastcgi route: how long a FastCGI server may pause in taking the request body. Default 60s; past it the exchange ends, with a 504 if the server had not begun to answer. An upload it keeps taking is never cut. "0": no limit. Refused on a listener and on a backend.

## `listeners[].headers`

- **`request_add`** (map of text to text): Headers added to the request on its way to the backend, next to those of the same name it has.
- **`request_set`** (map of text to text): Headers set on the request on its way to the backend, in place of those of the same name.
- **`request_remove`** (list of text): Headers removed from the request on its way to the backend.
- **`response_add`** (map of text to text): Headers added to the response on its way to the client.
- **`response_set`** (map of text to text): Headers set on the response on its way to the client, in place of those of the same name.
- **`response_remove`** (list of text): Headers removed from the response on its way to the client.

## `listeners[].compression`

- **`enabled`** (true or false): Turns response compression on, for the clients that accept it.
- **`algorithms`** (list of text): Compression algorithms in preference order: zstd, br and gzip. Empty defaults to gzip only.
- **`level`** (number): Compression level, from 0 (each algorithm's default) to 11. Higher values compress more at greater CPU cost; values above an algorithm's maximum are clamped at run time.
- **`static_precompressed`** (true or false): Serves pre-compressed .zst, .br and .gz sidecar files on static routes when present and accepted by the client.
- **`types`** (list of text): The content types compressed. Default text/html, text/css, text/plain, text/xml, application/json, application/javascript and application/xml.
- **`min_length`** (number): The smallest response compressed, in bytes, read from its Content-Length; a response without one is compressed. 0 (the default): every size.

## `listeners[].buffering`

- **`request_body_buffer`** (text): Not built yet: a listener that sets it is refused at load.
- **`response_buffer`** (text): The size of the buffer each response body is copied through, such as "256KB", for the sites the event loops hand to the Go HTTP server: those that compress, cache, or ask for client certificates. Default 32KB. The event loops relay with buffers of their own.

## `listeners[].cache`

- **`enabled`** (true or false): Turns the cache on for the listener's responses.
- **`max_size`** (text): The most memory the cache holds, such as "256MB". Default 64MB.
- **`max_entry_size`** (text): The largest single response kept in the cache, such as "8MB". Default 8MB, or max_size when that is smaller.
- **`default_ttl`** (text): How long a response stays in the cache when the origin does not set a lifetime, such as "5m". Default 5m. Responses marked no-cache, no-store or private, and those that set a cookie, are not kept.
- **`max_ttl`** (text): Upper bound on origin-supplied Cache-Control max-age, s-maxage and Expires lifetimes, such as "24h". Default 24h.
- **`respect_origin_headers`** (true or false): Honors origin Cache-Control max-age and s-maxage directives and the Expires header when deciding how long to cache a response. On by default.
- **`methods`** (list of text): The request methods whose responses are kept. Default GET.
- **`lock`** (true or false): Coalesces concurrent cache misses for the same key so only one request fetches from the backend while the others wait. Off by default.
- **`lock_timeout`** (text): How long coalesced requests wait for the in-flight backend fetch when lock is enabled, such as "5s". Default 5s.
- **`stale_while_revalidate`** (text): Serves a stale cached response for up to this duration after it expires while refreshing it in the background, such as "30s". Default 0 (off).
- **`stale_if_error`** (text): Serves a stale cached response for up to this duration after it expires when the backend returns a 5xx status or fails to respond, such as "5m". Default 0 (off).
- **`status_header`** (true or false): Adds an X-Cache-Status response header showing whether the request was a cache hit, miss, stale hit, revalidated response or bypass. Off by default.
- **`dir`** (text): Optional directory on disk where cached responses are stored. Must be an absolute path without ".." segments. Empty uses memory only.
- **`max_disk_size`** (text): The most disk space the disk cache uses when dir is set, such as "1GB". Default 1GB. Refused when dir is not set.

## `listeners[].throttle`

- **`read_rate`** (text): Not built yet: a listener that sets it is refused at load.
- **`write_rate`** (text): Not built yet: a listener that sets it is refused at load.

## `listeners[].request_id`

- **`enabled`** (true or false): Turns request IDs on.
- **`trust_inbound`** (true or false): Keeps the X-Request-ID a request arrives with from any client, when it is well formed. Off (the default), it is kept only from trusted_proxies and replaced otherwise, so that a client cannot choose its ID. For internal listeners whose callers carry an ID.

## `backends[]`

- **`name`** (text): The backend's name, which listeners and routes refer to. Required, and one to a backend.
- **`balance`** (text): How a server is picked for each connection or request: roundrobin (the default) in turn, weighted by server weight, leastconn the one with the fewest open, random at random, p2c power of two random choices, or consistent_hash by a request or client key.
- **`hash_key`** (text): Key used when balance is consistent_hash: client_ip (the default), uri, path, header:<name>, cookie:<name> or query:<param>. Refused unless balance is consistent_hash; HTTP-only keys are refused on tcp and udp listeners.
- **`slow_start`** (text): Duration over which a recovered server ramps up to its full weight, such as "30s". Empty (the default): full weight immediately.
- **`protocol`** (text): The protocol spoken to the backend servers on http and https listeners: http1 (the default), h2 (HTTP/2 over TLS), h2c (cleartext HTTP/2), grpc (gRPC over HTTP/2, with or without TLS) or h3 (HTTP/3 over QUIC and TLS). Refused on backends used by tcp or udp listeners.
- **`send_proxy_v2`** (true or false): Begins every connection to the servers, and every datagram, with a PROXY protocol version 2 header that names the client. The server must expect it on every connection.
- **`send_proxy_key_file`** (text): Signs that header with the first key of this file (as a listener's accept_proxy_key_file holds them), for a receiver that checks it. Signed in version 2, bound to both ends of the connection or datagram: the receiver must see the addresses nvelox sends from and to, with no address translation between them. nvelox 1.3.0 and older, and 2.0.0-rc.3 and older, refuse it, so upgrade the receivers first. Needs send_proxy_v2.
- **`servers`** (list of text): The servers in the pool, each written either as an address string ("10.0.0.5:8080" or "app.internal:8080"; a server without a port takes the listener's) or as an object with address, optional weight (1 to 1000, default 1) and optional backup flag.
- **`max_connections`** (number): The most HTTP requests, TCP connections or UDP sessions the backend serves at once: past it a request is answered 503, a connection or session refused. 0 (the default): no limit.
- **`timeouts`** (section): How long a server gets to accept a connection, to start answering and to stay silent once it has started.
- **`retry`** (section): Trying another server when the first fails.
- **`sticky_session`** (section): Keeping a client on the server it began with.
- **`resolve_interval`** (text): Makes nvelox look the servers' names up itself, at this interval, such as "30s", and spread the traffic over every address a name has. Empty: a name is looked up as each connection to it is opened.
- **`allow_private_ips`** (true or false): With resolve_interval: lets the servers, by address or by name, be private addresses (10.0.0.0/8 and the other private ranges, loopback, link-local, carrier-grade NAT). Off (the default), such an address is left out and logged, so that a name someone else controls cannot point nvelox into your network. Turn it on when the servers are on a private network.
- **`backend_tls`** (section): TLS to the servers, for http, https and tcp listeners (refused on udp).
- **`circuit_breaker`** (section): Stops sending to the backend for a while after failures in a row.
- **`health_check`** (section): Checks that take a failing server out of the rotation, and bring it back.

## `backends[].timeouts`

- **`connect`** (text): How long opening a connection to a server may take, such as "5s": a backend's own, else its listener's, else 10s. When it fails a request is answered 502, a tcp client's connection closed. "0": no limit.
- **`read_header`** (text): On an http or https listener: how long a client may take to send a request's head. Default 10s. The listeners on one bind address share one value, the largest they set. On a tcp listener with sni_routes: how long SNI inspection waits for the TLS client hello. "0": no limit. Refused on a plain tcp listener without sni_routes, on a backend and on a fastcgi route.
- **`read`** (text): On an http or https listener: how long a client may pause while it sends a request body (default 60s). On a backend: how long a server may stay silent once it has started to answer (no limit unless set). A transfer that keeps moving is never cut. "0": no limit. Refused on a tcp listener and on a fastcgi route.
- **`write`** (text): On an http or https listener: how long a client may pause while it takes a response. Default 60s. A download that keeps moving is never cut. "0": no limit. Refused on a tcp listener, on a backend and on a fastcgi route.
- **`idle`** (text): How long a connection may stay idle on a listener: on http and https a kept-alive connection between requests (default 120s; the listeners on one bind address share the largest they set); on tcp, with tls or without, a connection with no traffic either way (default 5m). "0": no limit. Refused on a backend and on a fastcgi route.
- **`response_header`** (text): On a backend, or a fastcgi route: how long a server may take to start answering once it has the request. Default 60s, then 504. Refused on a listener. "0": no limit.
- **`send`** (text): On a fastcgi route: how long a FastCGI server may pause in taking the request body. Default 60s; past it the exchange ends, with a 504 if the server had not begun to answer. An upload it keeps taking is never cut. "0": no limit. Refused on a listener and on a backend.

## `backends[].retry`

- **`attempts`** (number): How many servers a request tries, the first included. Default 1: no retry.
- **`on`** (text): When a request tries the next server, separated by commas: connect_failure (the server could not be reached), 502, 503. Default connect_failure.

## `backends[].sticky_session`

- **`type`** (text): What keeps a client on its server: cookie (one nvelox sets), header (one the client sends) or ip_hash (its address). Empty: none.
- **`cookie_name`** (text): The cookie's name for type cookie. Default NVELOX_SRV.
- **`header_name`** (text): The header's name for type header.
- **`ttl`** (text): How long a client stays on its server without a request, such as "1h". Default 1h.

## `backends[].backend_tls`

- **`enabled`** (true or false): Connects to the servers over TLS. A backend that cannot build its TLS settings stops the start or the reload: nvelox never falls back to plain text. Works for http, https and tcp listeners (refused on udp).
- **`ca_cert`** (text): The file (PEM) of the certificate authorities the servers' certificates are verified with. Empty: the system's.
- **`client_cert`** (text): The certificate file (PEM) nvelox presents to servers that ask for one.
- **`client_key`** (text): The private key file (PEM) of client_cert.
- **`insecure`** (true or false): Accepts any certificate from the servers, without verifying it: for tests, never across a network you do not control. A warning says so at start.
- **`server_name`** (text): The name sent to the servers (SNI) and checked on their certificates. Empty uses the host of each server's address. On a TLS-terminating tcp listener, "$sni" forwards the client's TLS server name.

## `backends[].circuit_breaker`

- **`enabled`** (true or false): Turns the circuit breaker on.
- **`threshold`** (number): How many failed requests in a row open the breaker: the backend's requests are then answered 503 at once.
- **`timeout`** (text): How long the breaker stays open before it lets requests try again, such as "30s". Default 30s.
- **`half_open_max`** (number): How many requests may try at once when the breaker lets them; success closes it, failure opens it again. Default 1.

## `backends[].health_check`

- **`active`** (section): Checks nvelox makes of every server at an interval: a server that fails one is out of the rotation until it passes one.
- **`passive`** (section): Takes a server out of the rotation after failed requests in a row.

## `backends[].health_check.active`

- **`type`** (text): What a check is: tcp (the default) opens a connection; http and https ask for path and want a status from 200 to 399; grpc calls the standard gRPC health check.
- **`path`** (text): The path an http or https check asks for, such as "/healthz".
- **`service`** (text): The gRPC service name for a grpc health check. Empty checks overall server health. Refused when type is not grpc.
- **`interval`** (text): How often each server is checked, such as "10s". Active checks run only when it is set.
- **`timeout`** (text): How long a check may take, such as "2s". Default 1s.

## `backends[].health_check.passive`

- **`max_fails`** (number): How many failed requests in a row take a server out of the rotation, for 30 seconds; it then takes traffic again, and its next failure takes it out again. When every server is out, they are all used. 0 (the default): off.
