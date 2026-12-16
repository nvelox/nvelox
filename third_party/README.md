# Third-party code carried in this repository

## gofast

`third_party/gofast` is `github.com/yookoala/gofast` v0.8.0, the FastCGI
client behind `fastcgi` routes. `go.mod` points the module here
(`replace`), so nvelox is built with this copy and not with the published
module. Its licence is `third_party/gofast/LICENCE`.

The package's files are as published in v0.8.0, except where a comment
starting `nvelox:` marks a change. Its tests and its `go.sum` are not
carried.

Changes from v0.8.0:

- `client.go`, `writeResponse`: when the response head is refused, or
  writing to the client fails, the rest of the upstream's output is read
  and dropped, so the request ends. In v0.8.0 the request stayed open until
  the client went away.
- `client.go`, `writeResponse`: a `Status` line it cannot read, or a header
  line without a colon, is answered 500, as v0.8.0 answers the other
  response heads it refuses. v0.8.0 wrote no status for these two, which
  net/http sends as an empty 200.
- `client.go`, `writeResponse`: a response head of up to 64 KiB is read,
  however long its lines (a line longer than the reader's 1 KiB buffer is
  read in parts); a larger head is answered 500. v0.8.0 refused any line
  over 1 KiB and set no limit on the head as a whole.
- `fcgi.go`, `writePairs`: return `w.Close()`'s error instead of discarding
  it so buffered `FCGI_PARAMS` flush/write failures are propagated.
- `client.go`, `writeRequest`: bump the stdin and filter-data read buffers
  from 1 KiB to 32 KiB and do not treat a `(0, nil)` `io.Reader` return as
  EOF (truncating request bodies).
- `client.go`, `Do` / `Close`: guard `client.closed` with a mutex and pass
  the captured `*conn` into `writeRequest`/`readResponse` instead of setting
  `c.conn = nil`, preventing data races and nil-pointer dereferences when
  `Close()` runs concurrently with in-flight `Do()` goroutines.
- `client.go`, `Do` / `writeResponse`: detect `*http.MaxBytesError` when
  reading the request body and answer `413 Request Entity Too Large` instead
  of piping the error string to stderr and returning 500.
- `client.go`, `writeResponse`: match the CGI `Status` header
  case-insensitively (`strings.EqualFold`) and strip RFC 9110 hop-by-hop
  response headers (including headers listed in `Connection`) before copying
  headers to the HTTP client.
- `session.go`, `BasicParamsMap`: preserve bare IP `r.RemoteAddr` values
  without a port in `REMOTE_ADDR`, and populate `REQUEST_SCHEME` as `"https"`
  or `"http"` when `r.URL.Scheme` is empty on incoming `net/http` requests.
- `fcgi.go`, `endRequest`: parse `FCGI_END_REQUEST` record bodies (8-byte
  length check, `appStatus` and `protocolStatus` per FastCGI 1.0 §5.5).
- `client.go`, `SimpleClient` / `NewClient` / `NewKeepConnClient` /
  `SetKeepConn` / `KeepConn` / `Reusable` / `Detach`: export `SimpleClient`
  with opt-in `FCGI_KEEP_CONN` support (default off, sending `flags = 0` in
  `FCGI_BEGIN_REQUEST`; `flags = 1` when enabled on client or `Request`).
  `SimpleClientFactory` remains backward-compatible with `KeepConn = false`.
- `client.go`, `writeRequest` / `readResponse` / `Do` / `ResponsePipe`:
  validate response record `requestId` and `FCGI_END_REQUEST`
  `protocolStatus == FCGI_REQUEST_COMPLETE (0)`, record wire-level errors and
  whether any record was received before closing the pipes, and expose
  `Reusable()`, `Detach()`, `CleanEnd()`, `GotRecord()`,
  `WriteErrBeforeBody()`, `AppStatus()`, and `ProtocolStatus()` so callers
  can safely pool persistent FastCGI connections without poisoning.
