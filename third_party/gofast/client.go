// Copyright 2016 Yeung Shu Hung and The Go Authors.
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file implements the web server side for FastCGI
// as specified in http://www.mit.edu/~yandros/doc/specs/fcgi-spec.html

// A part of this file is from golang package net/http/cgi,
// in particular https://golang.org/src/net/http/cgi/host.go

package gofast

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Role for fastcgi application in spec
type Role uint16

// Roles specified in the fastcgi spec
const (
	RoleResponder Role = iota + 1
	RoleAuthorizer
	RoleFilter

	MaxRequestID = ^uint16(0)
)

// NewRequest returns a standard FastCGI request
// with a unique request ID allocted by the client
func NewRequest(r *http.Request) (req *Request) {
	req = &Request{
		Raw:    r,
		Role:   RoleResponder,
		Params: make(map[string]string),
	}

	// if no http request, return here
	if r == nil {
		return
	}

	// pass body (io.ReadCloser) to stdio
	req.Stdin = r.Body
	return
}

// Request hold information of a standard
// FastCGI request
type Request struct {
	Raw      *http.Request
	Role     Role
	Params   map[string]string
	Stdin    io.ReadCloser
	Data     io.ReadCloser
	KeepConn bool
}

type idPool struct {
	IDs uint16

	Used *sync.Map
	Lock *sync.Mutex
}

// AllocID implements Client.AllocID
func (p *idPool) Alloc() uint16 {
	p.Lock.Lock()
next:
	idx := p.IDs
	if idx == MaxRequestID {
		// reset
		p.IDs = 0
	}
	p.IDs++

	if _, inuse := p.Used.Load(idx); inuse {
		// Allow other go-routine to take priority
		// to prevent spinlock here
		runtime.Gosched()
		goto next
	}

	p.Used.Store(idx, struct{}{})
	p.Lock.Unlock()

	return idx
}

// ReleaseID implements Client.ReleaseID
func (p *idPool) Release(id uint16) {
	p.Used.Delete(id)
}

func newIDs() *idPool {
	return &idPool{
		Used: new(sync.Map),
		Lock: new(sync.Mutex),
		IDs:  uint16(1),
	}
}

// SimpleClient is the default implementation of Client.
// nvelox: exported to support opt-in FCGI_KEEP_CONN connection reuse
// (SetKeepConn, Reusable, Detach) while keeping SimpleClientFactory and
// Client backward-compatible.
type SimpleClient struct {
	mu       sync.Mutex // nvelox: protects closed, keepConn, reusable against concurrent Do/Close
	closed   bool       // nvelox: marks Close/Detach without nil'ing c.conn while Do goroutines run
	keepConn bool       // nvelox: when true, sends FCGI_KEEP_CONN=1 in FCGI_BEGIN_REQUEST
	reusable bool       // nvelox: true after a clean FCGI_KEEP_CONN exchange ending with FCGI_REQUEST_COMPLETE
	conn     *conn
	ids      *idPool
}

// NewClient wraps rwc in a SimpleClient with FCGI_KEEP_CONN disabled (default).
// nvelox: explicit constructor for SimpleClient.
func NewClient(rwc io.ReadWriteCloser) *SimpleClient {
	return &SimpleClient{
		conn: newConn(rwc),
		ids:  newIDs(),
	}
}

// NewKeepConnClient wraps rwc in a SimpleClient with FCGI_KEEP_CONN enabled.
// nvelox: opt-in constructor for persistent FastCGI connections.
func NewKeepConnClient(rwc io.ReadWriteCloser) *SimpleClient {
	return &SimpleClient{
		keepConn: true,
		conn:     newConn(rwc),
		ids:      newIDs(),
	}
}

// SetKeepConn configures whether FCGI_BEGIN_REQUEST sends FCGI_KEEP_CONN (1)
// or 0. Default is false.
// nvelox: opt-in keepalive toggle on SimpleClient.
func (c *SimpleClient) SetKeepConn(keep bool) {
	c.mu.Lock()
	c.keepConn = keep
	if !keep {
		c.reusable = false
	}
	c.mu.Unlock()
}

// KeepConn reports whether FCGI_KEEP_CONN mode is enabled on c.
// nvelox: query keepalive setting on SimpleClient.
func (c *SimpleClient) KeepConn() bool {
	c.mu.Lock()
	keep := c.keepConn
	c.mu.Unlock()
	return keep
}

// Reusable reports whether the most recently completed exchange on c sent
// FCGI_KEEP_CONN=1 and finished cleanly (FCGI_END_REQUEST with
// FCGI_REQUEST_COMPLETE and zero transport, framing, or context errors),
// leaving the underlying connection safe to return to a pool.
// nvelox: zero-poisoning gate for FastCGI connection pooling.
func (c *SimpleClient) Reusable() bool {
	c.mu.Lock()
	ok := c.reusable && !c.closed
	c.mu.Unlock()
	return ok
}

// Detach relinquishes ownership of the underlying connection without closing
// it, marking c closed so subsequent Close calls are no-ops and no further Do
// calls can run on c. Returns true if c was open and is now detached, or false
// if Close or Detach already ran.
// nvelox: prevents Close from closing a connection being returned to a pool.
func (c *SimpleClient) Detach() bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	c.closed = true
	c.reusable = false
	c.mu.Unlock()
	return true
}

// writeRequest writes params and stdin to the FastCGI application
func (c *SimpleClient) writeRequest(conn *conn, reqID uint16, req *Request, keepConn bool) (err error, beforeBody bool) {

	// end request whenever the function block ends
	defer func() {
		if err != nil {
			// abort the request if there is any error
			// in previous request writing process.
			conn.writeAbortRequest(reqID)
			return
		}
	}()

	// nvelox: honor keepConn (FCGI_KEEP_CONN = 1 per FastCGI 1.0 §5.1) instead
	// of unconditionally sending flags=1.
	var flags uint8
	if keepConn {
		flags = flagKeepConn
	}

	// write request header with specified role
	err = conn.writeBeginRequest(reqID, req.Role, flags)
	if err != nil {
		beforeBody = true
		return
	}
	err = conn.writePairs(typeParams, reqID, req.Params)
	if err != nil {
		beforeBody = true
		return
	}

	// write the stdin stream
	stdinWriter := newWriter(conn, typeStdin, reqID)
	if req.Stdin != nil {
		defer req.Stdin.Close()
		// nvelox: 32 KiB stdin read buffer (was 1 KiB) and do not abort on
		// valid io.Reader (0, nil) returns.
		p := make([]byte, 32<<10)
		var count int
		for {
			count, err = req.Stdin.Read(p)
			if count > 0 {
				var werr error
				_, werr = stdinWriter.Write(p[:count])
				if werr != nil {
					err = werr
					stdinWriter.Close()
					return
				}
			}
			if err == io.EOF {
				err = nil
				break
			}
			if err != nil {
				stdinWriter.Close()
				return
			}
		}
	}
	if err = stdinWriter.Close(); err != nil {
		return
	}

	// for filter role, also add the data stream
	if req.Role == RoleFilter {
		// write the data stream
		dataWriter := newWriter(conn, typeData, reqID)
		defer req.Data.Close()
		// nvelox: 32 KiB read buffer and handle (0, nil) reads per io.Reader contract.
		p := make([]byte, 32<<10)
		var count int
		for {
			count, err = req.Data.Read(p)
			if count > 0 {
				var werr error
				_, werr = dataWriter.Write(p[:count])
				if werr != nil {
					err = werr
					return
				}
			}
			if err == io.EOF {
				err = nil
				break
			}
			if err != nil {
				return
			}
		}
		if err = dataWriter.Close(); err != nil {
			return
		}
	}
	return
}

// nvelox: readResult summarizes wire-level framing outcome from readResponse.
type readResult struct {
	gotRecord      bool
	gotEndRequest  bool
	appStatus      uint32
	protocolStatus uint8
	protocolErr    bool
}

// readResponse read the FastCGI stdout and stderr, then write
// to the response pipe. Protocol error will also be written
// to the error writer in ResponsePipe.
func (c *SimpleClient) readResponse(ctx context.Context, conn *conn, resp *ResponsePipe, reqID uint16) (err error, res readResult) {

	var rec record
	done := make(chan readResult, 1)

	// readloop in goroutine
	go func(rwc io.ReadWriteCloser) {
		var r readResult
	readLoop:
		for {
			if rerr := rec.read(rwc); rerr != nil {
				r.protocolErr = true
				break
			}
			// nvelox: mark receipt of a valid FastCGI record immediately
			// (before writing to stdout/stderr pipes) so downstream callers
			// know the upstream began answering on this connection.
			r.gotRecord = true
			resp.markGotRecord()

			if rec.h.ID != reqID {
				r.protocolErr = true
				msg := fmt.Sprintf("unexpected request ID %d (want %d) in readLoop", rec.h.ID, reqID)
				_, _ = resp.stdErrWriter.Write([]byte(msg))
				break readLoop
			}

			// different output type for different stream
			switch rec.h.Type {
			case typeStdout:
				if _, werr := resp.stdOutWriter.Write(rec.content()); werr != nil {
					r.protocolErr = true
					break readLoop
				}
			case typeStderr:
				if _, werr := resp.stdErrWriter.Write(rec.content()); werr != nil {
					r.protocolErr = true
					break readLoop
				}
			case typeEndRequest:
				// nvelox: parse FCGI_END_REQUEST body to validate length and protocolStatus.
				var er endRequest
				if perr := er.read(rec.content()); perr != nil {
					r.protocolErr = true
				} else {
					r.gotEndRequest = true
					r.appStatus = er.appStatus
					r.protocolStatus = er.protocolStatus
				}
				break readLoop
			default:
				r.protocolErr = true
				msg := fmt.Sprintf("unexpected type %#v in readLoop", rec.h.Type)
				_, _ = resp.stdErrWriter.Write([]byte(msg))
			}
		}
		done <- r
	}(conn.rwc)

	select {
	case <-ctx.Done():
		// do nothing, let client.Do handle
		err = fmt.Errorf("gofast: timeout or canceled")
		res.protocolErr = true
	case res = <-done:
		// do nothing and end the function
	}
	return
}

// Do implements Client.Do
func (c *SimpleClient) Do(req *Request) (resp *ResponsePipe, err error) {

	// validate the request
	// if role is a filter, it has to have Data stream
	if req.Role == RoleFilter {
		// validate the request
		if req.Data == nil {
			err = fmt.Errorf("filter request requires a data stream")
		} else if _, ok := req.Params["FCGI_DATA_LAST_MOD"]; !ok {
			err = fmt.Errorf("filter request requires param FCGI_DATA_LAST_MOD")
		} else if _, err = strconv.ParseUint(req.Params["FCGI_DATA_LAST_MOD"], 10, 32); err != nil {
			err = fmt.Errorf("invalid parsing FCGI_DATA_LAST_MOD (%s)", err)
		} else if _, ok := req.Params["FCGI_DATA_LENGTH"]; !ok {
			err = fmt.Errorf("filter request requires param FCGI_DATA_LENGTH")
		} else if _, err = strconv.ParseUint(req.Params["FCGI_DATA_LENGTH"], 10, 32); err != nil {
			err = fmt.Errorf("invalid parsing FCGI_DATA_LENGTH (%s)", err)
		}

		// if invalid, end the response stream and return
		if err != nil {
			return
		}
	}

	// check if connection exists
	// nvelox: snapshot conn and keepConn under c.mu so concurrent Close cannot
	// race or nil c.conn, and reset reusable while the new exchange is in flight.
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	keepConn := c.keepConn || req.KeepConn
	c.reusable = false
	c.mu.Unlock()
	if closed || conn == nil {
		err = fmt.Errorf("client connection has been closed")
		return
	}

	// allocate request ID
	reqID := c.ids.Alloc()

	// create response pipe
	resp = NewResponsePipe()
	rwError, allDone := make(chan error), make(chan int)

	// if there is a raw request, use the context deadline
	var ctx context.Context
	if req.Raw != nil {
		ctx = req.Raw.Context()
	} else {
		ctx = context.TODO()
	}

	// wait group to wait for both read and write to end
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		wg.Wait()
		close(allDone)
	}()

	// nvelox: track per-direction outcomes; disjoint goroutines write before
	// wg.Done() and the cleanup goroutine reads after <-allDone.
	var (
		writeErr        error
		writeBeforeBody bool
		readCtxErr      error
		readRes         readResult
	)

	// Run read and write in parallel.
	// Note: Specification never said "write before read".

	// write the request through request pipe
	go func() {
		writeErr, writeBeforeBody = c.writeRequest(conn, reqID, req, keepConn)
		if writeErr != nil {
			rwError <- writeErr
		}
		wg.Done()
	}()

	// get response from client and write through response pipe
	go func() {
		readCtxErr, readRes = c.readResponse(ctx, conn, resp, reqID)
		if readCtxErr != nil {
			rwError <- readCtxErr
		}
		wg.Done()
	}()

	// do not block the return of client.Do
	// and return the response pipes
	// (or else would be block by the response pipes not being used)
	go func() {
		// wait until context deadline
		// or until writeError is not blocked.
	loop:
		for {
			select {
			case err := <-rwError:
				// nvelox: detect *http.MaxBytesError from r.Body.Read instead of
				// piping it to stderr so writeResponse / the caller can answer 413.
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					resp.setTooLarge(mbe)
					continue
				}
				// pass the read / write error to error stream
				resp.stdErrWriter.Write([]byte(err.Error()))
				continue
			case <-allDone:
				break loop
				// do nothing
			}
		}

		// nvelox: record exchange outcome and connection reusability before
		// releasing reqID and closing pipes (which unblocks WriteTo).
		clean := keepConn &&
			writeErr == nil &&
			readCtxErr == nil &&
			!readRes.protocolErr &&
			readRes.gotEndRequest &&
			readRes.protocolStatus == statusRequestComplete

		resp.setOutcome(clean, writeBeforeBody, readRes)

		c.mu.Lock()
		if !c.closed {
			c.reusable = clean
		}
		c.mu.Unlock()

		// clean up
		c.ids.Release(reqID)
		resp.Close()
		close(rwError)
	}()
	return
}

// Close implements Client.Close
// If the inner connection has been closed before,
// this method would do nothing and return nil
func (c *SimpleClient) Close() (err error) {
	// nvelox: guard with c.mu and mark closed instead of nil'ing c.conn so
	// concurrent Do() goroutines never race or dereference nil.
	c.mu.Lock()
	if c.closed || c.conn == nil {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.reusable = false
	conn := c.conn
	c.mu.Unlock()
	return conn.Close()
}

// Client is a client interface of FastCGI
// application process through given
// connection (net.Conn)
type Client interface {

	// Do  a proper FastCGI request.
	// Returns the response streams (stdout and stderr)
	// and the request validation error.
	//
	// Note: protocol error will be written to the stderr
	// stream in the ResponsePipe.
	Do(req *Request) (resp *ResponsePipe, err error)

	// Close the underlying connection
	Close() error
}

// ConnFactory creates new network connections
// to the FPM application
type ConnFactory func() (net.Conn, error)

// SimpleConnFactory creates the simplest ConnFactory implementation.
func SimpleConnFactory(network, address string) ConnFactory {
	return func() (net.Conn, error) {
		return net.Dial(network, address)
	}
}

// ClientFactory creates new FPM client with proper connection
// to the FPM application.
type ClientFactory func() (Client, error)

// SimpleClientFactory returns a ClientFactory implementation
// with the given ConnFactory.
func SimpleClientFactory(connFactory ConnFactory) ClientFactory {
	return func() (c Client, err error) {
		// connect to given network address
		conn, err := connFactory()
		if err != nil {
			return
		}

		// create client
		c = NewClient(conn)
		return
	}
}

// NewResponsePipe returns an initialized new ResponsePipe struct
func NewResponsePipe() (p *ResponsePipe) {
	p = new(ResponsePipe)
	p.stdOutReader, p.stdOutWriter = io.Pipe()
	p.stdErrReader, p.stdErrWriter = io.Pipe()
	return
}

// ResponsePipe contains readers and writers that handles
// all FastCGI output streams
type ResponsePipe struct {
	stdOutReader io.Reader
	stdOutWriter io.WriteCloser
	stdErrReader io.Reader
	stdErrWriter io.WriteCloser
	// nvelox: exchange status and error metadata guarded by mu.
	mu             sync.Mutex
	tooLarge       *http.MaxBytesError
	gotRecord      bool
	cleanEnd       bool
	writePreBody   bool
	appStatus      uint32
	protocolStatus uint8
}

func (pipes *ResponsePipe) setTooLarge(mbe *http.MaxBytesError) {
	pipes.mu.Lock()
	pipes.tooLarge = mbe
	pipes.mu.Unlock()
}

func (pipes *ResponsePipe) getTooLarge() *http.MaxBytesError {
	pipes.mu.Lock()
	mbe := pipes.tooLarge
	pipes.mu.Unlock()
	return mbe
}

func (pipes *ResponsePipe) markGotRecord() {
	pipes.mu.Lock()
	pipes.gotRecord = true
	pipes.mu.Unlock()
}

func (pipes *ResponsePipe) setOutcome(clean, writePreBody bool, res readResult) {
	pipes.mu.Lock()
	pipes.cleanEnd = clean
	pipes.writePreBody = writePreBody
	if res.gotRecord {
		pipes.gotRecord = true
	}
	pipes.appStatus = res.appStatus
	pipes.protocolStatus = res.protocolStatus
	pipes.mu.Unlock()
}

// GotRecord reports whether at least one valid FastCGI record was read from
// the upstream for this exchange.
// nvelox: distinguishes stale closed connections from empty upstream replies.
func (pipes *ResponsePipe) GotRecord() bool {
	pipes.mu.Lock()
	got := pipes.gotRecord
	pipes.mu.Unlock()
	return got
}

// CleanEnd reports whether the exchange sent FCGI_KEEP_CONN=1 and completed
// cleanly with FCGI_END_REQUEST (protocolStatus == FCGI_REQUEST_COMPLETE) and
// zero read, write, framing, or context errors.
// nvelox: connection-reuse check on ResponsePipe.
func (pipes *ResponsePipe) CleanEnd() bool {
	pipes.mu.Lock()
	clean := pipes.cleanEnd
	pipes.mu.Unlock()
	return clean
}

// WriteErrBeforeBody reports whether writing FCGI_BEGIN_REQUEST or FCGI_PARAMS
// failed before any request body byte was read.
// nvelox: enables safe retry on stale pooled connections.
func (pipes *ResponsePipe) WriteErrBeforeBody() bool {
	pipes.mu.Lock()
	v := pipes.writePreBody
	pipes.mu.Unlock()
	return v
}

// AppStatus returns the application status from FCGI_END_REQUEST (0 if none).
// nvelox: exposes FCGI_END_REQUEST appStatus.
func (pipes *ResponsePipe) AppStatus() uint32 {
	pipes.mu.Lock()
	v := pipes.appStatus
	pipes.mu.Unlock()
	return v
}

// ProtocolStatus returns the protocol status from FCGI_END_REQUEST (0 if none).
// nvelox: exposes FCGI_END_REQUEST protocolStatus.
func (pipes *ResponsePipe) ProtocolStatus() uint8 {
	pipes.mu.Lock()
	v := pipes.protocolStatus
	pipes.mu.Unlock()
	return v
}

// Close close all writers
func (pipes *ResponsePipe) Close() {
	pipes.stdOutWriter.Close()
	pipes.stdErrWriter.Close()
}

// WriteTo writes the given output into http.ResponseWriter
func (pipes *ResponsePipe) WriteTo(rw http.ResponseWriter, ew io.Writer) (err error) {
	chErr := make(chan error, 2)
	defer close(chErr)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		chErr <- pipes.writeResponse(rw)
		wg.Done()
	}()
	go func() {
		chErr <- pipes.writeError(ew)
		wg.Done()
	}()

	wg.Wait()
	for i := 0; i < 2; i++ {
		if err = <-chErr; err != nil {
			return
		}
	}
	return
}

func (pipes *ResponsePipe) writeError(w io.Writer) (err error) {
	_, err = io.Copy(w, pipes.stdErrReader)
	if err != nil {
		err = fmt.Errorf("gofast: copy error: %v", err.Error())
	}
	return
}

// nvelox: maxResponseHead bounds a response head, each of its lines
// included: 64 KiB, as nvelox's event loops take from an HTTP backend.
const maxResponseHead = 64 << 10

// writeTo writes the given output into http.ResponseWriter
func (pipes *ResponsePipe) writeResponse(w http.ResponseWriter) (err error) {
	linebody := bufio.NewReaderSize(pipes.stdOutReader, 1024)

	// nvelox: whatever ends the response early, read the rest of stdout.
	// The connection's read loop writes stdout into this pipe and reaches
	// the end of the request only once all of it is read; without this, a
	// response head refused below kept the request (and WriteTo, waiting on
	// stderr) open until the client went away.
	defer func() {
		if err != nil {
			io.Copy(io.Discard, linebody)
		}
	}()

	headers := make(http.Header)
	statusCode := 0
	headerLines := 0
	sawBlankLine := false
	headSize := 0 // nvelox: the bytes of the head read so far

	for {
		var line []byte
		var isPrefix bool
		line, isPrefix, err = linebody.ReadLine()
		// nvelox: a line longer than the reader's 1 KiB buffer is read in
		// parts while the head stays within maxResponseHead; v0.8.0
		// refused any line over 1 KiB.
		if isPrefix && err == nil {
			long := append([]byte(nil), line...)
			for isPrefix && err == nil && headSize+len(long) <= maxResponseHead {
				line, isPrefix, err = linebody.ReadLine()
				long = append(long, line...)
			}
			line = long
		}
		headSize += len(line) + 2
		if isPrefix || headSize > maxResponseHead {
			w.WriteHeader(http.StatusInternalServerError)
			err = fmt.Errorf("gofast: response head over %d bytes", maxResponseHead)
			return
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			err = fmt.Errorf("gofast: error reading headers: %v", err)
			return
		}
		if len(line) == 0 {
			sawBlankLine = true
			break
		}
		headerLines++
		parts := strings.SplitN(string(line), ":", 2)
		if len(parts) < 2 {
			w.WriteHeader(http.StatusInternalServerError) // nvelox: as for the other refused heads
			err = fmt.Errorf("gofast: bogus header line: %s", string(line))
			return
		}
		header, val := parts[0], parts[1]
		header = strings.TrimSpace(header)
		val = strings.TrimSpace(val)
		switch {
		case strings.EqualFold(header, "Status"): // nvelox: CGI header names are case-insensitive
			if len(val) < 3 {
				w.WriteHeader(http.StatusInternalServerError) // nvelox: as for the other refused heads
				err = fmt.Errorf("gofast: bogus status (short): %q", val)
				return
			}
			var code int
			code, err = strconv.Atoi(val[0:3])
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError) // nvelox: as for the other refused heads
				err = fmt.Errorf("gofast: bogus status: %q\nline was %q",
					val, line)
				return
			}
			statusCode = code
		default:
			headers.Add(header, val)
		}
	}
	if headerLines == 0 || !sawBlankLine {
		// nvelox: if the request body exceeded max_body_size, answer 413 instead of 500.
		if mbe := pipes.getTooLarge(); mbe != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			err = mbe
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		err = fmt.Errorf("gofast: no headers")
		return
	}

	if loc := headers.Get("Location"); loc != "" {
		/*
			if strings.HasPrefix(loc, "/") && h.PathLocationHandler != nil {
				h.handleInternalRedirect(rw, req, loc)
				return
			}
		*/
		if statusCode == 0 {
			statusCode = http.StatusFound
		}
	}

	if statusCode == 0 && headers.Get("Content-Type") == "" {
		w.WriteHeader(http.StatusInternalServerError)
		err = fmt.Errorf("gofast: missing required Content-Type in headers")
		return
	}

	if statusCode == 0 {
		statusCode = http.StatusOK
	}

	// nvelox: strip RFC 9110 hop-by-hop headers (and any header nominated by
	// Connection) before forwarding the FastCGI response headers to the client.
	removeHopByHopHeaders(headers)

	// Copy headers to rw's headers, after we've decided not to
	// go into handleInternalRedirect, which won't want its rw
	// headers to have been touched.
	for k, vv := range headers {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}

	w.WriteHeader(statusCode)

	_, err = io.Copy(w, linebody)
	if err != nil {
		err = fmt.Errorf("gofast: copy error: %v", err)
	}
	return
}

// nvelox: RFC 9110 hop-by-hop response headers stripped from FastCGI responses.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

// ClientFunc is a function wrapper of a Client interface
// shortcut implementation. Mainly for testing and development
// purpose.
type ClientFunc func(req *Request) (resp *ResponsePipe, err error)

// Do implements Client.Do
func (c ClientFunc) Do(req *Request) (resp *ResponsePipe, err error) {
	return c(req)
}

// Close implements Client.Close
func (c ClientFunc) Close() error {
	return nil
}
