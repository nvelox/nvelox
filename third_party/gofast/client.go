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

// client is the default implementation of Client
type client struct {
	mu     sync.Mutex // nvelox: protects closed against concurrent Do/Close
	closed bool       // nvelox: marks Close without nil'ing c.conn while Do goroutines run
	conn   *conn
	ids    *idPool
}

// writeRequest writes params and stdin to the FastCGI application
func (c *client) writeRequest(conn *conn, reqID uint16, req *Request) (err error) {

	// end request whenever the function block ends
	defer func() {
		if err != nil {
			// abort the request if there is any error
			// in previous request writing process.
			conn.writeAbortRequest(reqID)
			return
		}
	}()

	// write request header with specified role
	err = conn.writeBeginRequest(reqID, req.Role, 1)
	if err != nil {
		return
	}
	err = conn.writePairs(typeParams, reqID, req.Params)
	if err != nil {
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

// readResponse read the FastCGI stdout and stderr, then write
// to the response pipe. Protocol error will also be written
// to the error writer in ResponsePipe.
func (c *client) readResponse(ctx context.Context, conn *conn, resp *ResponsePipe, req *Request) (err error) {

	var rec record
	done := make(chan int)

	// readloop in goroutine
	go func(rwc io.ReadWriteCloser) {
	readLoop:
		for {
			if err := rec.read(rwc); err != nil {
				break
			}

			// different output type for different stream
			switch rec.h.Type {
			case typeStdout:
				resp.stdOutWriter.Write(rec.content())
			case typeStderr:
				resp.stdErrWriter.Write(rec.content())
			case typeEndRequest:
				break readLoop
			default:
				err := fmt.Sprintf("unexpected type %#v in readLoop", rec.h.Type)
				resp.stdErrWriter.Write([]byte(err))
			}
		}
		close(done)
	}(conn.rwc)

	select {
	case <-ctx.Done():
		// do nothing, let client.Do handle
		err = fmt.Errorf("gofast: timeout or canceled")
	case <-done:
		// do nothing and end the function
	}
	return
}

// Do implements Client.Do
func (c *client) Do(req *Request) (resp *ResponsePipe, err error) {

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
	// nvelox: snapshot conn under c.mu so concurrent Close cannot race or nil c.conn.
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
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

	// Run read and write in parallel.
	// Note: Specification never said "write before read".

	// write the request through request pipe
	go func() {
		if err := c.writeRequest(conn, reqID, req); err != nil {
			rwError <- err
		}
		wg.Done()
	}()

	// get response from client and write through response pipe
	go func() {
		if err := c.readResponse(ctx, conn, resp, req); err != nil {
			rwError <- err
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
func (c *client) Close() (err error) {
	// nvelox: guard with c.mu and mark closed instead of nil'ing c.conn so
	// concurrent Do() goroutines never race or dereference nil.
	c.mu.Lock()
	if c.closed || c.conn == nil {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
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
		c = &client{
			conn: newConn(conn),
			ids:  newIDs(),
		}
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
	// nvelox: set when reading the HTTP request body fails with *http.MaxBytesError.
	mu       sync.Mutex
	tooLarge *http.MaxBytesError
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
