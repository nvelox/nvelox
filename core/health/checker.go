package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
	"nvelox/proxy"

	"github.com/pires/go-proxyproto"
)

const (
	grpcHealthCheckPath    = "/grpc.health.v1.Health/Check"
	maxGRPCHealthRespBytes = 64 * 1024
	grpcStatusServing      = 1
)

// Checker manages health checks for a backend pool.
type Checker struct {
	Config  config.HealthCheckConfig
	Backend *config.Backend

	// Servers, when non-nil, returns the current list of backend server
	// addresses to probe (e.g., balancer.Servers() for DNS-discovered pools).
	// Falls back to Backend.Servers when nil.
	Servers func() []string

	// TLSConfig, when non-nil (or when Backend.BackendTLS.Enabled is true),
	// causes HTTP health checks to probe over https:// using TLS.
	TLSConfig *tls.Config

	// Status map: server_ip -> is_healthy
	mu     sync.Mutex
	status map[string]bool

	OnStatusChange func(server string, healthy bool)

	stopCh   chan struct{}
	stopOnce sync.Once

	// proxyOnce / proxyTransport: custom HTTP transport used for send_proxy_v2
	// and/or TLS health probes.
	proxyOnce      sync.Once
	proxyTransport *http.Transport
	transportErr   error

	// grpcOnce / grpcTransport: dedicated HTTP/2 transport (h2c or TLS h2)
	// used for active gRPC health probes.
	grpcOnce         sync.Once
	grpcTransport    *http.Transport
	grpcTransportErr error
}

// localProxyHeader is a PROXY protocol v2 header with the LOCAL command: the
// sender speaks for itself, there is no client to name. A backend with
// send_proxy_v2 expects a PROXY header at the start of every connection, so
// its HTTP health checks send this one: without it the check's request
// would be read as a connection that broke the protocol and fail, however
// healthy the server is.
//
// A TCP check sends nothing, with or without send_proxy_v2: it connects
// and closes, which every server takes as a connection that brought
// nothing. A header there would make a server that serves LOCAL
// connections (another nvelox that trusts this one as a relay does) open a
// session for each check: a backend connection and an access record,
// every interval.
var localProxyHeader = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00, 0x00}

// writeLocalProxyHeader writes a PROXY protocol v2 LOCAL header to conn,
// signing it with Backend.SendProxyKey (v2 connection-bound HMAC) when set.
func (c *Checker) writeLocalProxyHeader(ctx context.Context, conn net.Conn) error {
	hdrBytes := localProxyHeader
	if c.Backend != nil && len(c.Backend.SendProxyKey) > 0 {
		hdr := &proxyproto.Header{
			Version:           2,
			Command:           proxyproto.LOCAL,
			TransportProtocol: proxyproto.UNSPEC,
		}
		if err := proxy.SignHeaderFrom(hdr, c.Backend.SendProxyKey, time.Now(), proxy.RelayEnds(conn.LocalAddr(), conn.RemoteAddr())); err != nil {
			return err
		}
		formatted, err := hdr.Format()
		if err != nil {
			return err
		}
		hdrBytes = formatted
	}
	if d, ok := ctx.Deadline(); ok {
		conn.SetWriteDeadline(d)
	}
	_, err := conn.Write(hdrBytes)
	conn.SetWriteDeadline(time.Time{})
	return err
}

// sendsProxy reports whether the backend's connections start with a PROXY
// header.
func (c *Checker) sendsProxy() bool { return c.Backend != nil && c.Backend.SendProxyV2 }

// useTLS reports whether HTTP checks must speak HTTPS.
func (c *Checker) useTLS() bool {
	return c.TLSConfig != nil ||
		(c.Backend != nil && c.Backend.BackendTLS.Enabled) ||
		c.Config.Active.Type == "https"
}

func (c *Checker) backendName() string {
	if c.Backend != nil {
		return c.Backend.Name
	}
	return ""
}

// SetServersFunc sets a dynamic provider of backend server addresses to probe.
// Must be called before Start.
func (c *Checker) SetServersFunc(fn func() []string) {
	c.Servers = fn
}

// SetTLSConfig sets the TLS configuration for HTTPS health checks.
// Must be called before Start.
func (c *Checker) SetTLSConfig(cfg *tls.Config) {
	c.TLSConfig = cfg
}

func NewChecker(cfg config.HealthCheckConfig, backend *config.Backend) *Checker {
	return &Checker{
		Config:  cfg,
		Backend: backend,
		status:  make(map[string]bool),
		stopCh:  make(chan struct{}),
	}
}

func (c *Checker) Start() {
	if c.Config.Active.Interval == "" {
		return // No active checks
	}

	interval, err := time.ParseDuration(c.Config.Active.Interval)
	if err != nil || interval <= 0 {
		logging.Error("[Health] Invalid interval %q: %v", c.Config.Active.Interval, err)
		return
	}

	go c.loop(interval)
}

func (c *Checker) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
		c.proxyOnce.Do(func() {}) // no transport is made from here on
		if t := c.proxyTransport; t != nil {
			t.CloseIdleConnections()
		}
		c.grpcOnce.Do(func() {}) // no gRPC transport is made from here on
		if t := c.grpcTransport; t != nil {
			t.CloseIdleConnections()
		}
	})
}

func (c *Checker) loop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	logging.Info("[Health] Started active check for %s every %v", c.backendName(), interval)

	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.checkAll()
		}
	}
}

func (c *Checker) servers() []string {
	if c.Servers != nil {
		return c.Servers()
	}
	if c.Backend != nil {
		return c.Backend.Servers
	}
	return nil
}

func (c *Checker) checkAll() {
	var wg sync.WaitGroup
	for _, srv := range c.servers() {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			healthy := c.probe(addr)
			c.updateStatus(addr, healthy)
		}(srv)
	}
	wg.Wait()
}

func (c *Checker) probe(addr string) bool {
	timeout, _ := time.ParseDuration(c.Config.Active.Timeout)
	if timeout <= 0 {
		timeout = 1 * time.Second
	}

	switch c.Config.Active.Type {
	case "http", "https":
		return c.checkHTTP(addr, timeout)
	case "grpc":
		return c.checkGRPC(addr, timeout)
	default:
		return c.checkTCP(addr, timeout)
	}
}

func (c *Checker) checkTCP(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func buildBackendTLS(cfg config.BackendTLSConfig) (*tls.Config, error) {
	t := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.ServerName,
	}
	if cfg.Insecure {
		t.InsecureSkipVerify = true
	} else if cfg.CACert != "" {
		pool, err := config.LoadCertPool(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("load backend_tls ca_cert: %w", err)
		}
		t.RootCAs = pool
	}
	if (cfg.ClientCert != "") != (cfg.ClientKey != "") {
		return nil, fmt.Errorf("backend_tls: client_cert and client_key must both be set")
	}
	if cfg.ClientCert != "" {
		cert, err := config.LoadKeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load backend_tls client cert: %w", err)
		}
		t.Certificates = []tls.Certificate{cert}
	}
	return t, nil
}

// httpTransport returns the transport of the backend's HTTP/HTTPS checks: the
// default one for plain HTTP, or a dedicated transport configured with TLS
// and/or a PROXY protocol v2 LOCAL header dialer.
func (c *Checker) httpTransport() (http.RoundTripper, bool) {
	needProxy := c.sendsProxy()
	needTLS := c.useTLS()
	if !needProxy && !needTLS {
		return http.DefaultTransport, true
	}
	c.proxyOnce.Do(func() {
		t := http.DefaultTransport.(*http.Transport).Clone()
		if needTLS {
			if c.TLSConfig != nil {
				t.TLSClientConfig = c.TLSConfig.Clone()
			} else if c.Backend != nil && c.Backend.BackendTLS.Enabled {
				tlsCfg, err := buildBackendTLS(c.Backend.BackendTLS)
				if err != nil {
					c.transportErr = err
					logging.Error("[Health] Backend %s TLS config error: %v", c.backendName(), err)
					return
				}
				t.TLSClientConfig = tlsCfg
			} else {
				t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
		}
		if needProxy {
			dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if err := c.writeLocalProxyHeader(ctx, conn); err != nil {
					conn.Close()
					return nil, err
				}
				return conn, nil
			}
		}
		c.proxyTransport = t
	})
	if c.transportErr != nil || c.proxyTransport == nil {
		return nil, false // stopped before first check or invalid TLS config
	}
	return c.proxyTransport, true
}

func (c *Checker) checkHTTP(addr string, timeout time.Duration) bool {
	tr, ok := c.httpTransport()
	if !ok {
		return false
	}
	client := http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	scheme := "http"
	if c.useTLS() {
		scheme = "https"
	}
	url := scheme + "://" + addr + c.Config.Active.Path
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// grpcHTTPTransport returns the dedicated HTTP/2 transport for gRPC health
// probes: prior-knowledge h2c when TLS is disabled, or TLS HTTP/2 (h2) when
// BackendTLS or TLSConfig is set.
func (c *Checker) grpcHTTPTransport() (http.RoundTripper, bool) {
	needProxy := c.sendsProxy()
	needTLS := c.useTLS()
	c.grpcOnce.Do(func() {
		t := http.DefaultTransport.(*http.Transport).Clone()
		p := new(http.Protocols)
		if needTLS {
			p.SetHTTP2(true)
			if c.TLSConfig != nil {
				t.TLSClientConfig = c.TLSConfig.Clone()
			} else if c.Backend != nil && c.Backend.BackendTLS.Enabled {
				tlsCfg, err := buildBackendTLS(c.Backend.BackendTLS)
				if err != nil {
					c.grpcTransportErr = err
					logging.Error("[Health] Backend %s gRPC TLS config error: %v", c.backendName(), err)
					return
				}
				t.TLSClientConfig = tlsCfg
			} else {
				t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			if len(t.TLSClientConfig.NextProtos) == 0 {
				t.TLSClientConfig.NextProtos = []string{"h2"}
			}
		} else {
			p.SetUnencryptedHTTP2(true)
		}
		t.Protocols = p
		if needProxy {
			dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if err := c.writeLocalProxyHeader(ctx, conn); err != nil {
					conn.Close()
					return nil, err
				}
				return conn, nil
			}
		}
		c.grpcTransport = t
	})
	if c.grpcTransportErr != nil || c.grpcTransport == nil {
		return nil, false
	}
	return c.grpcTransport, true
}

// encodeGRPCHealthRequest encodes a grpc.health.v1.HealthCheckRequest inside
// an uncompressed 5-byte gRPC Length-Prefixed-Message frame.
func encodeGRPCHealthRequest(service string) []byte {
	var msg []byte
	if service != "" {
		// field 1 (service), wire type 2 (LEN) => tag 0x0a
		msg = make([]byte, 0, 1+binary.MaxVarintLen64+len(service))
		msg = append(msg, 0x0a)
		msg = binary.AppendUvarint(msg, uint64(len(service)))
		msg = append(msg, service...)
	}
	frame := make([]byte, 5+len(msg))
	frame[0] = 0 // uncompressed
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(msg)))
	copy(frame[5:], msg)
	return frame
}

// decodeGRPCHealthServing verifies an uncompressed gRPC response frame and
// decodes protobuf grpc.health.v1.HealthCheckResponse, returning true iff
// field 1 (status) decodes to SERVING (1). Unknown protobuf fields are skipped
// cleanly; truncated, compressed, or malformed responses return false.
func decodeGRPCHealthServing(body []byte) bool {
	if len(body) < 5 {
		return false
	}
	if body[0] != 0 { // compressed flag
		return false
	}
	msgLen := binary.BigEndian.Uint32(body[1:5])
	if uint64(len(body)-5) != uint64(msgLen) {
		return false
	}
	msg := body[5 : 5+msgLen]

	var status uint64
	for len(msg) > 0 {
		tag, n := binary.Uvarint(msg)
		if n <= 0 {
			return false
		}
		msg = msg[n:]
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > (1<<29)-1 {
			return false
		}
		switch wireType {
		case 0: // varint
			val, vn := binary.Uvarint(msg)
			if vn <= 0 {
				return false
			}
			msg = msg[vn:]
			if fieldNum == 1 {
				status = val
			}
		case 1: // 64-bit
			if fieldNum == 1 || len(msg) < 8 {
				return false
			}
			msg = msg[8:]
		case 2: // length-delimited
			if fieldNum == 1 {
				return false
			}
			l, ln := binary.Uvarint(msg)
			if ln <= 0 || l > uint64(len(msg)-ln) {
				return false
			}
			msg = msg[ln+int(l):]
		case 5: // 32-bit
			if fieldNum == 1 || len(msg) < 4 {
				return false
			}
			msg = msg[4:]
		default:
			return false
		}
	}
	return status == grpcStatusServing
}

func (c *Checker) checkGRPC(addr string, timeout time.Duration) bool {
	tr, ok := c.grpcHTTPTransport()
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	scheme := "http"
	if c.useTLS() {
		scheme = "https"
	}
	url := scheme + "://" + addr + grpcHealthCheckPath
	reqBody := encodeGRPCHealthRequest(c.Config.Active.Service)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	client := http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGRPCHealthRespBytes+1))
	resp.Body.Close()
	if readErr != nil || len(body) > maxGRPCHealthRespBytes {
		return false
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if st := resp.Header.Get("Grpc-Status"); st != "" && st != "0" {
		return false
	}
	if st := resp.Trailer.Get("Grpc-Status"); st != "" && st != "0" {
		return false
	}
	return decodeGRPCHealthServing(body)
}

func (c *Checker) updateStatus(addr string, healthy bool) {
	c.mu.Lock()
	old, exists := c.status[addr]
	changed := !exists || old != healthy
	if changed {
		c.status[addr] = healthy
	}
	cb := c.OnStatusChange
	c.mu.Unlock()

	if changed {
		statusStr := "DOWN"
		if healthy {
			statusStr = "UP"
		}
		logging.Info("[Health] Server %s/%s is now %s", c.backendName(), addr, statusStr)

		if cb != nil {
			cb(addr, healthy)
		}
	}
}
