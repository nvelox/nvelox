package sni

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"nvelox/config"
	"nvelox/core/logging"
)

const (
	// maxTLSRecordPayload is the maximum TLSPlaintext record payload per RFC 8446 / RFC 5246.
	maxTLSRecordPayload = 16384
	// maxClientHelloRawBytes caps the total raw bytes buffered while reading a
	// (possibly multi-record) ClientHello.
	maxClientHelloRawBytes = maxTLSRecordPayload + 512
	// defaultReadHelloTimeout bounds how long ParseClientHello waits for the
	// ClientHello to arrive.
	defaultReadHelloTimeout = 5 * time.Second
)

// defaultIdleTimeout bounds idle passthrough connections in HandleSNIConnection
// so half-dead peers cannot leak relay goroutines indefinitely.
var defaultIdleTimeout = 5 * time.Minute

// Router routes TLS connections based on SNI without terminating TLS.
type Router struct {
	routes []route
}

type route struct {
	pattern string // normalized lowercase exact hostname or *.example.com
	backend string
}

// NewRouter creates an SNI router from config.
func NewRouter(routes []config.SNIRoute) *Router {
	compiled := make([]route, len(routes))
	for i, r := range routes {
		compiled[i] = route{
			pattern: strings.ToLower(strings.TrimSuffix(r.ServerName, ".")),
			backend: r.Backend,
		}
	}
	return &Router{routes: compiled}
}

// Match returns the backend name for the given SNI server name.
// Exact matches always take priority over wildcard matches regardless of rule
// order; trailing dots are trimmed; wildcards (*.example.com) match exactly
// one non-empty leftmost label.
func (r *Router) Match(serverName string) string {
	serverName = strings.ToLower(strings.TrimSuffix(serverName, "."))
	if serverName == "" {
		return ""
	}
	// Exact pass first.
	for _, rt := range r.routes {
		if !strings.HasPrefix(rt.pattern, "*.") && rt.pattern == serverName {
			return rt.backend
		}
	}
	// Wildcard pass second.
	for _, rt := range r.routes {
		if !strings.HasPrefix(rt.pattern, "*.") {
			continue
		}
		suffix := rt.pattern[1:] // ".example.com"
		if !strings.HasSuffix(serverName, suffix) {
			continue
		}
		head := serverName[:len(serverName)-len(suffix)]
		if head == "" || strings.Contains(head, ".") {
			continue
		}
		return rt.backend
	}
	return ""
}

// InspectStatus describes the outcome of non-blocking TLS ClientHello inspection.
type InspectStatus int

const (
	InspectNeedMore InspectStatus = iota // incomplete TLS record / ClientHello, read more bytes
	InspectMatch                         // parsed ClientHello (serverName may be "" if no SNI ext)
	InspectNonTLS                        // first byte is not 0x16 (non-TLS protocol)
	InspectInvalid                       // malformed TLS record/ClientHello or exceeds limit
)

// InspectClientHello inspects buffered initial bytes from a TCP connection
// without blocking. Handles multi-record fragmented TLS ClientHello payloads
// up to maxClientHelloRawBytes (16384 + 512). data is never mutated or retained.
func InspectClientHello(data []byte) (serverName string, status InspectStatus) {
	if len(data) == 0 {
		return "", InspectNeedMore
	}
	if data[0] != 0x16 {
		return "", InspectNonTLS
	}
	if len(data) >= 2 && data[1] != 0x03 {
		return "", InspectNonTLS
	}

	var handshake []byte
	expectedHSLen := -1
	off := 0

	for {
		if off+5 > maxClientHelloRawBytes {
			return "", InspectInvalid
		}
		if off+5 > len(data) {
			if off > 0 && off < len(data) {
				if data[off] != 0x16 {
					return "", InspectInvalid
				}
				if off+1 < len(data) && data[off+1] != 0x03 {
					return "", InspectInvalid
				}
			}
			return "", InspectNeedMore
		}
		if data[off] != 0x16 || data[off+1] != 0x03 {
			return "", InspectInvalid
		}
		recordLen := int(data[off+3])<<8 | int(data[off+4])
		if recordLen == 0 || recordLen > maxTLSRecordPayload {
			return "", InspectInvalid
		}
		recEnd := off + 5 + recordLen
		if recEnd > maxClientHelloRawBytes {
			return "", InspectInvalid
		}
		if recEnd > len(data) {
			if off == 0 && len(data) > 5 {
				if data[5] != 0x01 {
					return "", InspectInvalid
				}
				if recordLen >= 4 && len(data) >= 9 {
					hsLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
					if hsLen > maxTLSRecordPayload {
						return "", InspectInvalid
					}
				}
			}
			return "", InspectNeedMore
		}

		payload := data[off+5 : recEnd]
		firstRecord := off == 0
		off = recEnd

		// Fast path: complete ClientHello in a single TLS record (zero-copy).
		if firstRecord && len(payload) >= 4 {
			if payload[0] != 0x01 {
				return "", InspectInvalid
			}
			hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
			if hsLen > maxTLSRecordPayload {
				return "", InspectInvalid
			}
			if len(payload) >= 4+hsLen {
				sni, ok := parseClientHelloSNI(payload)
				if !ok {
					return "", InspectInvalid
				}
				return sni, InspectMatch
			}
			expectedHSLen = hsLen
			handshake = make([]byte, len(payload), 4+hsLen)
			copy(handshake, payload)
			continue
		}

		// Multi-record path: copy into an owned slice so data is never mutated.
		handshake = append(handshake, payload...)
		if expectedHSLen < 0 {
			if len(handshake) < 4 {
				if len(handshake) >= 1 && handshake[0] != 0x01 {
					return "", InspectInvalid
				}
				continue
			}
			if handshake[0] != 0x01 {
				return "", InspectInvalid
			}
			expectedHSLen = int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if expectedHSLen > maxTLSRecordPayload {
				return "", InspectInvalid
			}
		}
		if len(handshake) >= 4+expectedHSLen {
			break
		}
	}

	sni, ok := parseClientHelloSNI(handshake)
	if !ok {
		return "", InspectInvalid
	}
	return sni, InspectMatch
}

// ParseClientHello reads a complete TLS ClientHello record (handling TCP
// fragmentation and multi-record handshake payloads up to 16 KiB) and extracts
// the SNI. Returns the server name and the exact raw bytes read (to be replayed
// to the backend).
func ParseClientHello(conn net.Conn) (string, []byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(defaultReadHelloTimeout)); err != nil {
		return "", nil, err
	}
	defer conn.SetReadDeadline(time.Time{})

	var raw []byte
	var handshake []byte
	expectedHSLen := -1

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return "", raw, err
		}
		if hdr[0] != 0x16 { // not a TLS Handshake record
			raw = append(raw, hdr[:]...)
			return "", raw, nil
		}
		recordLen := int(hdr[3])<<8 | int(hdr[4])
		if recordLen == 0 || recordLen > maxTLSRecordPayload {
			return "", nil, fmt.Errorf("sni: invalid TLS record length %d", recordLen)
		}
		if len(raw)+5+recordLen > maxClientHelloRawBytes {
			return "", nil, fmt.Errorf("sni: TLS ClientHello exceeds %d-byte limit", maxClientHelloRawBytes)
		}

		payload := make([]byte, recordLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", raw, err
		}
		raw = append(raw, hdr[:]...)
		raw = append(raw, payload...)
		handshake = append(handshake, payload...)

		if expectedHSLen < 0 {
			if len(handshake) < 4 {
				continue
			}
			if handshake[0] != 0x01 { // not ClientHello
				return "", raw, nil
			}
			expectedHSLen = int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if expectedHSLen > maxTLSRecordPayload {
				return "", nil, fmt.Errorf("sni: ClientHello handshake length %d exceeds limit", expectedHSLen)
			}
		}
		if len(handshake) >= 4+expectedHSLen {
			break
		}
	}

	serverName := extractSNIFromHandshake(handshake)
	return serverName, raw, nil
}

// extractSNI extracts the SNI from a single raw TLS record containing a ClientHello.
func extractSNI(data []byte) string {
	// TLS record header: type(1) + version(2) + length(2)
	if len(data) < 5 {
		return ""
	}
	if data[0] != 0x16 { // handshake
		return ""
	}
	recordLen := int(data[3])<<8 | int(data[4])
	if len(data) < 5+recordLen {
		return ""
	}
	return extractSNIFromHandshake(data[5 : 5+recordLen])
}

func extractSNIFromHandshake(handshake []byte) string {
	sni, _ := parseClientHelloSNI(handshake)
	return sni
}

func parseClientHelloSNI(handshake []byte) (string, bool) {
	if len(handshake) < 4 || handshake[0] != 0x01 { // client hello
		return "", false
	}

	hsLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if len(handshake) < 4+hsLen {
		return "", false
	}
	hello := handshake[4 : 4+hsLen]

	// Skip: version(2) + random(32) + session_id_len(1) + session_id
	if len(hello) < 35 {
		return "", false
	}
	pos := 34
	sessIDLen := int(hello[pos])
	pos += 1 + sessIDLen

	// Skip cipher suites
	if pos+2 > len(hello) {
		return "", false
	}
	csLen := int(hello[pos])<<8 | int(hello[pos+1])
	pos += 2 + csLen

	// Skip compression methods
	if pos+1 > len(hello) {
		return "", false
	}
	cmLen := int(hello[pos])
	pos += 1 + cmLen
	if pos > len(hello) {
		return "", false
	}

	// Valid ClientHello without extensions (no SNI).
	if pos == len(hello) {
		return "", true
	}

	// Extensions
	if pos+2 > len(hello) {
		return "", false
	}
	extLen := int(hello[pos])<<8 | int(hello[pos+1])
	pos += 2

	extEnd := pos + extLen
	if extEnd > len(hello) {
		return "", false
	}

	for pos < extEnd {
		if pos+4 > extEnd {
			return "", false
		}
		extType := int(hello[pos])<<8 | int(hello[pos+1])
		extDataLen := int(hello[pos+2])<<8 | int(hello[pos+3])
		pos += 4

		if pos+extDataLen > extEnd {
			return "", false
		}
		extDataEnd := pos + extDataLen

		if extType == 0 { // SNI extension
			if pos+2 > extDataEnd {
				return "", false
			}
			sniListLen := int(hello[pos])<<8 | int(hello[pos+1])
			sniPos := pos + 2
			sniEnd := sniPos + sniListLen
			if sniEnd > extDataEnd {
				return "", false
			}

			for sniPos < sniEnd {
				if sniPos+3 > sniEnd {
					return "", false
				}
				nameType := hello[sniPos]
				nameLen := int(hello[sniPos+1])<<8 | int(hello[sniPos+2])
				sniPos += 3

				if sniPos+nameLen > sniEnd {
					return "", false
				}
				if nameType == 0 { // hostname
					return string(hello[sniPos : sniPos+nameLen]), true
				}
				sniPos += nameLen
			}
		}

		pos = extDataEnd
	}

	return "", true
}

func closeWrite(c net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func copyWithIdleTimeout(dst, src net.Conn, idle time.Duration) error {
	buf := make([]byte, 32*1024)
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
	}
}

// HandleSNIConnection handles a TLS passthrough connection by replaying
// initialData to backendAddr and relaying bidirectionally with half-close
// propagation and idle-timeout enforcement so goroutines never leak.
func HandleSNIConnection(clientConn net.Conn, backendAddr string, initialData []byte) {
	defer clientConn.Close()

	backendConn, err := net.DialTimeout("tcp", backendAddr, 10*time.Second)
	if err != nil {
		logging.Error("[SNI] Backend dial failed for %s: %v", logging.SanitizeLogField(backendAddr), err)
		return
	}
	defer backendConn.Close()

	idle := defaultIdleTimeout

	// Send the initial ClientHello data to backend with a bounded write deadline.
	if len(initialData) > 0 {
		_ = backendConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := backendConn.Write(initialData); err != nil {
			logging.Error("[SNI] Failed to write initial data: %v", err)
			return
		}
		_ = backendConn.SetWriteDeadline(time.Time{})
	}

	// Bidirectional relay with half-close propagation and idle timeout.
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := copyWithIdleTimeout(clientConn, backendConn, idle)
		closeWrite(clientConn)
		if err != nil {
			// Unblock client->backend copy on error/timeout so it cannot hang.
			_ = clientConn.SetReadDeadline(time.Now())
		}
	}()

	err = copyWithIdleTimeout(backendConn, clientConn, idle)
	closeWrite(backendConn)
	if err != nil {
		// Unblock backend->client copy on error/timeout so goroutine exits cleanly.
		_ = backendConn.SetReadDeadline(time.Now())
	}
	<-done
}
