//go:build linux

package core

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"nvelox/config"
)

// needsInterfaceBinding skips a test where a socket may not be bound to an
// interface: before Linux 5.7 that takes CAP_NET_RAW, which a test run by
// an ordinary user (in a container, say) does not have.
func needsInterfaceBinding(t *testing.T) {
	t.Helper()
	c, err := listenUDPSocket("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "lo")
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("a socket may not be bound to an interface here: %v", err)
	}
	if err == nil {
		c.Close()
	}
}

// firstNonLoopbackIPv4 returns an interface other than loopback that carries
// an IPv4 address, for the negative case.
func firstNonLoopbackIPv4(t *testing.T) (string, net.IP) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				return ifi.Name, ipn.IP.To4()
			}
		}
	}
	t.Skip("no non-loopback interface with an IPv4 address")
	return "", nil
}

// TestUDPInterfaces_TrustOnlyWhereListed: with accept_proxy_interfaces
// a relay's PROXY header is used only on datagrams that arrived on a listed
// interface. Traffic to 127.0.0.1 arrives on lo: listing lo trusts it,
// listing another interface does not. (Packets from another host arriving on
// an unlisted interface are covered by a two-host check, not here: the
// kernel files a host's own traffic to a local address under the interface
// that carries the address.)
func TestUDPInterfaces_TrustOnlyWhereListed(t *testing.T) {
	stUDPEngines(t, udpTestUDPInterfaces_TrustOnlyWhereListed)
}

func udpTestUDPInterfaces_TrustOnlyWhereListed(t *testing.T) {
	needsInterfaceBinding(t)
	be, got := stUDPBackend(t, nil)
	port := strings.TrimPrefix(stFreeUDPAddr(t), "127.0.0.1")
	ifName, _ := firstNonLoopbackIPv4(t)
	port2 := strings.TrimPrefix(stFreeUDPAddr(t), "127.0.0.1")
	stStart(t, &config.Config{
		Listeners: []config.Listener{
			{Name: "via-lo", Bind: port, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyInterfaces: []string{"lo"}},
			{Name: "via-other", Bind: port2, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyInterfaces: []string{ifName}},
		},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}, nil)

	loAddr := "127.0.0.1" + port
	stUDPExchange("127.0.0.1", loAddr, stUDPDatagramWithProxy(t, "198.51.100.80:4000", loAddr, []byte("trusted")), 30*time.Millisecond)
	if d, ok := stWaitGot(got, time.Second); !ok || string(d) != "trusted" {
		t.Fatalf("header on lo with lo listed: backend got %q (ok=%v), want the stripped payload", d, ok)
	}
	for _, dst := range []string{"127.0.0.1" + port2} {
		dgram := stUDPDatagramWithProxy(t, "198.51.100.81:4000", dst, []byte("untrusted"))
		stUDPExchange("127.0.0.1", dst, dgram, 30*time.Millisecond)
		d, ok := stWaitGot(got, time.Second)
		if !ok || !bytes.Equal(d, dgram) {
			t.Fatalf("to %s with only %s listed: backend got %q (ok=%v), want the datagram untouched (header not trusted)", dst, ifName, d, ok)
		}
	}
}

func TestUDPInterfaces_StartErrors(t *testing.T) { stUDPEngines(t, udpTestUDPInterfaces_StartErrors) }

func udpTestUDPInterfaces_StartErrors(t *testing.T) {
	ifName, _ := firstNonLoopbackIPv4(t)
	for name, l := range map[string]config.Listener{
		"unknown interface": {Name: "u", Bind: stFreeUDPAddr(t), Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyInterfaces: []string{"nvelox-no-such-if0"}},
		"bind address not on the interface": {Name: "u", Bind: stFreeUDPAddr(t), Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyInterfaces: []string{ifName}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Listeners: []config.Listener{l},
				Backends: []config.Backend{{Name: "be", Servers: []string{"127.0.0.1:1"}}}}
			exp, err := ExpandListeners(cfg.Listeners)
			if err != nil {
				t.Fatal(err)
			}
			e := NewEngine(cfg)
			e.Listeners = exp
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- e.Start(ctx) }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "accept_proxy_interfaces") {
					t.Fatalf("Start: %v, want an accept_proxy_interfaces error", err)
				}
			case <-e.Ready():
				t.Fatal("started")
			case <-time.After(5 * time.Second):
				t.Fatal("neither failed nor started")
			}
		})
	}
}

// udpRec is a datagram a recording backend received, and the socket it came
// from.
type udpRec struct{ payload, from string }

// recordingUDPBackend records every datagram with its source address.
func recordingUDPBackend(t *testing.T) (string, func() []udpRec) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var recs []udpRec
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			recs = append(recs, udpRec{string(buf[:n]), from.String()})
			mu.Unlock()
		}
	}()
	return c.LocalAddr().String(), func() []udpRec {
		mu.Lock()
		defer mu.Unlock()
		return append([]udpRec(nil), recs...)
	}
}

// TestUDPInterfaces_SessionsKeepTheirOwnBackendSockets: one relay address
// can have two sessions on one port at once — a trusted one that arrived on
// the listed interface and an ordinary one that arrived elsewhere (a forged
// source, say). They must not share a backend socket: the ordinary
// session's datagrams would join the trusted flow, and its end would close
// it. (Here lo is listed; the same source sends once to 127.0.0.1, filed
// under lo, and once to another address of this host.)
func TestUDPInterfaces_SessionsKeepTheirOwnBackendSockets(t *testing.T) {
	stUDPEngines(t, udpTestUDPInterfaces_SessionsKeepTheirOwnBackendSockets)
}

func udpTestUDPInterfaces_SessionsKeepTheirOwnBackendSockets(t *testing.T) {
	needsInterfaceBinding(t)
	_, otherIP := firstNonLoopbackIPv4(t)
	be, recs := recordingUDPBackend(t)
	_, port, _ := net.SplitHostPort(stFreeUDPAddr(t))
	e := stStart(t, &config.Config{
		Listeners: []config.Listener{{Name: "relayed", Bind: ":" + port, Protocol: "udp", Backend: "be",
			AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyInterfaces: []string{"lo"}}},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}, nil)
	src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	viaLo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mustAtoiPort(t, port)}
	viaOther := &net.UDPAddr{IP: otherIP, Port: viaLo.Port}
	from := func(payload string) string {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			for _, r := range recs() {
				if r.payload == payload {
					return r.from
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("backend never got %q (got %+v)", payload, recs())
		return ""
	}

	src.WriteToUDP(stUDPDatagramWithProxy(t, "198.51.100.80:4000", viaLo.String(), []byte("relayed-1")), viaLo)
	trustedSock := from("relayed-1")
	src.WriteToUDP([]byte("ordinary"), viaOther)
	if from("ordinary") == trustedSock {
		t.Fatal("the ordinary session wrote into the trusted session's backend socket")
	}

	// End the ordinary session; the trusted flow keeps its backend socket.
	ended := 0
	for _, s := range stUDPSessions(e) {
		if !s.PeerTrusted {
			s.Close()
			ended++
		}
	}
	if ended != 1 {
		t.Fatalf("%d ordinary sessions to end, want 1", ended)
	}
	time.Sleep(200 * time.Millisecond)
	src.WriteToUDP(stUDPDatagramWithProxy(t, "198.51.100.80:4000", viaLo.String(), []byte("relayed-2")), viaLo)
	if got := from("relayed-2"); got != trustedSock {
		t.Fatalf("after the ordinary session ended the trusted flow moved from %s to %s", trustedSock, got)
	}
}

func mustAtoiPort(t *testing.T, p string) int {
	t.Helper()
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			t.Fatalf("port %q", p)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// TestTrustedOwnAddresses: the addresses of this machine that
// accept_proxy_from trusts are reported (interface trust cannot tell a
// local program's datagram from a relay's); others are not.
func TestTrustedOwnAddresses(t *testing.T) {
	_, lo, _ := net.ParseCIDR("127.0.0.1/8")
	_, v6, _ := net.ParseCIDR("::1/128")
	_, lan, _ := net.ParseCIDR("192.0.2.10/24")
	addrs := []net.Addr{&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: lo.Mask},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: v6.Mask}, &net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: lan.Mask}}
	got := trustedOwnAddresses(newProxyTrust([]string{"192.0.2.0/24"}, nil, false, time.Second), addrs)
	if len(got) != 1 || got[0] != "192.0.2.10" {
		t.Errorf("relay subnet that holds this machine's address: %v, want [192.0.2.10]", got)
	}
	if got := trustedOwnAddresses(newProxyTrust([]string{"198.51.100.0/24"}, nil, false, time.Second), addrs); len(got) != 0 {
		t.Errorf("relay subnet without this machine's addresses: %v, want none", got)
	}
}
