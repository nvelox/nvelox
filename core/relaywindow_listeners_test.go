package core

// The windows of a listener's relays are that listener's own. On the event
// loops every udp listener's relay sockets had one table per loop: the
// window of a relay socket was shared by listeners with different keys, and
// so were the floors.

import (
	"fmt"
	"net"
	"testing"
	"time"

	"nvelox/config"
	"nvelox/proxy"
)

// Whoever holds the key of one listener, and can send from the address of
// another listener's relay, moved that relay socket's window: with a
// counter as far ahead as its time allows, every datagram the relay itself
// then sent to its own listener was older than the window, and refused.
func TestRelayWindows_AListenersWindowsAreItsOwn(t *testing.T) {
	stUDPEngines(t, udpTestRelayWindows_AListenersWindowsAreItsOwn)
}

func udpTestRelayWindows_AListenersWindowsAreItsOwn(t *testing.T) {
	be, got := stUDPBackend(t, nil)
	addrA, addrB := stFreeUDPAddr(t), stFreeUDPAddr(t)
	stStart(t, &config.Config{
		Listeners: []config.Listener{
			{Name: "one", Bind: addrA, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}, AcceptProxyReplayWindow: "required"},
			{Name: "other", Bind: addrB, Protocol: "udp", Backend: "be",
				AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyB}, AcceptProxyReplayWindow: "required"},
		},
		Backends: []config.Backend{{Name: "be", Servers: []string{be}}},
	}, func(e *Engine) { e.udpNoReplyTimeout = 300 * time.Millisecond })
	ua, err := net.ResolveUDPAddr("udp", addrA)
	if err != nil {
		t.Fatal(err)
	}
	ub, err := net.ResolveUDPAddr("udp", addrB)
	if err != nil {
		t.Fatal(err)
	}
	// Many relay sockets: on the loops, the two listeners' sockets for one
	// of them are on the same loop only now and then.
	for try := range 128 {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() }) // open to the end: no port comes twice
		local := c.LocalAddr().(*net.UDPAddr).AddrPort()
		send := func(key []byte, to *net.UDPAddr, addr, payload string, counter uint64) {
			t.Helper()
			ends := proxy.Ends{Relay: local, Receiver: to.AddrPort()}
			client := fmt.Sprintf("198.51.%d.%d:4000", 100+try/200, 1+try%200)
			if _, err := c.WriteToUDP(signedUDPDatagramV2(t, key, client, addr, []byte(payload), ends, counter), to); err != nil {
				t.Fatal(err)
			}
			if b, ok := stWaitGot(got, 2*time.Second); !ok || string(b) != payload {
				t.Fatalf("relay socket %d: %q: backend got %q (ok=%v)", try, payload, b, ok)
			}
		}
		// To listener "one", with its key: a counter 29 s ahead of the
		// clock, the furthest a header's time allows.
		ahead := uint64(time.Now().Add(29*time.Second).Unix()) * uint64(time.Second)
		send(sigKeyA, ua, addrA, fmt.Sprintf("to one, %d", try), ahead)
		// The relay's own datagram to listener "other", numbered as a
		// socket numbers from its first header.
		send(sigKeyB, ub, addrB, fmt.Sprintf("to the other listener from the same relay socket, %d", try), 5)
	}
}

// On the event loops each listener has a table of its own on every loop;
// the ports of a listener's range share one.
func TestUDPFast_ATablePerListener(t *testing.T) {
	exp, err := ExpandListeners([]config.Listener{
		{Name: "one", Bind: "127.0.0.1:7000-7001", Protocol: "udp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}},
		{Name: "other", Bind: "127.0.0.1:7100", Protocol: "udp", Backend: "be", AcceptProxyFrom: []string{"127.0.0.0/8"}, AcceptProxyKeys: [][]byte{sigKeyA}},
	})
	if err != nil || len(exp) != 3 {
		t.Fatalf("%d listeners, %v; want the two ports of the range and the other listener", len(exp), err)
	}
	u := &udpFast{windows: make([]map[*proxy.Trust]*relayWindows, 2)}
	first := u.table(0, exp[0])
	if first == nil || u.table(0, exp[0]) != first {
		t.Fatal("a listener's table on a loop is not the same one each time")
	}
	if u.table(0, exp[1]) != first {
		t.Error("the two ports of a listener's range have tables of their own: a relay socket's counters are one sequence for the listener")
	}
	if u.table(0, exp[2]) == first {
		t.Error("two listeners share a table on a loop")
	}
	if u.table(1, exp[0]) == first {
		t.Error("a listener has one table for two loops, which only one loop may touch")
	}
}
