package connlimit

import (
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestConnLimiter(t *testing.T) {
	proxy := netip.MustParseAddr("10.0.0.254")
	const maxConns, maxConnsPerIP, maxConnsPerIPLow = 1024, 64, 16
	l := New(nil, Limits{Max: maxConns, PerIP: maxConnsPerIP, PerIPLow: maxConnsPerIPLow, Exempt: func(a netip.Addr) bool { return a == proxy }})
	take := func(ip netip.Addr) *conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return l.take(a, ip)
	}
	host := netip.MustParseAddr("10.0.0.1")
	var conns []*conn
	for c := take(host); c != nil; c = take(host) {
		conns = append(conns, c)
	}
	if len(conns) != maxConnsPerIP {
		t.Fatalf("%d connections for one client", len(conns))
	}
	// Two idle ones: the oldest makes room, then the other, then no more.
	l.ConnState(conns[5], http.StateIdle)
	time.Sleep(2 * time.Millisecond)
	l.ConnState(conns[3], http.StateIdle)
	for _, i := range []int{5, 3} {
		if take(host) == nil {
			t.Fatal("refused although a connection is idle")
		}
		if _, err := conns[i].Conn.Write([]byte("x")); err == nil {
			t.Fatalf("idle connection %d still open", i)
		}
		conns[i].Close() // counted once
	}
	if take(host) != nil || len(l.all) != maxConnsPerIP || l.byIP[host] != maxConnsPerIP {
		t.Fatalf("over the limit: %d", len(l.all))
	}
	for i := 0; i < maxConns/2; i++ {
		if take(proxy) == nil {
			t.Fatalf("proxy refused at %d", i)
		}
	}
	other := netip.MustParseAddr("10.0.0.2")
	n := 0
	var last *conn
	for c := take(other); c != nil; c = take(other) {
		n, last = n+1, c
	}
	if n != maxConnsPerIPLow {
		t.Fatalf("%d connections for one client on a busy server", n)
	}
	last.Close()
	if take(other) == nil {
		t.Fatal("closed connection still counted")
	}
}

// Connections that never send anything make room for the others, but not the
// ones just opened nor the ones in use.
func TestWaitingConnectionsMakeRoom(t *testing.T) {
	l := New(nil, Limits{Max: 4, PerIP: 4, PerIPLow: 4})
	now := time.Now()
	l.now = func() time.Time { return now }
	take := func(ip string) *conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return l.take(a, netip.MustParseAddr(ip))
	}
	busy := take("10.0.0.1")
	l.ConnState(busy, http.StateActive)
	for range 3 {
		take("10.0.0.2")
	}
	if take("10.0.0.3") != nil {
		t.Fatal("a connection just opened was closed")
	}
	now = now.Add(waitGrace)
	for range 3 {
		if take("10.0.0.3") == nil {
			t.Fatal("refused although others wait for nothing")
		}
	}
	if take("10.0.0.4") != nil {
		t.Fatal("over the limit")
	}
	if _, ok := l.all[busy]; !ok {
		t.Fatal("connection in use closed")
	}
}

// The addresses that sent a request keep places that nobody else can take.
func TestReservedForKnown(t *testing.T) {
	l := New(nil, Limits{Max: 10, Reserved: 4, PerIP: 3, PerIPLow: 2, Learn: true})
	take := func(ip netip.Addr) *conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return l.take(a, ip)
	}
	node := netip.MustParseAddr("10.0.0.1")
	c := take(node)
	l.ConnState(c, http.StateActive)
	c.Close()
	ip, n := netip.MustParseAddr("10.0.1.1"), 0
	for range 100 {
		if take(ip) != nil {
			n++
		}
		ip = ip.Next()
	}
	if n != 6 {
		t.Fatalf("%d connections of strangers", n)
	}
	for i := range 4 {
		if take(node) == nil {
			t.Fatalf("node refused at %d", i)
		}
	}
	if take(node) != nil || len(l.all) != 10 {
		t.Fatalf("%d connections", len(l.all))
	}
}
