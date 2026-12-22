package dhcpsrv

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/netif"
)

var (
	bcast   = netip.MustParseAddr("255.255.255.255")
	gi40    = dhcpv4.WithGatewayIP(net.IPv4(10, 0, 40, 1))
	noAgent = dhcpv4.WithGatewayIP(net.IPv4(172, 16, 9, 9))
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func release(hw net.HardwareAddr, ip netip.Addr, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	m, _ := dhcpv4.New(append([]dhcpv4.Modifier{dhcpv4.WithMessageType(dhcpv4.MessageTypeRelease), dhcpv4.WithHwAddr(hw),
		dhcpv4.WithClientIP(net.IP(ip.AsSlice()))}, mods...)...)
	return m
}

func decline(hw net.HardwareAddr, ip netip.Addr, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	m, _ := dhcpv4.New(append([]dhcpv4.Modifier{dhcpv4.WithMessageType(dhcpv4.MessageTypeDecline), dhcpv4.WithHwAddr(hw),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.IP(ip.AsSlice())))}, mods...)...)
	return m
}

func isAck(r *Reply) bool { return r != nil && r.Msg.MessageType() == dhcpv4.MessageTypeAck }

// A client that writes a giaddr is not a relay: without a source address, or
// with its own leased address. The reason is in the log, with what to do.
func TestRelayForgedByClient(t *testing.T) {
	e, _, now := newEngine(t)
	ctx := context.Background()
	var last Event
	e.OnEvent = func(ev Event) { last = ev }
	if r := e.Handle(ctx, Packet{Msg: discover(mac(1), gi40), IfIndex: 10, Dst: bcast, Src: netip.IPv4Unspecified()}); r != nil {
		t.Fatal("relayed request without a source address answered")
	}
	if last.Kind != "ignored" || last.Detail == "" {
		t.Fatalf("event %+v", last)
	}
	// A client of the relayed network names its own address.
	ip, _ := dora(t, e, mac(2), 1, gi40)
	own := dhcpv4.WithGatewayIP(net.IP(ip.AsSlice()))
	if r := e.Handle(ctx, Packet{Msg: discover(mac(3), own), IfIndex: 1, Src: ip}); r != nil {
		t.Fatal("client passing for a relay answered")
	}
	// Listed agents: the others are refused, with the address to add.
	scopes := scopesOf(e)
	for _, s := range scopes {
		if s.Relay {
			s.RelayAgents = []string{"192.168.1.254"}
		}
	}
	setConfig(e, scopes)
	*now = now.Add(2 * ignoredEvery)
	if r := e.Handle(ctx, Packet{Msg: discover(mac(1), gi40), IfIndex: 1, Src: addr("192.168.1.50")}); r != nil {
		t.Fatal("unlisted relay answered")
	}
	if last.Kind != "ignored" || !strings.Contains(last.Detail, "192.168.1.50") {
		t.Fatalf("event %+v", last)
	}
	for _, src := range []string{"192.168.1.254", "10.0.40.1"} {
		if r := e.Handle(ctx, Packet{Msg: discover(mac(4), gi40), IfIndex: 1, Src: addr(src)}); r == nil {
			t.Fatalf("relay sending from %s ignored", src)
		}
	}
}

// A request routed to us from another network is not from a client of the
// VLAN it arrives on.
func TestDirectRequestFromElsewhere(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx := context.Background()
	us, far := addr("10.0.10.2"), addr("10.0.99.7")
	want := addr("10.0.10.120")
	for _, m := range []*dhcpv4.DHCPv4{discover(mac(1)), request(mac(1), want, netip.Addr{}),
		request(mac(1), want, netip.Addr{}, dhcpv4.WithClientIP(net.IP(far.AsSlice())))} {
		if r := e.Handle(ctx, Packet{Msg: m, IfIndex: 10, Dst: us, Src: far}); r != nil {
			t.Fatalf("%v answered", m.MessageType())
		}
	}
	if len(e.Leases()) != 0 {
		t.Fatalf("leases %+v", e.Leases())
	}
	// Normal requests: broadcast, renewal, and a client that kept the address
	// of its former network.
	if r := e.Handle(ctx, Packet{Msg: discover(mac(1)), IfIndex: 10, Dst: bcast, Src: netip.IPv4Unspecified()}); r == nil {
		t.Fatal("client ignored")
	}
	ip, _ := dora(t, e, mac(1), 10)
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10, Dst: us, Src: ip}); !isAck(r) {
		t.Fatalf("renewal: %v", r)
	}
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), far), IfIndex: 10, Dst: us, Src: far}); r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("client of another network: %v", r)
	}
}

// Knowing the MAC address of a neighbor is not enough to release its lease,
// to decline an address in use or, over a relay, to rename it.
func TestReleaseDeclineNotFromNeighbor(t *testing.T) {
	e, _, now := newEngine(t)
	ctx := context.Background()
	cid := dhcpv4.WithOption(dhcpv4.OptClientIdentifier([]byte{1, 2, 3}))
	ip, _ := dora(t, e, mac(1), 10, cid)
	us := addr("10.0.10.2")
	bound := func(why string) {
		t.Helper()
		if l := leaseOf(e, ip); l.State != StateBound {
			t.Fatalf("%s: %s", why, l.State)
		}
	}
	e.Handle(ctx, Packet{Msg: release(mac(1), ip, cid), IfIndex: 10, Dst: us, Src: addr("10.0.10.66")})
	e.Handle(ctx, Packet{Msg: release(mac(1), ip, cid), IfIndex: 10, Dst: bcast, Src: netip.IPv4Unspecified()})
	bound("released by a neighbor")
	e.Handle(ctx, Packet{Msg: release(mac(1), ip), IfIndex: 10, Dst: us, Src: ip})
	bound("released without its client identifier")
	e.Handle(ctx, Packet{Msg: decline(mac(1), ip), IfIndex: 10})
	bound("declined without its client identifier")
	e.Handle(ctx, Packet{Msg: decline(mac(1), ip, cid, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(10, 0, 10, 9)))), IfIndex: 10})
	bound("declined, given by another server")
	*now = now.Add(20 * time.Minute)
	e.Handle(ctx, Packet{Msg: decline(mac(1), ip, cid), IfIndex: 10})
	bound("declined long after it was given")
	e.Handle(ctx, Packet{Msg: release(mac(1), ip, cid), IfIndex: 10, Dst: us, Src: ip})
	if l := leaseOf(e, ip); l.State != StateReleased {
		t.Fatalf("own release ignored: %s", l.State)
	}

	// Relayed: the source address may be forged.
	rip, _ := dora(t, e, mac(2), 1, gi40, cid, dhcpv4.WithOption(dhcpv4.OptHostName("pc")))
	forged := renew(mac(2), rip)
	forged.UpdateOption(dhcpv4.OptHostName("other"))
	if r := e.Handle(ctx, Packet{Msg: forged, IfIndex: 1, Dst: us, Src: rip}); isAck(r) {
		t.Fatal("renewed without the client identifier")
	}
	cid(forged)
	if r := e.Handle(ctx, Packet{Msg: forged, IfIndex: 1, Dst: us, Src: rip}); !isAck(r) {
		t.Fatalf("renewal: %v", r)
	}
	if l := leaseOf(e, rip); l.Hostname != "pc" {
		t.Fatalf("renamed: %+v", l)
	}
	// Nor given a name when it has none.
	bare, _ := dora(t, e, mac(3), 1, gi40)
	forged = renew(mac(3), bare)
	forged.UpdateOption(dhcpv4.OptHostName("other"))
	if r := e.Handle(ctx, Packet{Msg: forged, IfIndex: 1, Dst: us, Src: bare}); !isAck(r) || leaseOf(e, bare).Hostname != "" {
		t.Fatalf("named: %v %+v", r, leaseOf(e, bare))
	}
}

// A device that declines its reserved address waits a few minutes, not an hour.
func TestReservedDeclineShort(t *testing.T) {
	e, _, now := newEngine(t)
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r", ScopeID: firstScope(e, "eth0.10"), MAC: mac(1).String(), IP: "10.0.10.60"})
	ip, _ := dora(t, e, mac(1), 10)
	e.Handle(context.Background(), Packet{Msg: decline(mac(1), ip), IfIndex: 10})
	if got, _ := dora(t, e, mac(1), 10); got.IsValid() {
		t.Fatalf("declined address given at once: %v", got)
	}
	*now = now.Add(reservedHold + time.Second)
	if got, _ := dora(t, e, mac(1), 10); got != ip {
		t.Fatalf("got %v", got)
	}
}

// A reservation on an address of this server is not handed out.
func TestReservedOwnAddress(t *testing.T) {
	e, _, _ := newEngine(t)
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r", ScopeID: firstScope(e, "eth0.10"), MAC: mac(1).String(), IP: "10.0.10.2"})
	if ip, _ := dora(t, e, mac(1), 10); ip.IsValid() {
		t.Fatalf("got %v", ip)
	}
	if r := e.Handle(context.Background(), Packet{Msg: request(mac(1), addr("10.0.10.2"), netip.Addr{}), IfIndex: 10}); isAck(r) {
		t.Fatal("acknowledged")
	}
}

// The rate limits of a relayed network: whatever giaddr a host writes, it
// shares one limit; and it cannot silence a client of another network.
func TestForgedGiaddrRateLimits(t *testing.T) {
	e, _, _ := newEngine(t)
	s := NewServer(e, 0, quiet)
	now := time.Now()
	clock := func() time.Time { return now }
	s.now = clock
	s.perMAC.SetClock(clock)
	s.perLink.SetClock(clock)
	s.perIface.SetClock(clock)
	n := 0
	for i := range 4 * linkBurst {
		gi := net.IPv4(10, 0, 40, byte(1+i%200))
		if s.admit(Packet{Msg: discover(mac(i), dhcpv4.WithGatewayIP(gi)), IfIndex: 1, Src: ipOf(gi)}) {
			n++
		}
	}
	if n > linkBurst || s.perLink.Len() != 1 {
		t.Fatalf("%d admitted, %d keys", n, s.perLink.Len())
	}
	// A client of VLAN 10, and its MAC address used elsewhere.
	for range 3 * macBurst {
		s.admit(Packet{Msg: discover(mac(7), noAgent), IfIndex: 10, Src: addr("10.0.99.9")})
		s.admit(Packet{Msg: discover(mac(7), gi40), IfIndex: 10, Src: addr("10.0.40.1")})
		s.admit(Packet{Msg: discover(mac(7)), IfIndex: 20})
	}
	if !s.admit(Packet{Msg: discover(mac(7)), IfIndex: 10}) {
		t.Fatal("client silenced from another network")
	}
	// All its networks together, an interface has a limit too.
	n = 0
	for i := range 3 * ifaceBurst {
		m := discover(mac(i))
		if i%2 == 0 {
			m = discover(mac(i), gi40)
		}
		now = now.Add(100 * time.Microsecond)
		if s.admit(Packet{Msg: m, IfIndex: 30}) {
			n++
		}
	}
	if n > ifaceBurst+ifaceRate {
		t.Fatalf("%d admitted on one interface", n)
	}
}

// Slow requests of one network leave room for the others.
func TestWorkersPerNetwork(t *testing.T) {
	w := NewWorkers(maxWorkers, ifaceWorkers, linkWorkers)
	take := func(ifIndex int, link string) (n int, free []func()) {
		for {
			f, ok := w.Acquire(ifIndex, link)
			if !ok {
				return n, free
			}
			n, free = n+1, append(free, f)
		}
	}
	a, freeA := take(10, "a")
	b, freeB := take(10, "b")
	c, freeC := take(20, "c")
	if a != linkWorkers || a+b != ifaceWorkers || c != maxWorkers-ifaceWorkers {
		t.Fatalf("a=%d b=%d c=%d", a, b, c)
	}
	for _, f := range append(append(freeA, freeB...), freeC...) {
		f()
	}
	if w.n != 0 || len(w.in) != 0 {
		t.Fatalf("not released: %+v", w)
	}
}

// Only a reply to the request sent counts as an answer to a ping.
func TestPingReplyMatched(t *testing.T) {
	sent := &icmp.Echo{ID: 7, Seq: 9, Data: []byte("0123456789abcdef")}
	reply := func(id, seq int, data string) *icmp.Message {
		return &icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte(data)}}
	}
	if !answers(reply(7, 9, "0123456789abcdef"), sent, true) || !answers(reply(3, 9, "0123456789abcdef"), sent, false) {
		t.Fatal("reply not recognized")
	}
	if answers(reply(7, 9, "leazone"), sent, true) || answers(reply(3, 9, "0123456789abcdef"), sent, true) || answers(reply(7, 1, "0123456789abcdef"), sent, false) {
		t.Fatal("forged reply accepted")
	}
}

// The addresses of a range are used in the same order as before: never used
// ones first, then the leases that ended first. A freed address is found.
func TestFreeAddressOrder(t *testing.T) {
	e, _, now := newEngine(t)
	id := firstScope(e, "eth0.10")
	scopes := scopesOf(e)
	scopes[id].RangeStart, scopes[id].RangeEnd = "10.0.10.100", "10.0.10.103"
	setConfig(e, scopes)
	ctx := context.Background()
	ips := map[int]netip.Addr{}
	for i := range 3 {
		ips[i], _ = dora(t, e, mac(i), 10)
	}
	give := func(i int) {
		e.Handle(ctx, Packet{Msg: release(mac(i), ips[i]), IfIndex: 10})
		*now = now.Add(time.Second)
	}
	give(2)
	give(0)
	if ip, _ := dora(t, e, mac(10), 10); ip != addr("10.0.10.103") {
		t.Fatalf("never used address not first: %v", ip)
	}
	if ip, _ := dora(t, e, mac(11), 10); ip != ips[2] {
		t.Fatalf("got %v, not the first ended %v", ip, ips[2])
	}
	if ip, _ := dora(t, e, mac(12), 10); ip != ips[0] {
		t.Fatalf("got %v", ip)
	}
	if ip, _ := dora(t, e, mac(13), 10); ip.IsValid() {
		t.Fatalf("pool full, got %v", ip)
	}
	e.Handle(ctx, Packet{Msg: release(mac(1), ips[1]), IfIndex: 10}) // same instant
	if ip, _ := dora(t, e, mac(13), 10); ip != ips[1] {
		t.Fatalf("freed address not found: %v", ip)
	}
	// Another range: the addresses found before are forgotten.
	scopes[id].RangeStart, scopes[id].RangeEnd = "10.0.10.200", "10.0.10.203"
	setConfig(e, scopes)
	if ip, _ := dora(t, e, mac(14), 10); ip != addr("10.0.10.200") && ip != addr("10.0.10.201") && ip != addr("10.0.10.202") && ip != addr("10.0.10.203") {
		t.Fatalf("got %v", ip)
	}
}

// A full pool of 65,000 addresses, all used once: requests do not read it
// all each time.
func TestLargePoolIsNotScannedEachTime(t *testing.T) {
	e, _, now := newEngine(t)
	id := firstScope(e, "eth0.10")
	scopes := scopesOf(e)
	scopes[id].Network, scopes[id].RangeStart, scopes[id].RangeEnd = "10.0.0.0/8", "10.1.0.0", "10.1.255.255"
	scopes[id].Exclusions = []dhcpconf.Range{{Start: "10.1.0.0", End: "10.1.0.9"}, {Start: "10.1.0.5", End: "10.1.0.19"}}
	setConfig(e, scopes)
	e.mu.Lock()
	for u := dhcpconf.U32(addr("10.1.0.20")); u <= dhcpconf.U32(addr("10.1.255.255")); u++ {
		e.setLease(&Lease{ScopeID: id, IP: dhcpconf.FromU32(u), MAC: fmt.Sprint(u), State: StateBound, Starts: *now, Ends: now.Add(time.Hour)})
	}
	start := time.Now()
	for i := range 20000 {
		if ip, ok := e.pick(e.scopes[id], mac(i).String(), "", netip.Addr{}, *now, nil); ok {
			t.Fatalf("got %v", ip)
		}
	}
	e.mu.Unlock()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("20000 requests on a full pool: %v", d)
	}
	if u := e.Usage()[id]; u.Size != 65536-20 || u.Used != u.Size || u.Active != u.Size {
		t.Fatalf("usage %+v", u)
	}
}

// Without another node, the changes to send do not pile up: one per address.
func TestOutboxBounded(t *testing.T) {
	e, _, now := newEngine(t)
	ip, _ := dora(t, e, mac(1), 10)
	for range 50 {
		*now = now.Add(time.Second)
		e.Handle(context.Background(), Packet{Msg: renew(mac(1), ip), IfIndex: 10})
	}
	out := e.TakeOutbox()
	if len(out) != 1 || out[0].State != StateBound || !out[0].Starts.Equal(*now) {
		t.Fatalf("outbox %+v", out)
	}
	// Sent again after a failure: a newer change stays.
	*now = now.Add(time.Second)
	e.Handle(context.Background(), Packet{Msg: renew(mac(1), ip), IfIndex: 10})
	e.Requeue(out)
	if got := e.TakeOutbox(); len(got) != 1 || !got[0].Starts.Equal(*now) {
		t.Fatalf("outbox %+v", got)
	}
	long := dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionClientIdentifier, make([]byte, maxClientID+1)))
	if r := e.Handle(context.Background(), Packet{Msg: discover(mac(9), long), IfIndex: 10}); r != nil {
		t.Fatal("client identifier without limit")
	}
}

// Boot options added to a reply stay out of the scope (run with -race).
func TestBootOptionsNotShared(t *testing.T) {
	opts := make([]dhcpconf.Option, 1, 8)
	opts[0] = dhcpconf.Option{Code: 42, Type: "ip", Value: "10.0.10.2"}
	sc := scope("a", "", 10, false)
	sc.Options, sc.NextServer, sc.BootFile = opts, "10.0.10.9", "pxe.0"
	s := &scopeRT{Scope: sc}
	req := discover(mac(1), dhcpv4.WithRequestedOptions(dhcpv4.OptionTFTPServerName, dhcpv4.OptionBootfileName))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if b := s.bootFor(req); len(b.Options) != 3 {
				t.Errorf("options %+v", b.Options)
			}
		})
	}
	wg.Wait()
	if opts[:2][1].Code != 0 {
		t.Fatal("written in the scope")
	}
}

// Another node of the cluster, or this one, changes address: no stale list.
func TestFreeAddressesFollowInterfaces(t *testing.T) {
	e, _, _ := newEngine(t)
	dora(t, e, mac(1), 10) // fills the list
	var next netip.Addr
	e.mu.Lock()
	next = dhcpconf.FromU32(e.scopes[firstScope(e, "eth0.10")].free.list[1].k)
	e.mu.Unlock()
	e.SetInterfaces([]netif.Interface{iface(10, "eth0.10", "10.0.10.2/24"), iface(11, "x", next.String()+"/24")}, map[string]bool{"eth0.10": true})
	if ip, _ := dora(t, e, mac(2), 10); ip == next || !ip.IsValid() {
		t.Fatalf("got %v", ip)
	}
}
