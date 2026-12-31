package dhcpsrv

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// A device boots from the network, then its system asks again with another
// client identifier while it still has the address of its reservation: the
// ping before a lease finds the device itself.
func TestReservedPingAnsweredByTheDeviceItself(t *testing.T) {
	e, h, _ := newEngine(t)
	id := firstScope(e, "eth0.10")
	scopes := scopesOf(e)
	scopes[id].PingCheck = true
	setConfig(e, scopes, &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(1).String(), IP: "10.0.10.9"})
	e.Pinger = fakePing{}
	if ip, _ := dora(t, e, mac(1), 10); ip.String() != "10.0.10.9" { // no client identifier
		t.Fatalf("first boot stage: %v", ip)
	}
	// Control: same client identity, never pinged.
	e.Pinger = fakePing{"10.0.10.9": true}
	if ip, _ := dora(t, e, mac(1), 10); ip.String() != "10.0.10.9" {
		t.Fatalf("same identity: %v", ip)
	}
	first := dhcpv4.WithOption(dhcpv4.OptClientIdentifier(append([]byte{1}, mac(1)...)))
	if ip, _ := dora(t, e, mac(1), 10, first); ip.String() != "10.0.10.9" {
		t.Fatalf("option 61: %v", ip)
	}
	duid := dhcpv4.WithOption(dhcpv4.OptClientIdentifier([]byte{255, 1, 2, 3, 4, 0, 2}))
	ip, _ := dora(t, e, mac(1), 10, duid)
	if l := leaseOf(e, addr("10.0.10.9")); ip.String() != "10.0.10.9" || l.State != StateBound {
		t.Fatalf("second identity of the reserved device got %v, its lease is now %q until %v, DNS records ended: %d", ip, l.State, l.Ends, h.ended)
	}
}

// Nodes cut from each other: the device renews at one, then releases within a
// minute. The other node must learn the release, not bring the lease back.
func TestReleaseSoonAfterRenewalWhileCut(t *testing.T) {
	for _, after := range []time.Duration{2 * time.Minute, 30 * time.Second} {
		p := newPair(t, 0)
		ip, _ := dora(t, p.b, mac(1), 10, waited)
		p.exchange()
		p.now = p.now.Add(30 * time.Minute)
		m := renew(mac(1), ip)
		waited(m)
		if !isAck(p.send(p.a, m)) { // not sent to b: cut
			t.Fatal("renewal refused")
		}
		p.now = p.now.Add(after)
		if _, err := p.a.Release(context.Background(), firstScope(p.a, "eth0.10"), ip); err != nil {
			t.Fatal(err)
		}
		p.now = p.now.Add(time.Minute)
		p.exchange()
		x, y := leaseOf(p.a, ip), leaseOf(p.b, ip)
		if x.State != StateReleased || y.State != StateReleased {
			t.Errorf("released %v after the renewal: a has %q until %v, b has %q", after, x.State, x.Ends, y.State)
		}
	}
}

// The release of a lease is being sent to the other node (it will fail): the
// address is not free yet.
func TestReleaseBeingSentKeepsAddress(t *testing.T) {
	ctx := context.Background()
	p := newPair(t, 0)
	id := firstScope(p.a, "eth0.10")
	scopes := scopesOf(p.a)
	scopes[id].RangeEnd = "10.0.10.101"
	setConfig(p.a, scopes)
	setConfig(p.b, scopes)
	ip, _ := dora(t, p.a, mac(1), 10, waited)
	p.exchange()
	p.a.Sync = func(context.Context) bool { return false }
	if _, err := p.a.Release(ctx, id, ip); err != nil {
		t.Fatal(err)
	}
	var r *Reply
	if p.a.SendOutbox(func(out []Lease) []Lease {
		r = p.send(p.a, discover(mac(2), waited))
		return out // not received
	}) || r == nil {
		r = p.send(p.a, discover(mac(2), waited)) // nor after the failure
	}
	if r == nil {
		// Received now: the address is free.
		sent := p.a.SendOutbox(func([]Lease) []Lease { return nil })
		p.now = p.now.Add(time.Minute) // the free addresses are not searched at each request
		if !sent || p.send(p.a, discover(mac(2), waited)) == nil {
			t.Fatal("address still kept once the other node knows the release")
		}
		return
	}
	got := ipOf(r.Msg.YourIPAddr)
	ack := p.send(p.a, request(mac(2), got, addr("10.0.10.2"), waited))
	m := renew(mac(1), ip)
	waited(m)
	old := p.send(p.b, m)
	t.Fatalf("%v: a gave it to another device (ack %v), b still renews it for the first one (ack %v)", got, isAck(ack), isAck(old))
}

// endingHooks runs during once while the first registration is under way.
type endingHooks struct {
	*hooks
	during func()
}

func (h *endingHooks) Bound(ctx context.Context, sc *dhcpconf.Scope, l Lease) string {
	if f := h.during; f != nil {
		h.during = nil
		f()
	}
	return h.hooks.Bound(ctx, sc, l)
}

// The lease ends (administrator, scope deleted) while the request that gave it
// is registering its name: nothing stays in DNS.
func TestEndedWhileRegistering(t *testing.T) {
	e, h, _ := newEngine(t)
	id := firstScope(e, "eth0.10")
	s := &endingHooks{hooks: h}
	e.Hooks = s
	s.during = func() {
		if _, err := e.Release(context.Background(), id, addr("10.0.10.100")); err != nil {
			t.Error(err)
		}
	}
	ip, _ := dora(t, e, mac(1), 10, dhcpv4.WithOption(dhcpv4.OptHostName("pc")))
	e.WaitHooks(context.Background())
	if l := leaseOf(e, ip); l.State != StateReleased || h.log[len(h.log)-1] != "Ended "+l.Key()+" "+ip.String() {
		t.Fatalf("lease %s, name %q, DNS calls %v", l.State, l.DNSName, h.log)
	}
}

// A device takes the offer of node b, finds its address in use and declines
// it: node a must not report b as another DHCP server.
func TestDeclinedPeerLeaseIsNotAnotherServer(t *testing.T) {
	for _, declined := range []bool{false, true} {
		p := newPair(t, 0)
		of := p.send(p.b, discover(mac(1), waited))
		if of == nil {
			t.Fatal("no offer")
		}
		ip := ipOf(of.Msg.YourIPAddr)
		req := func(e *Engine) *Reply { return p.send(e, request(mac(1), ip, addr("10.0.10.3"), waited)) }
		if req(p.a) != nil || !isAck(req(p.b)) {
			t.Fatal("b should answer alone")
		}
		p.exchange()
		if declined {
			p.now = p.now.Add(3 * time.Second)
			m := decline(mac(1), ip, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(addr("10.0.10.3").AsSlice()))))
			p.send(p.a, m)
			p.send(p.b, m)
			p.exchange()
			p.same(ip, StateDeclined)
		}
		p.now = p.now.Add(time.Minute)
		if l := p.a.OtherServers(true); len(l) != 0 {
			t.Fatalf("declined %v: node b reported as another DHCP server: %+v", declined, l)
		}
	}
}

type pingFunc func() bool

func (f pingFunc) InUse(context.Context, netip.Addr) bool { return f() }

// Both nodes answer a device with a reservation. The lease that b gave arrives
// while a pings: the device itself answers.
func TestLeaseOfPeerArrivesDuringPing(t *testing.T) {
	want := addr("10.0.10.50")
	p := newPair(t, 0, &dhcpconf.Reservation{ID: "r", IP: want.String(), MAC: mac(1).String()})
	scopes := scopesOf(p.a)
	scopes[firstScope(p.a, "eth0.10")].PingCheck = true
	setConfig(p.a, scopes, &dhcpconf.Reservation{ID: "r", ScopeID: firstScope(p.a, "eth0.10"), IP: want.String(), MAC: mac(1).String()})
	p.a.Pinger = pingFunc(func() bool {
		dora(t, p.b, mac(1), 10, waited)
		p.a.ApplyRemote(context.Background(), p.b.TakeOutbox())
		return true
	})
	p.send(p.a, discover(mac(1), waited))
	p.exchange()
	if l := leaseOf(p.b, want); l.State != StateBound {
		t.Fatalf("the lease in use is now %q on both nodes", l.State)
	}
}

type sweepHooks struct {
	*hooks
	during func(Lease)
}

func (h *sweepHooks) Ended(ctx context.Context, sc *dhcpconf.Scope, l Lease) {
	if f := h.during; f != nil {
		h.during = nil
		f(l)
	}
	h.hooks.Ended(ctx, sc, l)
}

// Two leases expire together. While the records of one are removed, the device
// of the other comes back for its address.
func TestBoundAgainDuringSweep(t *testing.T) {
	e, h, now := newEngine(t)
	s := &sweepHooks{hooks: h}
	e.Hooks = s
	ips := map[int]netip.Addr{}
	for i := 1; i <= 2; i++ {
		ips[i], _ = dora(t, e, mac(i), 10)
	}
	*now = now.Add(2 * time.Hour)
	back := 0
	s.during = func(l Lease) {
		back = 1
		if l.MAC == mac(1).String() {
			back = 2
		}
		if ip, _ := dora(t, e, mac(back), 10); ip != ips[back] {
			t.Fatalf("got %v", ip)
		}
	}
	e.Sweep(context.Background())
	l := leaseOf(e, ips[back])
	if end := "Ended " + l.Key() + " " + l.IP.String(); l.State != StateBound || h.log[len(h.log)-1] == end {
		t.Fatalf("lease of device %d is %s, DNS calls %v", back, l.State, h.log)
	}
}

// The names registered no more in a scope are free again for the clients of
// the others, although its reservations are still there.
func TestNamesFreedWithoutRegistration(t *testing.T) {
	set := func(on bool) map[string]*scopeRT {
		return map[string]*scopeRT{"s": {Scope: &dhcpconf.Scope{DDNSEnabled: on}, reserved: map[uint32]*dhcpconf.Reservation{1: {Hostname: "nas"}}}}
	}
	for _, c := range []struct{ old, new, want bool }{{true, false, true}, {true, true, false}, {false, true, false}, {false, false, false}} {
		if got := freedNames(set(c.old), set(c.new))["nas"]; got != c.want {
			t.Errorf("registration %v then %v: freed %v, want %v", c.old, c.new, got, c.want)
		}
	}
}

// A foreign DHCP server (10.0.10.66) gives an address of the range to device 1.
// Within 30 s the other node (b) finds that address in use. Node a (primary: the
// only one that sends the alert) must still report the foreign server.
func TestForeignServerNotHiddenByConflict(t *testing.T) {
	for _, how := range []string{"nothing", "ping", "decline"} {
		t.Run(how, func(t *testing.T) {
			p := newPair(t, 0)
			id := firstScope(p.b, "eth0.10")
			scopes := scopesOf(p.b)
			scopes[id].PingCheck = how == "ping"
			setConfig(p.a, scopes)
			setConfig(p.b, scopes)
			// The address that b gives first to a new client.
			of := p.send(p.b, discover(mac(9), waited))
			ip := ipOf(of.Msg.YourIPAddr)
			p.exchange()
			p.now = p.now.Add(2 * time.Minute) // that offer is over
			// Device 1 takes it from the foreign server.
			for _, e := range []*Engine{p.a, p.b} {
				if p.send(e, request(mac(1), ip, addr("10.0.10.66"), waited)) != nil {
					t.Fatal("answered a request for another server")
				}
			}
			p.now = p.now.Add(3 * time.Second)
			switch how {
			case "ping": // another device asks b, device 1 answers the ping
				p.b.Pinger = fakePing{ip.String(): true}
				p.send(p.b, discover(mac(9), waited))
			case "decline": // another device is given it by b, and declines it
				if !isAck(p.send(p.b, request(mac(9), ip, addr("10.0.10.3"), waited))) {
					t.Fatal("no lease")
				}
				p.exchange()
				p.send(p.b, decline(mac(9), ip, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(addr("10.0.10.3").AsSlice())))))
			}
			p.exchange()
			if how != "nothing" {
				p.same(ip, StateDeclined)
			}
			p.now = p.now.Add(time.Minute)
			if l := p.a.OtherServers(true); len(l) != 1 {
				t.Fatalf("the foreign DHCP server is not reported by a (b reports %d)", len(p.b.OtherServers(true)))
			}
		})
	}
}
