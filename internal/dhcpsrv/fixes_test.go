package dhcpsrv

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/netif"
)

// A lease still bound here but past its end, expired by the peer: its DNS
// records are removed once (not by ApplyRemote and Sweep both, nor by none).
func TestApplyRemoteExpiredEndsUnsweptLease(t *testing.T) {
	e, h, now := newEngine(t)
	e.NodeID = "a"
	ctx := context.Background()
	ip, _ := dora(t, e, mac(1), 10)
	*now = now.Add(3601 * time.Second)
	l := *leaseOf(e, ip)
	l.State, l.DNSName, l.Owner, l.HLC = StateExpired, "", "b", l.HLC+1
	e.ApplyRemote(ctx, []Lease{l})
	e.Sweep(ctx)
	if h.ended != 1 {
		t.Fatalf("ended hooks = %d", h.ended)
	}
	// Same client, still bound but past its end on the peer: Sweep ends it, once.
	ip2, _ := dora(t, e, mac(2), 10)
	*now = now.Add(3601 * time.Second)
	l = *leaseOf(e, ip2)
	l.Owner, l.HLC = "b", l.HLC+1
	e.ApplyRemote(ctx, []Lease{l})
	e.Sweep(ctx)
	if h.ended != 2 {
		t.Fatalf("ended hooks = %d", h.ended)
	}
}

// A bound client renaming itself through DISCOVER + REQUEST gets its new
// DNS name.
func TestRediscoverRenameUpdatesDNS(t *testing.T) {
	e, _, _ := newEngine(t)
	ip, _ := dora(t, e, mac(1), 10, dhcpv4.WithOption(dhcpv4.OptHostName("old")))
	ip2, _ := dora(t, e, mac(1), 10, dhcpv4.WithOption(dhcpv4.OptHostName("new")))
	if ip2 != ip {
		t.Fatalf("address changed: %v then %v", ip, ip2)
	}
	if l := leaseOf(e, ip); l.Hostname != "new" || l.DNSName != "new.lan." {
		t.Fatalf("host=%q dns=%q", l.Hostname, l.DNSName)
	}
}

// A bound lease past its end, not swept yet, taken by another client: the
// DNS records of the former holder are removed.
func TestExpiredBoundLeaseTakenEndsFormerHolder(t *testing.T) {
	for _, initReboot := range []bool{false, true} {
		e, h, now := newEngine(t)
		ctx := context.Background()
		scopes := scopesOf(e)
		id := firstScope(e, "eth0.10")
		scopes[id].RangeEnd = "10.0.10.100" // a single address
		setConfig(e, scopes)
		ip, _ := dora(t, e, mac(1), 10)
		*now = now.Add(3601 * time.Second)
		if initReboot {
			r := e.Handle(ctx, Packet{Msg: request(mac(2), ip, netip.Addr{}), IfIndex: 10})
			if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck {
				t.Fatalf("INIT-REBOOT: %v", r)
			}
		} else if ip2, _ := dora(t, e, mac(2), 10); ip2 != ip {
			t.Fatalf("got %v", ip2)
		}
		if h.ended != 1 || h.log[1] != "Ended mac:"+mac(1).String()+" "+ip.String() {
			t.Fatalf("initReboot=%v hooks: %q", initReboot, h.log)
		}
		e.Sweep(ctx)
		if h.ended != 1 {
			t.Fatalf("ended twice: %q", h.log)
		}
	}
}

// The same MAC adding or dropping a client identifier (option 61): the DNS
// owner key changes, the records follow it.
func TestClientIDChangeMovesDNSOwner(t *testing.T) {
	e, h, _ := newEngine(t)
	ctx := context.Background()
	cid := dhcpv4.WithOption(dhcpv4.OptClientIdentifier([]byte{1, 2, 3}))
	ip, _ := dora(t, e, mac(1), 10, dhcpv4.WithOption(dhcpv4.OptHostName("pc")))
	if ip2, _ := dora(t, e, mac(1), 10, cid); ip2 != ip {
		t.Fatalf("got %v then %v", ip, ip2)
	}
	// Renewal without option 61 again.
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10}); r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("renew: %v", r)
	}
	m, k := "mac:"+mac(1).String()+" "+ip.String(), "id:01:02:03 "+ip.String()
	want := []string{"Bound " + m, "Ended " + m, "Bound " + k, "Ended " + k, "Bound " + m}
	if fmt.Sprint(h.log) != fmt.Sprint(want) {
		t.Fatalf("hooks: %q", h.log)
	}
	// The peer sees the change the other way round.
	l := *leaseOf(e, ip)
	l.ClientID, l.Owner, l.HLC = "01:02:03", "b", l.HLC+1
	e.ApplyRemote(ctx, []Lease{l})
	if got := h.log[len(h.log)-2:]; fmt.Sprint(got) != fmt.Sprint([]string{"Ended " + m, "Bound " + k}) {
		t.Fatalf("ApplyRemote hooks: %q", h.log)
	}
}

// A request without client identity (hlen 0, no option 61) is ignored: it
// would match a declined address (no identity either) or another such client.
func TestNoClientIdentity(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx := context.Background()
	ip, _ := dora(t, e, mac(1), 10)
	decline, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeDecline), dhcpv4.WithHwAddr(mac(1)),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.IP(ip.AsSlice()))))
	e.Handle(ctx, Packet{Msg: decline, IfIndex: 10})
	noID := func(d *dhcpv4.DHCPv4) { d.ClientHWAddr = nil; d.HWType = 0 }
	if r := e.Handle(ctx, Packet{Msg: request(mac(1), ip, netip.Addr{}, noID), IfIndex: 10}); r != nil && r.Msg.MessageType() == dhcpv4.MessageTypeAck {
		t.Fatal("declined address acknowledged to a client without identity")
	}
	if r := e.Handle(ctx, Packet{Msg: discover(mac(1), noID), IfIndex: 10}); r != nil {
		t.Fatalf("client without identity answered: %v", r.Msg.MessageType())
	}
	l := Lease{State: StateDeclined}
	if l.sameClient("", "") {
		t.Fatal("two empty identities are the same client")
	}
}

// OFFER and ACK go to ciaddr only when it is the client's address.
func TestReplyNotSentToArbitraryCiaddr(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx := context.Background()
	ci := dhcpv4.WithClientIP(net.IPv4(8, 8, 8, 8))
	off := e.Handle(ctx, Packet{Msg: discover(mac(1), ci), IfIndex: 10})
	if off == nil || off.To.IsValid() || !off.Broadcast {
		t.Fatalf("OFFER: %+v", off)
	}
	ip := ipOf(off.Msg.YourIPAddr)
	ack := e.Handle(ctx, Packet{Msg: request(mac(1), ip, ipOf(off.Msg.ServerIdentifier()), ci), IfIndex: 10})
	if ack == nil || ack.Msg.MessageType() != dhcpv4.MessageTypeAck || ack.To.IsValid() || !ack.Broadcast {
		t.Fatalf("ACK: %+v", ack)
	}
	// A renewal is answered by unicast.
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10}); r == nil || r.To != ip || r.Broadcast {
		t.Fatalf("renewal: %+v", r)
	}
}

// RENEWING (RFC 2131 §4.3.2): a relayed client renews by unicast, without
// giaddr. The scope is the one of ciaddr, the reply goes to ciaddr.
func TestRelayedClientRenewsByUnicast(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx := context.Background()
	ip, _ := dora(t, e, mac(1), 1, dhcpv4.WithGatewayIP(net.IPv4(10, 0, 40, 1)))
	if !netip.MustParsePrefix("10.0.40.0/24").Contains(ip) {
		t.Fatalf("relayed lease: %v", ip)
	}
	us := netip.MustParseAddr("192.168.1.2") // reached through the uplink (DHCP off there)
	r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 1, Dst: us, Src: ip})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck || r.To != ip || r.Broadcast || r.ToRelay || r.Src != us {
		t.Fatalf("renewal: %+v", r)
	}
	// Received on a direct VLAN (the server answers ARP for all its addresses).
	r = e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10, Dst: us, Src: ip})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck || r.To != ip || r.Broadcast {
		t.Fatalf("renewal received on VLAN 10: %+v", r)
	}
	// A lease the client does not hold: NAK by unicast, never an ACK.
	other := netip.MustParseAddr("10.0.40.140")
	r = e.Handle(ctx, Packet{Msg: renew(mac(2), other), IfIndex: 10, Dst: us, Src: other})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak || r.To != other || r.Broadcast {
		t.Fatalf("unknown lease: %+v", r)
	}
	// Source address other than ciaddr: not a renewal of that address.
	r = e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10, Dst: us, Src: netip.MustParseAddr("10.0.10.77")})
	if r != nil && r.Msg.MessageType() == dhcpv4.MessageTypeAck {
		t.Fatalf("renewal from another address acknowledged: %+v", r)
	}
}

// The server's own address is never handed out.
func TestOwnAddressNotAllocated(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	scopes[id].RangeStart, scopes[id].RangeEnd = "10.0.10.2", "10.0.10.2" // 10.0.10.2 is eth0.10
	setConfig(e, scopes)
	if ip, r := dora(t, e, mac(1), 10); ip.IsValid() || r != nil {
		t.Fatalf("got %v", ip)
	}
	r := e.Handle(context.Background(), Packet{Msg: request(mac(1), netip.MustParseAddr("10.0.10.2"), netip.Addr{}), IfIndex: 10})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("INIT-REBOOT for our address: %v", r)
	}
	if u := e.Usage()[id]; u.Size != 0 {
		t.Fatalf("usage: %+v", u)
	}
}

// The VIP and the peer's address are not on this node's interfaces but are
// never handed out either.
func TestHostAddressesNotAllocated(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	scopes[id].RangeStart, scopes[id].RangeEnd = "10.0.10.150", "10.0.10.151"
	setConfig(e, scopes)
	e.SetHostAddresses([]netip.Addr{netip.MustParseAddr("10.0.10.150"), netip.MustParseAddr("10.0.10.151")})
	if ip, _ := dora(t, e, mac(1), 10); ip.IsValid() {
		t.Fatalf("got %v", ip)
	}
	if u := e.Usage()[id]; u.Size != 0 {
		t.Fatalf("usage: %+v", u)
	}
}

// A reserved address in quarantine (declined): the log says so, not "pool
// exhausted".
func TestReservedAddressInConflictLog(t *testing.T) {
	e, _, _ := newEngine(t)
	var buf bytes.Buffer
	e.log = slog.New(slog.NewTextHandler(&buf, nil))
	e.logs = NewLogLimit(e.log)
	id := firstScope(e, "eth0.10")
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(42).String(), IP: "10.0.10.100"})
	ip, _ := dora(t, e, mac(42), 10)
	dec, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeDecline), dhcpv4.WithHwAddr(mac(42)),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.IP(ip.AsSlice()))))
	e.Handle(context.Background(), Packet{Msg: dec, IfIndex: 10})
	buf.Reset()
	if ip2, _ := dora(t, e, mac(42), 10); ip2.IsValid() {
		t.Fatalf("declined reserved address given: %v", ip2)
	}
	if out := buf.String(); strings.Contains(out, "pool exhausted") || !strings.Contains(out, "reserved address in conflict") {
		t.Fatalf("log: %s", out)
	}
}

// The host name of a DHCP event is cleaned of control characters.
func TestEventHostnameCleaned(t *testing.T) {
	if got := cleanHostname("pc\x1b[31m\nbad\xff" + strings.Repeat("x", 100)); strings.ContainsAny(got, "\x1b\n") || len([]rune(got)) > 64 {
		t.Fatalf("not cleaned: %q", got)
	}
	if got := cleanHostname("iPhone de Léa"); got != "iPhone de Léa" {
		t.Fatalf("normal name changed: %q", got)
	}
}

// Cut from the peer, a node expires a lease the peer renewed meanwhile: when
// they meet again the renewal wins, on both nodes, in any order.
func TestPeerRenewalWinsOverLocalExpiry(t *testing.T) {
	a, _, nowA := newEngine(t)
	b, _, nowB := newEngine(t)
	a.NodeID, b.NodeID = "a", "b"
	setConfig(b, scopesOf(a))
	ctx := context.Background()
	ip, _ := dora(t, a, mac(1), 10)
	b.ApplyRemote(ctx, a.TakeOutbox())
	*nowA = nowA.Add(1800 * time.Second)
	if r := a.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10}); r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("renewal: %v", r)
	}
	*nowA = nowA.Add(1815 * time.Second)
	*nowB = *nowA
	a.Sweep(ctx)
	b.Sweep(ctx)
	if st := leaseOf(b, ip).State; st != StateExpired {
		t.Fatalf("lease on b: %s", st)
	}
	if out := b.TakeOutbox(); len(out) != 0 {
		t.Fatalf("expiry sent to the peer: %+v", out)
	}
	a.ApplyRemote(ctx, b.Leases())
	b.ApplyRemote(ctx, a.Leases())
	for _, e := range []*Engine{a, b} {
		if st := leaseOf(e, ip).State; st != StateBound {
			t.Fatalf("lease on %s: %s", e.NodeID, st)
		}
	}
}

// The same device with another client identifier (PXE firmware then OS)
// gets its reserved address at once; another device still does not.
func TestReservationSameMACOtherClientID(t *testing.T) {
	e, _, _ := newEngine(t)
	id := firstScope(e, "eth0.10")
	res := &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(42).String(), IP: "10.0.10.60"}
	setConfig(e, scopesOf(e), res)
	pxe := dhcpv4.WithOption(dhcpv4.OptClientIdentifier(append([]byte{1}, mac(42)...)))
	duid := dhcpv4.WithOption(dhcpv4.OptClientIdentifier([]byte{255, 1, 2, 3, 4, 0, 2}))
	for _, cid := range []dhcpv4.Modifier{pxe, duid, pxe} {
		if ip, _ := dora(t, e, mac(42), 10, cid); ip.String() != res.IP {
			t.Fatalf("got %v", ip)
		}
	}
	// INIT-REBOOT of the other system.
	want := netip.MustParseAddr(res.IP)
	r := e.Handle(context.Background(), Packet{Msg: request(mac(42), want, netip.Addr{}, duid), IfIndex: 10})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("INIT-REBOOT: %v", r)
	}
	// Reservation moved to another device: it waits for the end of the lease.
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r2", ScopeID: id, MAC: mac(43).String(), IP: res.IP})
	if ip, _ := dora(t, e, mac(43), 10); ip.IsValid() {
		t.Fatalf("address in use given to another device: %v", ip)
	}
}

// RFC 2131 §4.4.6: a relayed client releases by unicast, without giaddr. The
// events of its renewals and releases name its scope, not the one of the
// receiving interface.
func TestRelayedClientReleasesByUnicast(t *testing.T) {
	e, h, _ := newEngine(t)
	ctx := context.Background()
	var evs []Event
	e.OnEvent = func(ev Event) { evs = append(evs, ev) }
	ip, _ := dora(t, e, mac(1), 1, dhcpv4.WithGatewayIP(net.IPv4(10, 0, 40, 1)))
	scopeID := leaseOf(e, ip).ScopeID
	us := netip.MustParseAddr("10.0.10.2")
	release := func(hw net.HardwareAddr, src netip.Addr) {
		m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeRelease), dhcpv4.WithHwAddr(hw), dhcpv4.WithClientIP(net.IP(ip.AsSlice())),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(us.AsSlice()))))
		e.Handle(ctx, Packet{Msg: m, IfIndex: 10, Dst: us, Src: src})
	}
	e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10, Dst: us, Src: ip})
	if ev := evs[len(evs)-1]; ev.Kind != "ack" || ev.ScopeID != scopeID {
		t.Fatalf("renewal event: %+v", ev)
	}
	release(mac(1), netip.MustParseAddr("10.0.10.77")) // forged from VLAN 10
	release(mac(2), ip)                                // another client
	if st := leaseOf(e, ip).State; st != StateBound {
		t.Fatalf("released by someone else: %s", st)
	}
	release(mac(1), ip)
	if st := leaseOf(e, ip).State; st != StateReleased || h.ended != 1 {
		t.Fatalf("state %s, ended %d", st, h.ended)
	}
	if ev := evs[len(evs)-1]; ev.Kind != "release" || ev.ScopeID != scopeID {
		t.Fatalf("release event: %+v", ev)
	}
}

// A relayed client renews without its relay: what the relay said of its place
// is kept, until the client asks from somewhere else.
func TestRelayInfoKeptOnRenewal(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx := context.Background()
	port := func(name string) dhcpv4.Modifier {
		return dhcpv4.WithOption(dhcpv4.OptRelayAgentInfo(dhcpv4.OptGeneric(subCircuitID, []byte(name)), dhcpv4.OptGeneric(subRemoteID, []byte("sw1"))))
	}
	ip, _ := dora(t, e, mac(1), 1, gi40, port("Gi1/0/7"))
	where := func() string {
		l := leaseOf(e, ip)
		return l.GIAddr + " " + l.CircuitID + " " + l.RemoteID
	}
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 1, Dst: addr("192.168.1.2"), Src: ip}); !isAck(r) {
		t.Fatalf("renewal: %v", r)
	}
	if got := where(); got != "10.0.40.1 Gi1/0/7 sw1" {
		t.Fatalf("after the renewal: %q", got)
	}
	if ip2, _ := dora(t, e, mac(1), 1, gi40, port("Gi1/0/8")); ip2 != ip || where() != "10.0.40.1 Gi1/0/8 sw1" {
		t.Fatalf("other port: %v %q", ip2, where())
	}
	// The network is now served directly.
	scopes := scopesOf(e)
	for _, s := range scopes {
		if s.Relay {
			s.Relay, s.Interface = false, ptr("eth0.40")
		}
	}
	setConfig(e, scopes)
	e.SetInterfaces([]netif.Interface{iface(40, "eth0.40", "10.0.40.2/24")}, map[string]bool{"eth0.40": true})
	if r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 40, Dst: addr("10.0.40.2"), Src: ip}); !isAck(r) {
		t.Fatalf("direct renewal: %v", r)
	}
	if l := leaseOf(e, ip); l.GIAddr != "" {
		t.Fatalf("relay kept on a direct network: %+v", l)
	}
}

// A reservation made before the address became the virtual IP, or the one of
// the other node: it is not given, even asked for by its client.
func TestReservedHostAddressNotGiven(t *testing.T) {
	e, _, _ := newEngine(t)
	vip := addr("10.0.10.9")
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r1", ScopeID: firstScope(e, "eth0.10"), MAC: mac(1).String(), IP: vip.String()})
	e.SetHostAddresses([]netip.Addr{vip})
	if r := e.Handle(context.Background(), Packet{Msg: discover(mac(1)), IfIndex: 10}); r != nil {
		t.Fatalf("offered: %v", r.Msg)
	}
	r := e.Handle(context.Background(), Packet{Msg: request(mac(1), vip, netip.Addr{}), IfIndex: 10})
	if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("request: %v", r)
	}
}

// A reserved address that answers a ping: its client, which gets no other one,
// does not wait as long as for an address of the range.
func TestReservedAddressPingedHold(t *testing.T) {
	e, _, now := newEngine(t)
	id := firstScope(e, "eth0.10")
	scopes := scopesOf(e)
	scopes[id].PingCheck = true
	setConfig(e, scopes, &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(1).String(), IP: "10.0.10.9"})
	e.Pinger = fakePing{"10.0.10.9": true, "10.0.10.100": true}
	if ip, _ := dora(t, e, mac(1), 10); ip.IsValid() {
		t.Fatalf("address in use given: %v", ip)
	}
	dora(t, e, mac(2), 10)
	if d := leaseOf(e, addr("10.0.10.100")).Ends.Sub(*now); d != declineHold {
		t.Fatalf("address of the range: %v", d)
	}
	e.Pinger = fakePing{}
	*now = now.Add(reservedHold)
	if ip, _ := dora(t, e, mac(1), 10); ip.String() != "10.0.10.9" {
		t.Fatalf("after %v: %v", reservedHold, ip)
	}
}

// haPair is two nodes, a (10.0.10.2) and b (10.0.10.3), which share the
// range. The clock of b is ahead of the one of a.
type haPair struct {
	t   *testing.T
	a   *Engine
	b   *Engine
	now time.Time
}

func newPair(t *testing.T, ahead time.Duration, res ...*dhcpconf.Reservation) *haPair {
	t.Helper()
	a, _, _ := newEngine(t)
	b, _, _ := newEngine(t)
	p := &haPair{t: t, a: a, b: b, now: time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)}
	a.Now, b.Now = func() time.Time { return p.now }, func() time.Time { return p.now.Add(ahead) }
	scopes := scopesOf(a)
	for _, r := range res {
		r.ScopeID = firstScope(a, "eth0.10")
	}
	setConfig(a, scopes, res...)
	setConfig(b, scopes, res...)
	b.SetInterfaces([]netif.Interface{iface(10, "eth0.10", "10.0.10.3/24"), iface(20, "eth0.20", "10.0.20.3/24")},
		map[string]bool{"eth0.10": true, "eth0.20": true})
	nodes := []string{"a", "b"}
	for i, e := range []*Engine{a, b} {
		e.NodeID = nodes[i]
		e.SetPolicy(AddressOwner(nodes, nodes[i]), Buckets(nodes, nodes[i]))
	}
	return p
}

// waited: a client that no node answered at first asks both.
func waited(m *dhcpv4.DHCPv4) { m.NumSeconds = 10 }

func (p *haPair) send(e *Engine, m *dhcpv4.DHCPv4) *Reply {
	return e.Handle(context.Background(), Packet{Msg: m, IfIndex: 10, Src: ipOf(m.ClientIPAddr)})
}

// exchange sends the changes both ways until there are none.
func (p *haPair) exchange() {
	p.t.Helper()
	ctx := context.Background()
	for range 10 {
		x, y := p.a.TakeOutbox(), p.b.TakeOutbox()
		if len(x)+len(y) == 0 {
			return
		}
		p.b.ApplyRemote(ctx, x)
		p.a.ApplyRemote(ctx, y)
	}
	p.t.Fatal("the nodes send changes for ever")
}

// same checks that both nodes have the same lease, in this state.
func (p *haPair) same(ip netip.Addr, state string) *Lease {
	p.t.Helper()
	x, y := leaseOf(p.a, ip), leaseOf(p.b, ip)
	if x == nil || y == nil || x.State != state || y.State != state || x.HLC != y.HLC || !x.Ends.Equal(y.Ends) {
		p.t.Fatalf("want %s, a: %+v, b: %+v", state, x, y)
	}
	return x
}

// Both nodes offer a device its reserved address, it takes the offer of one:
// its lease stays, whatever the clocks and the order of the messages.
func TestBothNodesOfferSameAddress(t *testing.T) {
	want := netip.MustParseAddr("10.0.10.50")
	for _, ahead := range []time.Duration{0, time.Second, -time.Second} {
		for _, late := range []bool{false, true} { // the other node reads the REQUEST after the exchange
			p := newPair(t, ahead, &dhcpconf.Reservation{ID: "r", IP: want.String(), MAC: mac(1).String()})
			for _, e := range []*Engine{p.a, p.b} {
				if r := p.send(e, discover(mac(1), waited)); r == nil || ipOf(r.Msg.YourIPAddr) != want {
					t.Fatalf("offer: %v", r)
				}
			}
			p.now = p.now.Add(5 * time.Millisecond)
			req := func(e *Engine) *Reply { return p.send(e, request(mac(1), want, addr("10.0.10.2"), waited)) }
			if !late && req(p.b) != nil {
				t.Fatal("answered a request for the other server")
			}
			if !isAck(req(p.a)) {
				t.Fatal("no lease")
			}
			if late {
				p.b.ApplyRemote(context.Background(), p.a.TakeOutbox())
				req(p.b)
			}
			for _, l := range p.b.TakeOutbox() {
				if l.State == StateReleased {
					t.Fatalf("ahead %v: release sent for the address the other node gave", ahead)
				}
				p.a.ApplyRemote(context.Background(), []Lease{l})
			}
			p.exchange()
			p.same(want, StateBound)
			m := renew(mac(1), want)
			waited(m)
			if !isAck(p.send(p.a, m)) {
				t.Fatalf("ahead %v: renewal refused", ahead)
			}
		}
	}
}

// A device with a lease that looks for a server again: what it was offered
// changes nothing, this node does not send it as something new.
func TestDiscoverLeavesLeaseAlone(t *testing.T) {
	p := newPair(t, 0, &dhcpconf.Reservation{ID: "r", IP: "10.0.10.50", MAC: mac(1).String()})
	ip, _ := dora(t, p.a, mac(1), 10, waited)
	p.exchange()
	was := *leaseOf(p.b, ip)
	p.now = p.now.Add(time.Minute)
	if r := p.send(p.b, discover(mac(1), waited)); r == nil || ipOf(r.Msg.YourIPAddr) != ip {
		t.Fatalf("offer: %v", r)
	}
	if out := p.b.TakeOutbox(); len(out) != 0 {
		t.Fatalf("sent to the other node: %+v", out)
	}
	if l := leaseOf(p.b, ip); l.HLC != was.HLC || l.Ends != was.Ends || l.State != StateBound {
		t.Fatalf("was %+v, now %+v", was, *l)
	}
}

// A node of a version before 1.9.5 releases its offer when the client took
// the one of the other node, for the same address: the lease stays, and that
// node gets it back. A real end always counts.
func TestOfferReleasedByOldPeer(t *testing.T) {
	ctx := context.Background()
	res := func() *dhcpconf.Reservation {
		return &dhcpconf.Reservation{ID: "r", IP: "10.0.10.50", MAC: mac(1).String()}
	}
	p := newPair(t, time.Second, res())
	ip, _ := dora(t, p.a, mac(1), 10, waited)
	p.a.TakeOutbox()
	old := *leaseOf(p.a, ip)
	old.State, old.Owner, old.HLC = StateReleased, "b", old.HLC+1000
	old.Starts, old.Ends = p.now.Add(990*time.Millisecond), p.now.Add(time.Second)
	p.a.ApplyRemote(ctx, []Lease{old})
	if l := leaseOf(p.a, ip); l.State != StateBound {
		t.Fatalf("lease lost: %+v", l)
	}
	if out := p.a.TakeOutbox(); len(out) != 1 || out[0].State != StateBound || out[0].HLC <= old.HLC {
		t.Fatalf("the other node keeps the release: %+v", out)
	}

	// Ends on b, whose clock is late: they win on both nodes.
	for what, end := range map[string]func(p *haPair, ip netip.Addr) string{
		"released by the device": func(p *haPair, ip netip.Addr) string {
			m := renew(mac(1), ip)
			m.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeRelease))
			m.UpdateOption(dhcpv4.OptServerIdentifier(net.IP(addr("10.0.10.3").AsSlice())))
			p.send(p.b, m)
			return StateReleased
		},
		"declined": func(p *haPair, ip netip.Addr) string {
			m := request(mac(1), ip, addr("10.0.10.3"))
			m.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDecline))
			p.send(p.b, m)
			return StateDeclined
		},
		"released by the administrator": func(p *haPair, ip netip.Addr) string {
			if _, err := p.b.Release(ctx, firstScope(p.b, "eth0.10"), ip); err != nil {
				t.Fatal(err)
			}
			return StateReleased
		},
	} {
		t.Run(what, func(t *testing.T) {
			p := newPair(t, -5*time.Second, res())
			ip, _ := dora(t, p.a, mac(1), 10, waited)
			p.exchange()
			p.now = p.now.Add(time.Second)
			state := end(p, ip)
			p.exchange()
			p.same(ip, state)
		})
	}
}

// Both nodes answer a client that looks for any server; the one that does not
// own its address gives only the time left. The client may have the longer
// lease: both nodes keep that one, even once the other is over.
func TestLongerAnswerWins(t *testing.T) {
	ctx := context.Background()
	for _, ahead := range []time.Duration{0, 2 * time.Second, -2 * time.Second} {
		for _, over := range []bool{false, true} {
			p := newPair(t, ahead)
			n := 1
			for !Buckets([]string{"a", "b"}, "a")(ClientHash(discover(mac(n)))) {
				n++
			}
			ip, _ := dora(t, p.a, mac(n), 10)
			p.exchange()
			first := leaseOf(p.b, ip).Ends
			p.now = p.now.Add(50 * time.Minute)
			cut := func(context.Context) bool { return false }
			p.a.Sync, p.b.Sync = cut, cut
			var got [2]time.Duration
			for i, e := range []*Engine{p.a, p.b} {
				m := renew(mac(n), ip)
				waited(m)
				r := p.send(e, m)
				if !isAck(r) {
					t.Fatalf("rebinding: %v", r)
				}
				got[i] = r.Msg.IPAddressLeaseTime(0)
				p.now = p.now.Add(2 * time.Millisecond)
			}
			if got[0] != time.Hour || got[1] > 11*time.Minute || !leaseOf(p.b, ip).Ends.Equal(first) {
				t.Fatalf("given %v", got)
			}
			if over {
				p.now = p.now.Add(15 * time.Minute)
				p.b.Sweep(ctx)
				if l := leaseOf(p.b, ip); l.State != StateExpired {
					t.Fatalf("on b: %+v", l)
				}
				p.b.ApplyRemote(ctx, p.a.TakeOutbox())
				p.a.ApplyRemote(ctx, p.b.Leases()) // as the full exchange does
			}
			p.exchange()
			if l := p.same(ip, StateBound); l.Ends.Sub(p.now) < 40*time.Minute {
				t.Fatalf("ahead %v: ends %v", ahead, l.Ends)
			}

			// A renewal once the administrator made leases shorter: it counts.
			p.now = p.now.Add(time.Minute)
			scopes := scopesOf(p.a)
			scopes[firstScope(p.a, "eth0.10")].LeaseTime = 300
			setConfig(p.a, scopes)
			if !isAck(p.send(p.a, renew(mac(n), ip))) {
				t.Fatal("renewal refused")
			}
			p.exchange()
			if l := p.same(ip, StateBound); l.Ends.After(p.now.Add(5 * time.Minute)) {
				t.Fatalf("shorter lease lost: ends %v", l.Ends)
			}
		}
	}
}

// A device releases its address while the nodes are cut from each other: the
// other one may let it use the address again until the end it knows. It goes
// to nobody else until then, or until the other node has the release.
func TestReleasedDuringCut(t *testing.T) {
	ctx := context.Background()
	p := newPair(t, 0)
	id := firstScope(p.a, "eth0.10")
	scopes := scopesOf(p.a)
	scopes[id].RangeEnd = "10.0.10.101" // one address each
	setConfig(p.a, scopes)
	setConfig(p.b, scopes)
	ip, _ := dora(t, p.a, mac(1), 10, waited)
	p.exchange()
	linked := false
	p.a.Sync = func(context.Context) bool {
		if linked {
			p.b.ApplyRemote(ctx, p.a.TakeOutbox())
		}
		return linked
	}
	if _, err := p.a.Release(ctx, id, ip); err != nil {
		t.Fatal(err)
	}
	p.now = p.now.Add(time.Minute)
	if r := p.send(p.a, discover(mac(2), waited)); r != nil {
		t.Fatalf("%v offered to another device", r.Msg.YourIPAddr)
	}
	if r := p.send(p.a, discover(mac(1), waited)); r == nil || ipOf(r.Msg.YourIPAddr) != ip {
		t.Fatal("not offered to the device that had it")
	}
	p.now = p.now.Add(2 * time.Minute) // the device did not take it
	if r := p.send(p.a, discover(mac(2), waited)); r != nil {
		t.Fatalf("%v offered to another device", r.Msg.YourIPAddr)
	}
	// This node is alone: it serves the whole range at once.
	p.a.SetPolicy(func(string, uint32) bool { return true }, func(byte) bool { return true })
	for i := 4; i < 6; i++ { // both addresses
		if r := p.send(p.a, discover(mac(i))); r == nil {
			t.Fatal("address kept by a node that is alone")
		}
	}
	p.a.SetPolicy(AddressOwner([]string{"a", "b"}, "a"), Buckets([]string{"a", "b"}, "a"))
	linked = true
	p.now = p.now.Add(2 * time.Minute)
	p.a.Sync(ctx)
	if r := p.send(p.a, discover(mac(3), waited)); r == nil || ipOf(r.Msg.YourIPAddr) != ip {
		t.Fatalf("release known by both: %v", r)
	}
}

// A node that gives no new address (cut from the other one) says nothing of a
// lease it does not know: the other node may have given it. It still refuses
// an address that the client cannot have.
func TestUnknownLeaseWhileCut(t *testing.T) {
	p := newPair(t, 0)
	p.b.SetPolicy(func(string, uint32) bool { return false }, Buckets([]string{"a", "b"}, "b"))
	ask := func(ip string) *Reply { return p.send(p.b, request(mac(7), addr(ip), netip.Addr{}, waited)) }
	if r := ask("10.0.10.120"); r != nil {
		t.Fatalf("answered %v", r.Msg.MessageType())
	}
	for _, ip := range []string{"10.0.20.120", "10.0.10.20"} { // another network, outside the range
		if r := ask(ip); r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak {
			t.Fatalf("%s: %v", ip, r)
		}
	}
	p.b.SetPolicy(AddressOwner([]string{"a", "b"}, "b"), Buckets([]string{"a", "b"}, "b"))
	if r := ask("10.0.10.120"); r == nil {
		t.Fatal("no answer once the nodes see each other")
	}
}

// Some clients do not write the option that ends the others.
func TestPacketWithoutEnd(t *testing.T) {
	whole := discover(mac(1), dhcpv4.WithOption(dhcpv4.OptHostName("nas"))).ToBytes()
	end := bytes.LastIndexByte(whole, dhcpv4.OptionEnd.Code())
	if _, err := dhcpv4.FromBytes(whole[:end]); err == nil {
		t.Fatal("already accepted by the library")
	}
	m, err := parse(whole[:end])
	if err != nil || m.HostName() != "nas" || m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("%v %v", m, err)
	}
	// An option cut in the middle is still refused.
	for n := end - 1; n > 240; n-- {
		if m, err := parse(whole[:n]); err == nil && m.HostName() != "" && m.HostName() != "nas" {
			t.Fatalf("cut at %d: name %q", n, m.HostName())
		}
	}
	if _, err := parse(whole[:241]); err == nil {
		t.Fatal("option without its length accepted")
	}
	if _, err := parse(whole[:100]); err == nil {
		t.Fatal("cut header accepted")
	}
}
