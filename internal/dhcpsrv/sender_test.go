package dhcpsrv

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// setPaths makes every relayed network reached by one path, whose first
// machine has the MAC addresses macs gives.
func setPaths(e *Engine, path Path, macs func() []string) {
	e.Paths = &Paths{Route: func(netip.Addr) (Path, bool) { return path, path.IfIndex != 0 }}
	if macs != nil {
		e.Paths.Who = func(context.Context, int, netip.Addr) []string { return macs() }
	}
	setConfig(e, scopesOf(e))
	waitPaths(e)
}

func waitPaths(e *Engine) {
	for asking := true; asking; time.Sleep(time.Millisecond) {
		e.Paths.mu.Lock()
		asking = e.Paths.asking
		e.Paths.mu.Unlock()
	}
}

func waitChecks(e *Engine) {
	for busy := true; busy; time.Sleep(time.Millisecond) {
		e.checks.mu.Lock()
		busy = len(e.checks.busy) > 0
		e.checks.mu.Unlock()
	}
}

// answering is who answers at each address of a link.
type answering struct {
	mu sync.Mutex
	m  map[string][]string
}

func (a *answering) set(ip netip.Addr, macs ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.m[ip.String()] = macs
}

func (a *answering) who(_ context.Context, _ int, ip netip.Addr) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[ip.String()]
}

func (a *answering) InUse(_ context.Context, ip netip.Addr) bool { return len(a.who(nil, 0, ip)) > 0 }

// events records them.
type events struct {
	mu   sync.Mutex
	list []Event
}

func (v *events) add(ev Event) {
	v.mu.Lock()
	v.list = append(v.list, ev)
	v.mu.Unlock()
}

func (v *events) last() Event {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.list[len(v.list)-1]
}

// from is a packet a machine sends on VLAN 10.
func from(hw string, m *dhcpv4.DHCPv4, src netip.Addr) Packet {
	return Packet{Msg: m, IfIndex: 10, Dst: addr("10.0.10.2"), Src: src, FrameMAC: hw}
}

// A neighbor that writes the MAC address of a device cannot decline nor
// release its address, nor rename it; the device can, also behind a Wi-Fi
// repeater that sends with its own MAC address.
func TestLeaseEndedByItsMachineOnly(t *testing.T) {
	const neighbor, repeater = "02:00:00:00:00:66", "02:00:00:00:00:77"
	for _, frames := range []string{mac(1).String(), repeater} {
		for _, what := range []string{"decline", "release"} {
			e, _, now := newEngine(t)
			ctx := context.Background()
			var evs events
			e.OnEvent = evs.add
			host := dhcpv4.WithOption(dhcpv4.OptHostName("pc"))
			off := e.Handle(ctx, from(frames, discover(mac(1), host), netip.IPv4Unspecified()))
			if off == nil {
				t.Fatal("no offer")
			}
			ip := ipOf(off.Msg.YourIPAddr)
			if r := e.Handle(ctx, from(frames, request(mac(1), ip, addr("10.0.10.2"), host), netip.IPv4Unspecified())); !isAck(r) {
				t.Fatalf("no lease: %v", r)
			}
			send := func(p Packet) string {
				*now = now.Add(ignoredEvery)
				e.Handle(ctx, p)
				waitChecks(e)
				return leaseOf(e, ip).State
			}
			m, src, want := decline(mac(1), ip), netip.IPv4Unspecified(), StateDeclined
			if what == "release" {
				m, src, want = release(mac(1), ip), ip, StateReleased
			}
			forged := renew(mac(1), ip)
			forged.UpdateOption(dhcpv4.OptHostName("other"))
			if e.Handle(ctx, from(neighbor, forged, ip)); leaseOf(e, ip).Hostname != "pc" {
				t.Fatalf("renamed by a neighbor: %+v", leaseOf(e, ip))
			}
			if st := send(from(neighbor, m, src)); st != StateBound {
				t.Fatalf("%s by a neighbor: %s", what, st)
			}
			if ev := evs.last(); ev.Kind != "ignored" || ev.IP != ip.String() || !strings.Contains(ev.Detail, neighbor) {
				t.Fatalf("event %+v", ev)
			}
			hidden := from("", m, src)
			hidden.Hidden = true
			if st := send(hidden); st != StateBound {
				t.Fatalf("%s by a hidden machine: %s", what, st)
			}
			if st := send(from(frames, m, src)); st != want {
				t.Fatalf("%s by the device: %s", what, st)
			}
			if ev := evs.last(); ev.Kind != what {
				t.Fatalf("event %+v", ev)
			}
		}
	}
}

// Even with its MAC address on the frame, a device that still answers at its
// address did not decline nor release it.
func TestLeaseInUseNotEnded(t *testing.T) {
	const other = "02:00:00:00:00:66"
	e, _, now := newEngine(t)
	ctx := context.Background()
	var evs events
	e.OnEvent = evs.add
	link := answering{m: map[string][]string{}}
	e.Who, e.checks.wait = link.who, time.Millisecond
	ip, _ := dora(t, e, mac(1), 10)
	own := mac(1).String()
	send := func(p Packet) string {
		t.Helper()
		*now = now.Add(ignoredEvery)
		e.Handle(ctx, p)
		waitChecks(e)
		return leaseOf(e, ip).State
	}
	link.set(ip, own)
	for _, m := range []*dhcpv4.DHCPv4{decline(mac(1), ip), release(mac(1), ip)} {
		src := ip
		if m.MessageType() == dhcpv4.MessageTypeDecline {
			src = netip.IPv4Unspecified()
		}
		if st := send(from(own, m, src)); st != StateBound {
			t.Fatalf("%s: %s", m.MessageType(), st)
		}
		if ev := evs.last(); ev.Kind != "ignored" || !strings.Contains(ev.Detail, "répond encore") {
			t.Fatalf("event %+v", ev)
		}
	}
	// It renews while its release is checked: it wants the address.
	link.set(ip)
	e.checks.wait = 20 * time.Millisecond
	e.Handle(ctx, from(own, release(mac(1), ip), ip))
	if r := e.Handle(ctx, from(own, renew(mac(1), ip), ip)); !isAck(r) {
		t.Fatalf("renewal: %v", r)
	}
	waitChecks(e)
	if st := leaseOf(e, ip).State; st != StateBound {
		t.Fatalf("renewed, then %s", st)
	}
	// Gone.
	if st := send(from(own, release(mac(1), ip), ip)); st != StateReleased || evs.last().Kind != "release" {
		t.Fatalf("own release: %s %+v", st, evs.last())
	}
	// A real conflict: another machine has the address, even when something on
	// the network still answers for the client.
	ip, _ = dora(t, e, mac(1), 10)
	link.set(ip, own, other)
	if st := send(from(own, decline(mac(1), ip), netip.IPv4Unspecified())); st != StateDeclined || evs.last().Kind != "decline" {
		t.Fatalf("conflict: %s %+v", st, evs.last())
	}
}

// A forged unicast release of a relayed client: it still answers, or the
// packet does not come from where its network is.
func TestRelayedReleaseChecked(t *testing.T) {
	const router, other = "02:00:00:00:00:fe", "02:00:00:00:00:66"
	e, _, now := newEngine(t)
	ctx := context.Background()
	setPaths(e, Path{IfIndex: 1, Via: addr("192.168.1.254")}, func() []string { return []string{router} })
	link := answering{m: map[string][]string{}}
	e.Pinger, e.checks.wait = &link, time.Millisecond
	off := e.Handle(ctx, Packet{Msg: discover(mac(1), gi40), IfIndex: 1, Src: addr("10.0.40.1"), FrameMAC: router})
	if off == nil {
		t.Fatal("relayed client ignored")
	}
	ip, us := ipOf(off.Msg.YourIPAddr), addr("192.168.1.2")
	if r := e.Handle(ctx, Packet{Msg: request(mac(1), ip, ipOf(off.Msg.ServerIdentifier()), gi40), IfIndex: 1, Src: addr("10.0.40.1"), FrameMAC: router}); !isAck(r) {
		t.Fatalf("no lease: %v", r)
	}
	send := func(ifIndex int, hw string) string {
		*now = now.Add(ignoredEvery)
		e.Handle(ctx, Packet{Msg: release(mac(1), ip), IfIndex: ifIndex, Dst: us, Src: ip, FrameMAC: hw})
		waitChecks(e)
		return leaseOf(e, ip).State
	}
	link.set(ip, "x")
	if st := send(1, router); st != StateBound {
		t.Fatalf("released while in use: %s", st)
	}
	link.set(ip)
	for _, x := range []struct {
		ifIndex int
		mac     string
	}{{10, other}, {10, ""}, {1, other}} {
		if st := send(x.ifIndex, x.mac); st != StateBound {
			t.Fatalf("released from %+v: %s", x, st)
		}
	}
	if st := send(1, router); st != StateReleased {
		t.Fatalf("own release: %s", st)
	}
}

// The address of a relay written by another machine: on an interface where
// clients are served, or next to the router once that one is known.
func TestRelayAddressForged(t *testing.T) {
	const a, b, other = "02:00:00:00:00:fe", "02:00:00:00:00:fd", "02:00:00:00:00:66"
	e, _, now := newEngine(t)
	ctx := context.Background()
	var evs events
	e.OnEvent = evs.add
	router := []string{a}
	setPaths(e, Path{IfIndex: 1, Via: addr("192.168.1.254")}, func() []string { return router })
	n := 0
	ask := func(ifIndex int, src, hw string) bool {
		n++
		*now = now.Add(ignoredEvery)
		return e.Handle(ctx, Packet{Msg: discover(mac(n), gi40), IfIndex: ifIndex, Src: addr(src), FrameMAC: hw}) != nil
	}
	if ask(10, "10.0.40.1", other) {
		t.Fatal("relay on a VLAN served directly answered")
	}
	if ev := evs.last(); ev.Kind != "ignored" || !strings.Contains(ev.Detail, "10.0.40.1") {
		t.Fatalf("event %+v", ev)
	}
	// Nothing says yet that the router sends with the MAC address it answers
	// with: a pair of routers may not.
	if !ask(1, "10.0.40.1", b) || !ask(1, "10.0.40.1", a) || !ask(1, "192.168.1.254", a) {
		t.Fatal("relay ignored")
	}
	if ask(1, "10.0.40.1", other) || ask(1, "192.168.1.254", other) {
		t.Fatal("another machine passed for the relay")
	}
	if ev := evs.last(); ev.Kind != "ignored" || !strings.Contains(ev.Detail, other) {
		t.Fatalf("event %+v", ev)
	}
	if !ask(1, "10.0.40.1", "") {
		t.Fatal("frame not seen: ignored")
	}
	// The other router of the pair takes over.
	router = []string{b}
	e.Paths.Refresh()
	waitPaths(e)
	if !ask(1, "10.0.40.1", b) || ask(1, "10.0.40.1", a) {
		t.Fatal("router replaced")
	}
	// The uplink of the relay is a network served directly.
	setPaths(e, Path{IfIndex: 10, Via: addr("10.0.10.254")}, nil)
	if !ask(10, "10.0.40.1", a) {
		t.Fatal("relay behind a served network ignored")
	}
	// No way to its network at all.
	setPaths(e, Path{}, nil)
	if ask(1, "192.168.1.254", a) {
		t.Fatal("relay of a network without a route answered")
	}
}

// A relay outside the network of the scope, listed: it sends from its own
// address or from the router towards it.
func TestListedRelayUplink(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	for _, s := range scopes {
		if s.Relay {
			s.RelayAgents = []string{"172.16.9.9"}
		}
	}
	setConfig(e, scopes)
	setPaths(e, Path{IfIndex: 1, Via: addr("192.168.1.254")}, nil)
	for i, x := range []struct {
		src  string
		want bool
	}{{"172.16.9.9", true}, {"192.168.1.254", true}, {"192.168.1.50", false}} {
		r := e.Handle(context.Background(), Packet{Msg: discover(mac(i), noAgent), IfIndex: 1, Src: addr(x.src)})
		if got := r != nil; got != x.want {
			t.Errorf("from %s: %v", x.src, got)
		}
	}
}

// The relay tells the port of the client (option 82): a decline or a release
// from another port is not from it.
func TestRelayedDeclineFromAnotherPort(t *testing.T) {
	e, _, _ := newEngine(t)
	port := func(p string) dhcpv4.Modifier {
		return dhcpv4.WithOption(dhcpv4.OptRelayAgentInfo(dhcpv4.OptGeneric(subCircuitID, []byte(p))))
	}
	ip, _ := dora(t, e, mac(1), 1, gi40, port("Gi1/0/1"))
	for _, x := range []struct {
		m    *dhcpv4.DHCPv4
		want string
	}{
		{decline(mac(1), ip, gi40, port("Gi1/0/2")), StateBound},
		{release(mac(1), ip, gi40, port("Gi1/0/2")), StateBound},
		{decline(mac(1), ip, gi40, port("Gi1/0/1")), StateDeclined},
	} {
		e.Handle(context.Background(), Packet{Msg: x.m, IfIndex: 1})
		if st := leaseOf(e, ip).State; st != x.want {
			t.Fatalf("%s: %s", x.m.MessageType(), st)
		}
	}
}

// The route of this host to itself is not a way to a relay.
func TestKernelRoute(t *testing.T) {
	if p, ok := KernelRoute(addr("127.0.0.1")); ok {
		t.Fatalf("%+v", p)
	}
	var none *Paths
	none.Watch(nil)
	none.Refresh()
	if _, sure := none.Sent(Path{}, "x", true); sure {
		t.Fatal("sure of nothing")
	}
}
