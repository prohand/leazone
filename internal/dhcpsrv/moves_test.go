package dhcpsrv

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// oneName registers one name, for the first lease that wants it, as the DNS
// registration does.
type oneName struct {
	e     *Engine
	mu    sync.Mutex
	owner *Lease
}

func (h *oneName) Bound(_ context.Context, _ *dhcpconf.Scope, l Lease) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.owner; o != nil && (o.ScopeID != l.ScopeID || o.Key() != l.Key()) {
		h.e.NameFollows(o.ScopeID, o.Key(), l.ScopeID, l.Key())
		return ""
	}
	h.owner = &l
	return "pc.lan."
}

func (h *oneName) Ended(_ context.Context, _ *dhcpconf.Scope, l Lease) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.owner; o != nil && o.IP == l.IP {
		h.owner = nil
	}
}

func (h *oneName) at() string {
	for busy := true; busy; time.Sleep(time.Millisecond) {
		h.e.moves.mu.Lock()
		busy = len(h.e.moves.busy) > 0
		h.e.moves.mu.Unlock()
	}
	h.e.WaitHooks(context.Background()) // the name taken away
	h.e.WaitHooks(context.Background()) // and registered again
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.owner.IP.String()
}

// newMoves: a device with a lease on VLAN 10, which holds its name.
func newMoves(t *testing.T, mods ...dhcpv4.Modifier) (*Engine, *oneName, *answering, netip.Addr) {
	t.Helper()
	e, _, _ := newEngine(t)
	h := &oneName{e: e}
	link := &answering{m: map[string][]string{}}
	link.set(addr("10.0.10.1"), "02:00:00:00:00:fe") // the gateways
	link.set(addr("10.0.20.1"), "02:00:00:00:00:fe")
	link.set(addr("10.0.40.1"), "02:00:00:00:00:fe")
	e.Hooks, e.Who, e.Pinger, e.moves.wait = h, link.who, link, time.Millisecond
	e.CanAsk = func(int, netip.Addr) bool { return true }
	ip, _ := dora(t, e, mac(1), 10, mods...)
	if h.at() != ip.String() {
		t.Fatalf("name at %s", h.at())
	}
	return e, h, link, ip
}

// The name of a device follows it to another network once its old address no
// longer answers. Its old lease is left alone.
func TestNameFollowsDevice(t *testing.T) {
	e, h, _, old := newMoves(t)
	ip, _ := dora(t, e, mac(1), 20)
	if got := h.at(); got != ip.String() {
		t.Fatalf("name at %s, device at %s", got, ip)
	}
	if l := leaseOf(e, ip); l.DNSName != "pc.lan." {
		t.Fatalf("new lease %+v", l)
	}
	if l := leaseOf(e, old); l.State != StateBound || l.DNSName != "" {
		t.Fatalf("old lease %+v", l)
	}
	// Back: the renewal of the old lease takes the name again.
	if r := e.Handle(context.Background(), Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
		t.Fatal(r)
	}
	if got := h.at(); got != old.String() {
		t.Fatalf("back: name at %s", got)
	}
}

// The name stays when the device may still be at its old address: anyone can
// write its MAC address on another network.
func TestNameNotTakenFromDeviceInUse(t *testing.T) {
	cid := dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionClientIdentifier, []byte{1, 2, 3}))
	for what, change := range map[string]func(e *Engine, link *answering, old netip.Addr){
		"answers":            func(_ *Engine, link *answering, old netip.Addr) { link.set(old, mac(1).String()) },
		"another answers":    func(_ *Engine, link *answering, old netip.Addr) { link.set(old, mac(9).String()) },
		"cannot ask":         func(e *Engine, _ *answering, _ netip.Addr) { e.CanAsk = func(int, netip.Addr) bool { return false } },
		"no way to ask":      func(e *Engine, _ *answering, _ netip.Addr) { e.Who = nil },
		"network cut":        func(_ *Engine, link *answering, _ netip.Addr) { link.set(addr("10.0.10.1")) },
		"interface gone":     func(e *Engine, _ *answering, _ netip.Addr) { delete(e.ifaces, 10) },
		"too many checks":    func(e *Engine, _ *answering, _ netip.Addr) { e.moves.busy = tooManyMoves() },
		"answers once later": func(e *Engine, _ *answering, _ netip.Addr) { e.Who = lateAnswer() },
	} {
		e, h, link, old := newMoves(t)
		change(e, link, old)
		ip, _ := dora(t, e, mac(1), 20)
		if !ip.IsValid() {
			t.Fatalf("%s: no lease", what)
		}
		if what == "too many checks" {
			if len(e.moves.busy) != maxMoves {
				t.Fatalf("%s: %d", what, len(e.moves.busy))
			}
			e.moves.busy = nil
		}
		if got := h.at(); got != old.String() {
			t.Errorf("%s: name moved to %s", what, got)
		}
	}
	// Another client identifier, or another MAC address: another device.
	e, h, _, old := newMoves(t)
	dora(t, e, mac(1), 20, cid)
	dora(t, e, mac(2), 30)
	if got := h.at(); got != old.String() {
		t.Errorf("another device: name moved to %s", got)
	}
}

func tooManyMoves() map[outKey]bool {
	m := map[outKey]bool{}
	for i := range maxMoves {
		m[outKey{ip: netip.AddrFrom4([4]byte{10, 0, 99, byte(i)})}] = true
	}
	return m
}

// lateAnswer: a phone that sleeps answers the last question only.
func lateAnswer() func(context.Context, int, netip.Addr) []string {
	var mu sync.Mutex
	n := 0
	return func(_ context.Context, _ int, ip netip.Addr) []string {
		mu.Lock()
		defer mu.Unlock()
		if ip == addr("10.0.10.1") {
			return []string{"02:00:00:00:00:fe"}
		}
		if n++; n == checkTimes {
			return []string{mac(1).String()}
		}
		return nil
	}
}

// The device renews its old lease while it is checked: it is there.
func TestNameKeptWhenRenewedMeanwhile(t *testing.T) {
	e, h, link, old := newMoves(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.Who = func(ctx context.Context, i int, ip netip.Addr) []string {
		if ip == old {
			once.Do(func() { close(asked); <-answer })
		}
		return link.who(ctx, i, ip)
	}
	dora(t, e, mac(1), 20)
	<-asked
	if r := e.Handle(context.Background(), Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
		t.Fatal(r)
	}
	close(answer)
	if got := h.at(); got != old.String() {
		t.Fatalf("name moved to %s", got)
	}
}

// Behind a relay, a device that ignores the ping looks gone while it is in use:
// the name stays with its lease.
func TestNameStaysBehindRelay(t *testing.T) {
	e, h, _, _ := newMoves(t)
	h.owner = nil
	e.Release(context.Background(), firstScope(e, "eth0.10"), addr("10.0.10.100"))
	old, _ := dora(t, e, mac(1), 1, gi40)
	if got := h.at(); got != old.String() || !strings.HasPrefix(got, "10.0.40.") {
		t.Fatalf("relayed lease: name at %s", got)
	}
	dora(t, e, mac(1), 20)
	if got := h.at(); got != old.String() {
		t.Fatalf("name at %s, want %s", got, old)
	}
}

// peerOf is the other node of e: same scopes, no lease yet.
func peerOf(t *testing.T, e *Engine) (*Engine, *oneName) {
	t.Helper()
	p, _, _ := newEngine(t)
	e.mu.Lock()
	list := []*dhcpconf.Scope{}
	for _, s := range e.ordered {
		list = append(list, s.Scope)
	}
	e.mu.Unlock()
	p.SetConfig(list, nil)
	h := &oneName{e: p}
	e.NodeID, p.NodeID, p.Hooks = "a", "b", h
	return p, h
}

// Both nodes give the name to the same lease, even when only one of them can
// check the old address.
func TestNameFollowsOnBothNodes(t *testing.T) {
	ctx := context.Background()
	a, ha, _, old := newMoves(t)
	b, hb := peerOf(t, a) // it cannot ask any network
	send := func(from, to *Engine) { to.ApplyRemote(ctx, from.TakeOutbox()) }
	send(a, b)
	if got := hb.at(); got != old.String() {
		t.Fatalf("peer: name at %s", got)
	}
	ip, _ := dora(t, a, mac(1), 20)
	send(a, b) // before the DHCPACK: nothing is checked yet
	if got := ha.at(); got != ip.String() {
		t.Fatalf("name at %s", got)
	}
	a.WaitHooks(ctx)
	send(a, b)
	if got := hb.at(); got != ip.String() {
		t.Fatalf("peer: name at %s, device at %s", got, ip)
	}
	if l, o := leaseOf(b, ip), leaseOf(b, old); l.DNSName != "pc.lan." || o.DNSName != "" || o.State != StateBound {
		t.Fatalf("peer: %+v %+v", l, o)
	}
	// Back to the first network.
	if r := a.Handle(ctx, Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
		t.Fatal(r)
	}
	ha.at()
	a.WaitHooks(ctx)
	send(a, b)
	if x, y := ha.at(), hb.at(); x != old.String() || y != old.String() {
		t.Fatalf("back: name at %s and %s", x, y)
	}
	// What was said before does not count any more.
	stale := *leaseOf(b, ip)
	stale.NameFrom = nameFrom(*leaseOf(b, old))
	b.ApplyRemote(ctx, []Lease{stale})
	if got := hb.at(); got != old.String() {
		t.Fatalf("old message followed: name at %s", got)
	}
}

// The name came back from the second network. The device asks for its address
// there again while the first one still answers: the name stays here, and the
// peer must not be told that it moved.
func TestOldMoveNotToldAgain(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"left bound", "released, then a DISCOVER", "released, then a REQUEST"} {
		e, h, link, old := newMoves(t)
		ip, _ := dora(t, e, mac(1), 20)
		if got := h.at(); got != ip.String() {
			t.Fatalf("name at %s", got)
		}
		if how != "left bound" {
			if _, err := e.Release(ctx, leaseOf(e, ip).ScopeID, ip); err != nil {
				t.Fatal(err)
			}
		}
		if r := e.Handle(ctx, Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
			t.Fatal(r)
		}
		if got := h.at(); got != old.String() {
			t.Fatalf("name at %s", got)
		}
		if l := leaseOf(e, ip); how == "left bound" && l.NameFrom != "" { // sent by a full exchange
			t.Fatalf("%s: %+v", how, l)
		}
		e.TakeOutbox()
		link.set(old, mac(1).String())
		if how == "released, then a REQUEST" {
			if r := e.Handle(ctx, Packet{Msg: request(mac(1), ip, netip.Addr{}), IfIndex: 20}); !isAck(r) {
				t.Fatal(r)
			}
		} else {
			dora(t, e, mac(1), 20)
		}
		if got := h.at(); got != old.String() {
			t.Fatalf("%s: name at %s", how, got)
		}
		for _, l := range e.TakeOutbox() {
			if l.NameFrom != "" {
				t.Fatalf("%s: the peer is told that %s has the name of %s", how, l.IP, l.NameFrom)
			}
		}
	}
}

// The DNS domain of a network changed since the move: the device has a name in
// each. An exchange that tells of the move again takes none away.
func TestOldMoveLeavesOtherName(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newEngine(t)
	name := dhcpv4.WithOption(dhcpv4.OptHostName("pc"))
	from, _ := dora(t, e, mac(1), 10, name)
	to, _ := dora(t, e, mac(1), 20, name)
	l := *leaseOf(e, to)
	l.HLC++
	l.Owner, l.NameFrom = "b", nameFrom(*leaseOf(e, from))
	e.ApplyRemote(ctx, []Lease{l})
	e.WaitHooks(ctx)
	if x, y := leaseOf(e, from).DNSName, leaseOf(e, to).DNSName; x == "" || y == "" {
		t.Fatalf("names %q and %q", x, y)
	}
}

// The peer says that it gave a name to a lease, this node gave it to none: it
// does the same, unless it moved that name to a newer lease of the device.
func TestPeerNamesLease(t *testing.T) {
	ctx := context.Background()
	for _, moved := range []bool{false, true} {
		e, _, _ := newEngine(t)
		name := dhcpv4.WithOption(dhcpv4.OptHostName("pc"))
		from, _ := dora(t, e, mac(1), 10, name)
		to, _ := dora(t, e, mac(1), 20, name)
		old := *leaseOf(e, from)
		e.setDNSName(ctx, old, "")
		if moved {
			e.tellMove(old, *leaseOf(e, to))
		}
		yes := true
		old.DNSName, old.Named = "", &yes
		e.ApplyRemote(ctx, []Lease{old})
		if got := leaseOf(e, from).DNSName; (got == "") != moved {
			t.Fatalf("moved %v: name %q", moved, got)
		}
	}
}
