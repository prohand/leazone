package dhcpsrv

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// entries returns the calls made to the hooks since the last time.
func (h *hooks) entries() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := fmt.Sprint(h.log)
	h.log = nil
	return out
}

// Cut from the other node, a node does not extend a lease on an address of
// the other one's share: that one gives it away at the end it knows.
func TestRenewalNotConfirmedByPeer(t *testing.T) {
	ctx := context.Background()
	a, _, nowA := newEngine(t)
	b, _, nowB := newEngine(t)
	a.NodeID, b.NodeID = "a", "b"
	id := firstScope(a, "eth0.10")
	scopes := scopesOf(a)
	scopes[id].RangeEnd = "10.0.10.103" // four addresses
	setConfig(a, scopes)
	setConfig(b, scopes)
	nodes := []string{"a", "b"}
	// Alone, a gives an address of b's share. Then b is back, and knows it.
	var ip netip.Addr
	n := 1
	for ; ; n++ {
		ip, _ = dora(t, a, mac(n), 10)
		if AddressOwner(nodes, "b")(id, dhcpconf.U32(ip)) {
			break
		}
	}
	b.ApplyRemote(ctx, a.TakeOutbox())
	a.SetPolicy(AddressOwner(nodes, "a"), Buckets(nodes, "a"))
	b.SetPolicy(AddressOwner(nodes, "b"), Buckets(nodes, "b"))
	linked := false
	a.Sync = func(context.Context) bool {
		if linked {
			b.ApplyRemote(ctx, a.TakeOutbox())
		}
		return linked
	}
	pass := func(d time.Duration) { *nowA, *nowB = nowA.Add(d), nowB.Add(d) }
	// A client renews with a: how long it gets, and the renewal times.
	renewed := func(n int, ip netip.Addr) time.Duration {
		t.Helper()
		r := a.Handle(ctx, Packet{Msg: renew(mac(n), ip), IfIndex: 10, Src: ip, Dst: netip.MustParseAddr("10.0.10.2")})
		if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeAck {
			t.Fatalf("renewal: %v", r)
		}
		lt := r.Msg.IPAddressLeaseTime(0)
		if t1 := r.Msg.IPAddressRenewalTime(0); t1 != lt/2 {
			t.Fatalf("lease %v, T1 %v", lt, t1)
		}
		return lt
	}

	pass(20 * time.Minute)
	linked = true
	if lt := renewed(n, ip); lt != time.Hour {
		t.Fatalf("not extended although the other node confirmed: %v", lt)
	}
	pass(20 * time.Minute)
	linked = false
	for range 2 { // the second one does not gain time either
		if lt := renewed(n, ip); lt != 40*time.Minute {
			t.Fatalf("extended without the other node: %v", lt)
		}
	}
	own := netip.Addr{}
	for i := 100; !own.IsValid(); i++ { // a new client, on a's own share
		own, _ = dora(t, a, mac(i), 10)
		if own.IsValid() {
			pass(time.Minute)
			if lt := renewed(i, own); lt != time.Hour {
				t.Fatalf("own address not extended: %v", lt)
			}
		}
	}
	// The end b knows passes: whatever it gives, a does not have it too.
	pass(41 * time.Minute)
	a.Sweep(ctx)
	b.Sweep(ctx)
	for i := 200; i < 230; i++ {
		got, _ := dora(t, b, mac(i), 10)
		if l := leaseOf(a, got); got.IsValid() && l != nil && l.Active(*nowA) {
			t.Fatalf("%v given by b, still leased by a to %s until %v", got, l.MAC, l.Ends)
		}
	}
}

// The reservation of a client, and a node that has the whole range, do not
// depend on the other node.
func TestRenewalAloneOrReserved(t *testing.T) {
	ctx := context.Background()
	for _, reserved := range []bool{false, true} {
		e, _, now := newEngine(t)
		ip, _ := dora(t, e, mac(1), 10)
		if reserved {
			setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r", ScopeID: firstScope(e, "eth0.10"), MAC: mac(1).String(), IP: ip.String()})
			e.SetPolicy(func(string, uint32) bool { return false }, func(byte) bool { return true })
		}
		e.Sync = func(context.Context) bool { return false }
		*now = now.Add(30 * time.Minute)
		r := e.Handle(ctx, Packet{Msg: renew(mac(1), ip), IfIndex: 10})
		if r == nil || r.Msg.IPAddressLeaseTime(0) != time.Hour {
			t.Fatalf("reserved=%v: %v", reserved, r)
		}
	}
}

// A scope deleted on the other node (replication) or by a restore: the DNS
// records of its leases go with it. They come back if the deletion is undone,
// and the addresses are still those of their clients.
func TestDeletedScopeEndsDNS(t *testing.T) {
	e, h, now := newEngine(t)
	ctx := context.Background()
	host := dhcpv4.WithOption(dhcpv4.OptHostName("pc"))
	ip, _ := dora(t, e, mac(1), 10, host)
	ip2, _ := dora(t, e, mac(2), 10, host)
	other, _ := dora(t, e, mac(3), 20, host)
	h.entries()
	all := scopesOf(e)
	left := scopesOf(e)
	delete(left, firstScope(e, "eth0.10"))
	setConfig(e, left)
	e.WaitHooks(ctx)
	h.mu.Lock()
	ended := h.ended
	h.mu.Unlock()
	if ended != 2 {
		t.Fatalf("%d leases ended in DNS: %s", ended, h.entries())
	}
	if l := e.Leases(); len(l) != 1 || l[0].IP != other {
		t.Fatalf("leases %+v", l)
	}
	h.entries()

	setConfig(e, all)
	e.WaitHooks(ctx)
	for _, a := range []netip.Addr{ip, ip2} {
		if l := leaseOf(e, a); l == nil || !l.Active(*now) || l.DNSName != "pc.lan." {
			t.Fatalf("lease of %v after the undo: %+v", a, l)
		}
	}
	// Deleted for good: nothing is kept once the leases are over.
	setConfig(e, left)
	*now = now.Add(2 * time.Hour)
	e.Sweep(ctx)
	if len(e.gone) != 0 {
		t.Fatalf("kept: %v", e.gone)
	}
}

// slowHooks waits for go on before each change, and remembers whether its
// context was cancelled.
type slowHooks struct {
	hooks
	goOn chan struct{}
	errs []error
}

func (h *slowHooks) Bound(ctx context.Context, sc *dhcpconf.Scope, l Lease) string {
	<-h.goOn
	h.errs = append(h.errs, ctx.Err())
	return h.hooks.Bound(ctx, sc, l)
}

func (h *slowHooks) Ended(ctx context.Context, sc *dhcpconf.Scope, l Lease) {
	<-h.goOn
	h.errs = append(h.errs, ctx.Err())
	h.hooks.Ended(ctx, sc, l)
}

// The DNS changes of the leases of the other node do not delay the answer to
// it, survive the end of its request, follow the order of the leases, and
// are all done after WaitHooks.
func TestRemoteLeasesDNSInBackground(t *testing.T) {
	e, _, now := newEngine(t)
	e.NodeID = "a"
	h := &slowHooks{hooks: hooks{bound: map[string]string{}}, goOn: make(chan struct{})}
	e.Hooks = h
	id := firstScope(e, "eth0.10")
	ip := netip.MustParseAddr("10.0.10.120")
	ctx, cancel := context.WithCancel(context.Background())
	lease := func(n int, state string, hlc int64) Lease {
		return Lease{ScopeID: id, IP: ip, MAC: mac(n).String(), Hostname: "pc", State: state, Starts: *now, Ends: now.Add(time.Hour),
			Owner: "b", HLC: now.UnixMilli() + hlc}
	}
	bound := lease(1, StateBound, 1)
	e.MergeRemote(ctx, []Lease{bound})
	h.goOn <- struct{}{} // registered; the next ones wait
	e.MergeRemote(ctx, []Lease{lease(1, StateReleased, 2)})
	e.MergeRemote(ctx, []Lease{lease(2, StateBound, 3)})
	e.MergeRemote(ctx, []Lease{lease(2, StateReleased, 4)})
	e.MergeRemote(ctx, []Lease{lease(3, StateBound, 5)})
	if l := leaseOf(e, ip); l.MAC != mac(3).String() {
		t.Fatalf("lease %+v", l)
	}
	cancel()
	e.MergeRemote(ctx, []Lease{lease(3, StateReleased, 6)}) // the request is over
	e.MergeRemote(ctx, []Lease{lease(3, StateReleased, 6)}) // sent again: already known
	close(h.goOn)
	e.WaitHooks(context.Background())
	for _, err := range h.errs {
		if err != nil {
			t.Fatalf("cancelled with the request of the other node: %v", err)
		}
	}
	want := map[string]bool{}
	for _, l := range h.log {
		var kind, key, at string
		fmt.Sscan(l, &kind, &key, &at)
		want[key] = kind == "Bound"
	}
	if want["mac:"+mac(1).String()] || want["mac:"+mac(2).String()] || want["mac:"+mac(3).String()] {
		t.Fatalf("records left: %q", h.log)
	}
	if h.log[0] != "Bound mac:"+mac(1).String()+" "+ip.String() || h.log[1] != "Ended mac:"+mac(1).String()+" "+ip.String() {
		t.Fatalf("order: %q", h.log)
	}
}

// A lease of the other node ends, then its client binds again here before
// the DNS work of the end is done: the new records stay.
func TestReboundBeforeQueuedEnd(t *testing.T) {
	e, h, _ := newEngine(t)
	e.NodeID = "a"
	ip, _ := dora(t, e, mac(1), 10)
	l := *leaseOf(e, ip)
	block := make(chan struct{})
	e.hooks.Add(func(context.Context) { <-block })
	l.State, l.Owner, l.HLC = StateReleased, "b", l.HLC+1
	e.MergeRemote(context.Background(), []Lease{l})
	if ip2, _ := dora(t, e, mac(1), 10); ip2 != ip {
		t.Fatalf("got %v", ip2)
	}
	close(block)
	e.WaitHooks(context.Background())
	if h.ended != 0 {
		t.Fatalf("hooks: %q", h.log)
	}
}

// Exclusions, bounds included, are neither given nor counted.
func TestExclusionBounds(t *testing.T) {
	e, _, _ := newEngine(t)
	id := firstScope(e, "eth0.10")
	scopes := scopesOf(e)
	scopes[id].RangeEnd = "10.0.10.109"
	scopes[id].Exclusions = []dhcpconf.Range{{Start: "10.0.10.101", End: "10.0.10.103"}, {Start: "10.0.10.109", End: "10.0.10.109"}}
	setConfig(e, scopes)
	if u := e.Usage()[id]; u.Size != 6 {
		t.Fatalf("usage %+v", u)
	}
	got := map[string]bool{}
	for i := range 20 {
		if ip, _ := dora(t, e, mac(i), 10); ip.IsValid() {
			got[ip.String()] = true
		}
	}
	if len(got) != 6 || got["10.0.10.101"] || got["10.0.10.102"] || got["10.0.10.103"] || got["10.0.10.109"] {
		t.Fatalf("given: %v", got)
	}
}
