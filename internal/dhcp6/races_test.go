package dhcp6

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// Same as IPv4: a reservation whose device is corrected.
func TestReservationCorrectedWhileBound(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	c.name = "android"
	ip := v.request(c)
	in := ReservationInput{ScopeID: v.sc.ID, IP: ip, MAC: "02:00:00:00:00:99", Hostname: "nas"}
	r, err := v.conf.SaveReservation(ctx, "", in)
	if err != nil {
		t.Fatal(err)
	}
	v.reload()
	v.e.WaitHooks(ctx)
	delete(v.hook.names, ip) // to see the new registration
	in.MAC = v.lease(ip).ClaimedMAC()
	if _, err := v.conf.SaveReservation(ctx, r.ID, in); err != nil {
		t.Fatal(err)
	}
	v.reload()
	v.e.WaitHooks(ctx)
	if _, ok := v.hook.names[ip]; !ok {
		t.Fatal("the lease is not registered again with the name of its reservation")
	}
}

// Same as IPv4: the release is being sent, and will not arrive.
func TestReleaseBeingSentKeepsAddress(t *testing.T) {
	a, _, exchange := twoNodes(t)
	ip := a.request(client(1))
	exchange()
	if _, err := a.e.Release(ctx, a.sc.ID, netip.MustParseAddr(ip)); err != nil {
		t.Fatal(err)
	}
	var m *dhcpv6.Message
	a.e.SendOutbox(func(out []Lease) []Lease {
		m = a.send(client(2).msg(dhcpv6.MessageTypeSolicit, nil, "", waited))
		return out // not received
	})
	if m != nil {
		if got, _ := given(m); got != "" {
			t.Fatalf("%s offered to another device", got)
		}
	}
}

type endingHooks struct {
	Hooks
	during func()
	log    []string
}

func (h *endingHooks) Bound(c context.Context, sc *Scope, l Lease) string {
	if f := h.during; f != nil {
		h.during = nil
		f()
	}
	h.log = append(h.log, "Bound")
	return h.Hooks.Bound(c, sc, l)
}

func (h *endingHooks) Ended(c context.Context, sc *Scope, l Lease) {
	h.log = append(h.log, "Ended")
	h.Hooks.Ended(c, sc, l)
}

func TestEndedWhileRegistering(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	h := &endingHooks{Hooks: v.e.Hooks}
	v.e.Hooks = h
	h.during = func() {
		if _, err := v.e.Release(ctx, v.sc.ID, v.e.Leases()[0].IP); err != nil {
			t.Error(err)
		}
	}
	c := client(1)
	c.name = "pc"
	ip := v.request(c)
	v.e.WaitHooks(ctx)
	if l := v.lease(ip); l.State != StateReleased || h.log[len(h.log)-1] != "Ended" {
		t.Fatalf("lease %s, DNS calls %v", l.State, h.log)
	}
}

// The device moves to another address while its name is being registered: the
// last DNS change is for the address in use.
func TestMovedWhileRegistering(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	h := &endingHooks{Hooks: v.e.Hooks}
	v.e.Hooks = h
	c := client(1)
	c.name = "pc"
	to := ""
	h.during = func() {
		in := ReservationInput{ScopeID: v.sc.ID, IP: "fd00:20::99", MAC: v.e.Leases()[0].ClaimedMAC()}
		if _, err := v.conf.SaveReservation(ctx, "", in); err != nil {
			t.Error(err)
		}
		v.reload()
		to = v.request(c)
	}
	v.request(c)
	v.e.WaitHooks(ctx)
	if l := v.lease(to); to != "fd00:20::99" || l.State != StateBound || h.log[len(h.log)-1] != "Bound" {
		t.Fatalf("lease %s, DNS calls %v", to, h.log)
	}
}

type sweepHooks struct {
	Hooks
	during func(Lease)
	ended  []string
}

func (h *sweepHooks) Ended(c context.Context, sc *Scope, l Lease) {
	h.ended = append(h.ended, l.IP.String())
	if f := h.during; f != nil {
		h.during = nil
		f(l)
	}
	h.Hooks.Ended(c, sc, l)
}

// Two leases expire together. While the records of one are removed, the device
// of the other comes back for its address.
func TestBoundAgainDuringSweep(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	h := &sweepHooks{Hooks: v.e.Hooks}
	v.e.Hooks = h
	ips := []string{v.request(client(1)), v.request(client(2))}
	v.now = v.now.Add(100 * 24 * time.Hour)
	back := ""
	h.during = func(l Lease) {
		i := 0
		if l.IP.String() == ips[0] {
			i = 1
		}
		if back = v.request(client(i + 1)); back != ips[i] {
			t.Fatalf("got %s, want %s", back, ips[i])
		}
	}
	v.e.Sweep(ctx)
	if v.lease(back).State != StateBound || len(h.ended) != 1 {
		t.Fatalf("lease %s, records removed for %v", v.lease(back).State, h.ended)
	}
}

// The names registered no more in a scope are free again for the clients of
// the others, although its reservations are still there.
func TestNamesFreedWithoutRegistration(t *testing.T) {
	set := func(on bool) map[string]*scopeRT {
		return map[string]*scopeRT{"s": {Scope: &Scope{DDNSEnabled: on}, reserved: map[netip.Addr]*Reservation{netip.MustParseAddr("fd00::1"): {Hostname: "nas"}}}}
	}
	for _, c := range []struct{ old, new, want bool }{{true, false, true}, {true, true, false}, {false, true, false}, {false, false, false}} {
		if got := freedNames(set(c.old), set(c.new))["nas"]; got != c.want {
			t.Errorf("registration %v then %v: freed %v, want %v", c.old, c.new, got, c.want)
		}
	}
}
