package dhcp6

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"golang.org/x/net/ipv6"

	"github.com/prohand/leazone/internal/dhcpsrv"
)

// A device without its MAC address in its DUID, reserved by MAC: it keeps its
// address when the kernel does not know the MAC this time (other node after a
// failover, neighbor forgotten).
func TestReservedMACUnknownThisTime(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	const mac = "02:aa:bb:cc:dd:01"
	if _, err := v.conf.SaveReservation(ctx, "", ReservationInput{ScopeID: v.sc.ID, IP: "fd00:20::5", MAC: mac}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	c := cli{duid: &dhcpv6.DUIDUUID{UUID: [16]byte{1, 2, 3}}, iaid: [4]byte{0, 0, 0, 1}}
	server := NodeDUID("n1")
	send := func(m *dhcpv6.Message, mac string) *dhcpv6.Message {
		t.Helper()
		r, ok := NewRequest(m, 2, netip.MustParseAddr("fe80::1"))
		if !ok {
			t.Fatal("not a request")
		}
		r.MAC = mac
		return v.e.Handle(ctx, r, server, Info{}).Reply
	}
	if ip, st := given(send(c.msg(dhcpv6.MessageTypeRequest, server, ""), mac)); ip != "fd00:20::5" {
		t.Fatalf("got %q %v", ip, st)
	}
	for _, m := range []*dhcpv6.Message{c.msg(dhcpv6.MessageTypeRenew, server, "fd00:20::5"), c.msg(dhcpv6.MessageTypeRebind, nil, "fd00:20::5"),
		c.msg(dhcpv6.MessageTypeSolicit, nil, ""), c.msg(dhcpv6.MessageTypeRequest, server, "fd00:20::5")} {
		v.now = v.now.Add(time.Hour)
		r := send(m, "")
		if ip, st := given(r); ip != "fd00:20::5" || len(dropped(r)) != 0 {
			t.Fatalf("%v without the MAC: got %q %v, dropped %v", m.MessageType, ip, st, dropped(r))
		}
	}
	if l := v.lease("fd00:20::5"); l == nil || l.MAC != mac {
		t.Fatalf("lease %+v", l)
	}
}

// The name of a reservation, or the DNS settings of the scope, changed while
// a client has its address: the records follow at once.
func TestNameChangedWhileBound(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	c.name = "android"
	ip := v.request(c)
	if v.hook.names[ip] != "android" {
		t.Fatalf("names %v", v.hook.names)
	}
	delete(v.hook.names, ip) // to see the new registration
	v.reload()
	v.e.WaitHooks(ctx)
	if len(v.hook.names) != 0 {
		t.Fatal("registered again without a change")
	}
	if _, err := v.conf.SaveReservation(ctx, "", ReservationInput{ScopeID: v.sc.ID, IP: ip, MAC: v.lease(ip).MAC, Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	v.e.WaitHooks(ctx)
	if _, ok := v.hook.names[ip]; !ok {
		t.Fatal("name of the reservation not registered")
	}
	delete(v.hook.names, ip)
	if _, err := v.db.Exec(`UPDATE dhcp6_scopes SET ddns_domain = 'autre.lan'`); err != nil {
		t.Fatal(err)
	}
	v.reload()
	v.e.WaitHooks(ctx)
	if v.hook.names[ip] == "" || v.lease(ip).DNSName != "android.autre.lan." {
		t.Fatalf("new domain not used: %v %+v", v.hook.names, v.lease(ip))
	}
}

// Forged senders that are not served, or relays that are not ours, do not
// use up the rate limiter of the real ones.
func TestForgedSendersKeepLimiterFree(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	s := New(0, nil)
	s.Engine = v.e
	s.present = map[int]bool{2: true}
	s.limit, s.relayLimit = newLinkLimits(1, 5, 10), newLinkLimits(1, 5, 10)
	// admitted: past the limiter (the packet itself is truncated).
	admitted := func(mt dhcpv6.MessageType, ifIndex int, src net.IP) bool {
		s.last.Store(0)
		s.handle(nil, []byte{byte(mt)}, &ipv6.ControlMessage{IfIndex: ifIndex, Dst: allServers}, &net.UDPAddr{IP: src})
		return s.last.Load() != 0
	}
	for i := range 50 {
		admitted(dhcpv6.MessageTypeRelayForward, 2, net.IP{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, byte(i)})
		admitted(dhcpv6.MessageTypeSolicit, 3, net.IP{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, byte(i)})
	}
	if !admitted(dhcpv6.MessageTypeRelayForward, 2, net.ParseIP("fd00:20::fe")) {
		t.Error("relay of ours refused")
	}
	if !admitted(dhcpv6.MessageTypeSolicit, 2, net.ParseIP("fe80::7")) {
		t.Error("served client refused")
	}
}

// twoNodes is two nodes that share the range, cut from each other: exchange
// sends the changes both ways until there are none.
func twoNodes(t *testing.T) (a, b *env, exchange func()) {
	t.Helper()
	a, b = newEnv(t, ScopeInput{Network: "fd00:20::/64", RangeStart: "fd00:20::1000", RangeEnd: "fd00:20::1001"}),
		newEnv(t, ScopeInput{Network: "fd00:20::/64", RangeStart: "fd00:20::1000", RangeEnd: "fd00:20::1001"})
	b.sc.ID = a.sc.ID
	if _, err := b.db.Exec(`UPDATE dhcp6_scopes SET id = ?`, a.sc.ID); err != nil {
		t.Fatal(err)
	}
	b.start("n2")
	nodes := []string{"n1", "n2"}
	for i, v := range []*env{a, b} {
		v.e.Sync = func(context.Context) bool { return false }
		v.e.SetPolicy(dhcpsrv.AddressOwner(nodes, nodes[i]), dhcpsrv.Buckets(nodes, nodes[i]))
	}
	return a, b, func() {
		t.Helper()
		for range 10 {
			x, y := a.e.TakeOutbox(), b.e.TakeOutbox()
			if len(x)+len(y) == 0 {
				return
			}
			b.e.ApplyRemote(ctx, x)
			a.e.ApplyRemote(ctx, y)
		}
		t.Fatal("the nodes send changes for ever")
	}
}

var waited = dhcpv6.WithOption(dhcpv6.OptElapsedTime(10 * time.Second))

// Both nodes answer a client that looks for any server; the one that does not
// own its address gives only the time left. Both keep the longer lease, even
// once the other is over.
func TestLongerAnswerWins(t *testing.T) {
	for _, ahead := range []time.Duration{0, 2 * time.Second, -2 * time.Second} {
		for _, over := range []bool{false, true} {
			a, b, exchange := twoNodes(t)
			c := client(1)
			ip := a.request(c)
			exchange()
			first := b.lease(ip).Ends
			pass := func(d time.Duration) { a.now, b.now = a.now.Add(d), b.now.Add(d) }
			b.now = b.now.Add(ahead)
			pass(first.Sub(a.now) - 10*time.Minute)
			var got [2]time.Duration
			for i, v := range []*env{a, b} {
				r := v.send(c.msg(dhcpv6.MessageTypeRebind, nil, ip, waited))
				got[i] = r.Options.OneIANA().Options.OneAddress().ValidLifetime
				pass(2 * time.Millisecond)
			}
			if got[0] != DefaultValid*time.Second || got[1] > 13*time.Minute || !b.lease(ip).Ends.Equal(first) {
				t.Fatalf("given %v", got)
			}
			if over {
				pass(15 * time.Minute)
				b.e.Sweep(ctx)
				if l := b.lease(ip); l.State != StateExpired {
					t.Fatalf("on n2: %+v", l)
				}
				b.e.ApplyRemote(ctx, a.e.TakeOutbox())
				a.e.ApplyRemote(ctx, b.e.Leases()) // as the full exchange does
			}
			exchange()
			x, y := a.lease(ip), b.lease(ip)
			if x.State != StateBound || y.State != StateBound || !x.Ends.Equal(y.Ends) || x.HLC != y.HLC || x.Ends.Sub(a.now) < time.Hour {
				t.Fatalf("ahead %v: %+v and %+v", ahead, x, y)
			}
			// Released on n2: the end counts on both.
			pass(20 * time.Second)
			if _, err := b.e.Release(ctx, b.sc.ID, netip.MustParseAddr(ip)); err != nil {
				t.Fatal(err)
			}
			exchange()
			if x, y := a.lease(ip), b.lease(ip); x.State != StateReleased || y.State != StateReleased {
				t.Fatalf("ahead %v: release lost, %s and %s", ahead, x.State, y.State)
			}
		}
	}
}

// A node of a version before 1.9.5 keeps the lease that looks more recent: it
// gets the longer one again, as a new change.
func TestLongerLeaseSentAgain(t *testing.T) {
	a, _, exchange := twoNodes(t)
	ip := a.request(client(1))
	exchange()
	short := *a.lease(ip)
	short.Ends, short.Owner, short.HLC = short.Ends.Add(-time.Hour), "n2", short.HLC+5000
	a.e.ApplyRemote(ctx, []Lease{short})
	if out := a.e.TakeOutbox(); len(out) != 1 || out[0].HLC <= short.HLC || !out[0].Ends.After(short.Ends) {
		t.Fatalf("sent %+v", out)
	}
}

// An address released while the nodes are cut from each other goes to nobody
// else until the other node has the release, or the end that one knows.
func TestReleasedDuringCut(t *testing.T) {
	a, _, exchange := twoNodes(t)
	ip := a.request(client(1))
	exchange()
	if _, err := a.e.Release(ctx, a.sc.ID, netip.MustParseAddr(ip)); err != nil {
		t.Fatal(err)
	}
	a.now = a.now.Add(time.Minute)
	ask := func(n int) string {
		m := a.send(client(n).msg(dhcpv6.MessageTypeSolicit, nil, "", waited))
		if m == nil {
			return ""
		}
		got, _ := given(m)
		return got
	}
	if got := ask(2); got != "" {
		t.Fatalf("%s offered to another device", got)
	}
	if got := ask(1); got != ip {
		t.Fatalf("offered %q to the device that had %s", got, ip)
	}
	exchange()
	a.now = a.now.Add(time.Minute)
	if got := ask(2); got != ip {
		t.Fatalf("release known by both: %q", got)
	}
}

// A neighbor that copies the DUID of a device changes neither the name nor the
// MAC address of its lease, whether its own MAC address is known or not; so it
// cannot end the lease after. The device itself can be renamed.
func TestLeaseRenamedByItsDeviceOnly(t *testing.T) {
	const own, neighbor = "00:11:22:00:00:01", "02:00:00:00:00:66"
	v := newEnv(t, ScopeInput{})
	c := client(1)
	c.name = "nas"
	send := func(mt dhcpv6.MessageType, name, ip, mac string) {
		c := c
		c.name = name
		r, _ := NewRequest(c.msg(mt, serverID, ip), 2, netip.MustParseAddr("fe80::1"))
		r.MAC = mac
		v.e.Handle(ctx, r, serverID, info)
	}
	send(dhcpv6.MessageTypeRequest, "nas", "", own)
	ip := v.e.Leases()[0].IP.String()
	for _, mac := range []string{neighbor, ""} {
		for _, mt := range []dhcpv6.MessageType{dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRequest} {
			v.now = v.now.Add(time.Minute)
			send(mt, "other", ip, mac)
			if l := v.lease(ip); l.Hostname != "nas" || l.MAC != own || v.hook.names[ip] != "nas" {
				t.Fatalf("%s from %q: %+v, DNS %v", mt, mac, l, v.hook.names)
			}
		}
		if send(dhcpv6.MessageTypeRelease, "", ip, mac); v.lease(ip).State != StateBound {
			t.Fatalf("released from %q", mac)
		}
	}
	if send(dhcpv6.MessageTypeRenew, "nas2", ip, own); v.lease(ip).Hostname != "nas2" || v.hook.names[ip] != "nas2" {
		t.Fatalf("not renamed: %+v", v.lease(ip))
	}
}

// The deletion of a scope is undone: its clients still use their addresses,
// which are not given to others, and their names come back.
func TestUndoneDeletionKeepsLeases(t *testing.T) {
	v := newEnv(t, ScopeInput{Network: "fd00:20::/64", RangeStart: "fd00:20::1000", RangeEnd: "fd00:20::100f"})
	have := map[string]cli{}
	for i := range 8 {
		c := client(i + 1)
		c.name = fmt.Sprint("pc", i+1)
		have[v.request(c)] = c
	}
	v.e.WaitHooks(ctx)
	names := len(v.hook.names)
	scopes, err := v.conf.Scopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v.e.SetConfig(ctx, nil, nil)
	v.e.WaitHooks(ctx)
	if n := len(v.e.Leases()) + len(v.hook.names); n != 0 {
		t.Fatalf("%d leases and names of a deleted scope", n)
	}
	if _, err := v.db.Exec(`DELETE FROM dhcp6_leases`); err != nil { // as the cascade does
		t.Fatal(err)
	}
	v.now = v.now.Add(5 * time.Second)
	v.e.SetConfig(ctx, scopes, nil)
	v.e.WaitHooks(ctx)
	if n := len(v.hook.names); n != names || n == 0 {
		t.Errorf("%d names, %d before", n, names)
	}
	for i := 101; i <= 108; i++ {
		if ip, _ := given(v.send(client(i).msg(dhcpv6.MessageTypeRequest, serverID, ""))); ip == "" {
			t.Errorf("no address for client %d", i)
		} else if _, ok := have[ip]; ok {
			t.Errorf("%s given twice", ip)
		}
	}
	for ip, c := range have {
		if got, st := given(v.send(c.msg(dhcpv6.MessageTypeRenew, serverID, ip))); got != ip {
			t.Errorf("renewal of %s: %q %v", ip, got, st)
		}
	}
	v.start("n1") // from the database
	if n := len(v.e.Leases()); n != 16 {
		t.Errorf("%d leases after a restart", n)
	}
	// Deleted for good: nothing is kept once the leases are over.
	v.e.SetConfig(ctx, nil, nil)
	v.now = v.now.Add(400 * 24 * time.Hour)
	v.e.Sweep(ctx)
	if len(v.e.gone) != 0 {
		t.Errorf("kept: %v", v.e.gone)
	}
}
