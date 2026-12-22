package dhcp6

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"golang.org/x/net/ipv6"

	"github.com/prohand/leazone/internal/ratelimit"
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
	s.limit, s.relayLimit = ratelimit.New[string](1, 5, 10), ratelimit.New[string](1, 5, 10)
	// admitted: past the limiter (the packet itself is truncated).
	admitted := func(mt dhcpv6.MessageType, ifIndex int, src net.IP) bool {
		s.last.Store(0)
		s.handle(nil, []byte{byte(mt)}, &ipv6.ControlMessage{IfIndex: ifIndex}, &net.UDPAddr{IP: src})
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
