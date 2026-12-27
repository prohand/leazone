package dhcp6

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// relayed puts a message in a Relay-Forward.
func relayed(t *testing.T, m dhcpv6.DHCPv6, link, peer, mac string) *dhcpv6.RelayMessage {
	t.Helper()
	r, err := dhcpv6.EncapsulateRelay(m, dhcpv6.MessageTypeRelayForward, net.ParseIP(link), net.ParseIP(peer))
	if err != nil {
		t.Fatal(err)
	}
	if mac != "" {
		hw, _ := net.ParseMAC(mac)
		r.AddOption(dhcpv6.OptClientLinkLayerAddress(iana.HWTypeEthernet, hw))
	}
	return r
}

// two adds the scope fd00:40::/64, reached through a relay.
func two(t *testing.T) *env {
	v := newEnv(t, ScopeInput{})
	if _, err := v.conf.SaveScope(ctx, "", ScopeInput{Name: "vlan40", Network: "fd00:40::/64", RangeStart: "fd00:40::1000",
		RangeEnd: "fd00:40::10ff", Domain: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	return v
}

// via sends a message as received from src on interface 2, and returns the
// address given.
func (v *env) via(m dhcpv6.DHCPv6, src string) string {
	v.t.Helper()
	r, ok := NewRequest(m, 2, netip.MustParseAddr(src))
	if !ok {
		v.t.Fatal("not a request")
	}
	ip, _ := given(v.e.Handle(ctx, r, serverID, info).Reply)
	return ip
}

// Who is believed as a relay.
func TestRelayTrust(t *testing.T) {
	v := two(t)
	client1 := v.request(client(1))
	s := New(0, nil)
	s.Engine = v.e
	s.Router = func(_ int, ip netip.Addr) bool { return ip.String() == "fd00:20::fe" }
	routerWait = 0
	defer func() { routerWait = 8 * time.Second }()
	var events []string
	v.e.OnEvent = func(ev dhcpsrv.Event) { events = append(events, ev.Detail) }
	try := func(src, link string) bool {
		t.Helper()
		v.now = v.now.Add(2 * time.Minute)
		r, ok := NewRequest(relayed(t, client(9).msg(dhcpv6.MessageTypeSolicit, nil, ""), link, "fe80::9", ""), 2, netip.MustParseAddr(src))
		if !ok {
			t.Fatal("not a request")
		}
		for range 3 { // the kernel is asked aside: the first message may be dropped
			if release, ok := s.admit(nil, r, &ipv6.ControlMessage{IfIndex: 2}, &net.UDPAddr{IP: net.ParseIP(src)}); ok {
				release()
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	for _, c := range []struct {
		src, link string
		want      bool
	}{
		{"fd00:20::fe", "fd00:40::1", true},  // the router of this network
		{"fd00:20::66", "fd00:40::1", false}, // a host of this network
		{"fe80::66", "fd00:40::1", false},    //
		{client1, "fd00:20::1", false},       // a client
		{"fd00:30::1", "fd00:40::1", true},   // our own address
		{"fd00:30::5", "fd00:40::1", false},  // from the network of another interface
		{"fd00:40::1", "fd00:40::1", true},   // the relay of the network
		{"fd00:40::1", "fd00:20::1", false},  // another one
		{"fd00:40::1005", "fd00:40::1", false},
		{"fd00:99::1", "fd00:40::1", false}, // a private address proves nothing
		{"2001:db8:9::1", "fd00:40::1", false},
	} {
		events = nil
		if got := try(c.src, c.link); got != c.want {
			t.Errorf("%s for %s: %v", c.src, c.link, got)
		}
		if refused := len(events) == 1 && strings.Contains(events[0], c.src+" refusé"); refused == c.want {
			t.Errorf("%s for %s: events %q", c.src, c.link, events)
		}
	}
	// The address of the relay of vlan40 on an interface where clients are
	// served: accepted when this host reaches vlan40 through it.
	for ifIndex, want := range map[int]bool{2: true, 3: false} {
		v.e.Paths = &dhcpsrv.Paths{Route: func(netip.Addr) (dhcpsrv.Path, bool) { return dhcpsrv.Path{IfIndex: ifIndex}, true }}
		v.reload()
		if got := try("fd00:40::1", "fd00:40::1"); got != want {
			t.Errorf("way to vlan40 by interface %d: %v", ifIndex, got)
		}
	}
	v.e.Paths = nil
	v.e.SetRelays([]string{"fd00:20::66", "2001:db8:9::1"})
	for src, want := range map[string]bool{"fd00:20::66": true, "2001:db8:9::1": true, "fd00:20::fe": false, "fd00:99::1": false} {
		if got := try(src, "fd00:40::1"); got != want {
			t.Errorf("listed relays: %s: %v", src, got)
		}
	}
}

// A client behind a real relay cannot add a relay of its own to choose
// another network or another MAC address.
func TestNestedRelayForged(t *testing.T) {
	v := two(t)
	v.e.OnEvent = func(dhcpsrv.Event) {}
	forged := relayed(t, client(1).msg(dhcpv6.MessageTypeRequest, serverID, ""), "fd00:40::1", "fe80::1", "00:11:22:00:00:77")
	// Sent from its link-local address: the relay names the network.
	if ip := v.via(relayed(t, forged, "fd00:20::1", "fe80::66", "00:11:22:00:00:66"), "fd00:20::fe"); !strings.HasPrefix(ip, "fd00:20::") {
		t.Fatalf("got %q", ip)
	} else if l := v.lease(ip); l.MAC != "00:11:22:00:00:66" {
		t.Fatalf("lease %+v", l)
	}
	// Sent from an address of its network: the relay leaves link-address
	// empty (RFC 8415 §19.1.2).
	for _, peer := range []string{"fd00:20::66", "fe80::66", "2001:db8::66", "fd00:99::66", "fd00:30::66"} {
		if ip := v.via(relayed(t, forged, "::", peer, ""), "fd00:20::fe"); ip != "" {
			t.Fatalf("from %s: got %q", peer, ip)
		}
	}
	// A real relay, then another one.
	real := relayed(t, client(2).msg(dhcpv6.MessageTypeRequest, serverID, ""), "fd00:40::1", "fe80::2", "00:11:22:00:00:02")
	for _, link := range []string{"::", "fd00:98::1"} {
		if ip := v.via(relayed(t, real, link, "fd00:40::1", ""), "fd00:20::fe"); !strings.HasPrefix(ip, "fd00:40::") {
			t.Fatalf("two relays, link %s: got %q", link, ip)
		}
	}
}

// The MAC address written in a DUID gives a reserved address, but not
// against the device this node really sees.
func TestForgedDUIDAndReservation(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	const nas = "02:aa:bb:cc:dd:01"
	hw, _ := net.ParseMAC(nas)
	if _, err := v.conf.SaveReservation(ctx, "", ReservationInput{ScopeID: v.sc.ID, IP: "fd00:20::5", MAC: nas, Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	send := func(c cli, mac string, mt dhcpv6.MessageType, ip string) *dhcpv6.Message {
		t.Helper()
		r, _ := NewRequest(c.msg(mt, serverID, ip), 2, netip.MustParseAddr("fe80::1"))
		r.MAC = mac
		return v.e.Handle(ctx, r, serverID, info).Reply
	}
	res, _ := v.conf.Reservations(ctx, "")
	thief := cli{duid: &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: hw}, iaid: [4]byte{9}}
	real := cli{duid: &dhcpv6.DUIDUUID{UUID: [16]byte{1}}, iaid: [4]byte{1}}
	for _, mac := range []string{"02:00:00:00:00:66", ""} { // seen, then not seen
		if ip, _ := given(send(thief, mac, dhcpv6.MessageTypeRequest, "")); ip != "fd00:20::5" {
			t.Fatalf("got %q", ip)
		}
		l := v.lease("fd00:20::5")
		if l.MAC == nas || res[0].Holds(l) {
			t.Fatalf("believed: %+v", l)
		}
		// The device of the reservation takes it back at once.
		if ip, _ := given(send(real, nas, dhcpv6.MessageTypeRequest, "")); ip != "fd00:20::5" {
			t.Fatalf("the real device got %q", ip)
		}
		if l = v.lease("fd00:20::5"); l.MAC != nas || !res[0].Holds(l) {
			t.Fatalf("lease %+v", l)
		}
		// And the other one gets an ordinary address.
		if ip, st := given(send(thief, mac, dhcpv6.MessageTypeRequest, "")); ip == "fd00:20::5" || ip == "" {
			t.Fatalf("got %q %v", ip, st)
		}
		if _, err := v.e.Release(ctx, v.sc.ID, netip.MustParseAddr("fd00:20::5")); err != nil {
			t.Fatal(err)
		}
	}
	// Declined: another address meanwhile, the reserved one again soon after.
	send(real, nas, dhcpv6.MessageTypeRequest, "")
	send(real, nas, dhcpv6.MessageTypeDecline, "fd00:20::5")
	ip, _ := given(send(real, nas, dhcpv6.MessageTypeRequest, ""))
	if ip == "" || ip == "fd00:20::5" {
		t.Fatalf("after a decline: %q", ip)
	}
	v.now = v.now.Add(reservedHold + time.Second)
	if ip, _ := given(send(real, nas, dhcpv6.MessageTypeRenew, ip)); ip != "fd00:20::5" {
		t.Fatalf("renewed on %q", ip)
	}
}

// A copied DUID does not give back the lease of another device.
func TestGiveBackByAnotherDevice(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	ip := v.request(c)
	send := func(mt dhcpv6.MessageType, mac string) string {
		r, _ := NewRequest(c.msg(mt, serverID, ip), 2, netip.MustParseAddr("fe80::1"))
		r.MAC = mac
		v.e.Handle(ctx, r, serverID, info)
		return v.lease(ip).State
	}
	for _, mt := range []dhcpv6.MessageType{dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline} {
		for _, mac := range []string{"02:00:00:00:00:66", ""} {
			if st := send(mt, mac); st != StateBound {
				t.Fatalf("%v from %q: %s", mt, mac, st)
			}
		}
	}
	v.now = v.now.Add(20 * time.Minute)
	if st := send(dhcpv6.MessageTypeDecline, "00:11:22:00:00:01"); st != StateBound {
		t.Fatalf("declined after 20 minutes: %s", st)
	}
	if st := send(dhcpv6.MessageTypeRelease, "00:11:22:00:00:01"); st != StateReleased {
		t.Fatalf("own release: %s", st)
	}
}

// The DNS servers are only told to the clients of the link, on their port.
func TestInfoRequestFromLinkOnly(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	s := New(0, nil)
	s.Engine, s.Port = v.e, DefaultPort
	s.present = map[int]bool{2: true}
	admitted := func(b []byte, dst, src string) bool {
		s.ignored.Store(0)
		s.handle(nil, b, &ipv6.ControlMessage{IfIndex: 2, Dst: net.ParseIP(dst)}, &net.UDPAddr{IP: net.ParseIP(src), Port: 1234})
		return s.ignored.Load() == 0
	}
	bad := []byte{byte(dhcpv6.MessageTypeReply), 0, 0, 1} // read, then ignored: nothing to send
	if admitted(bad, "ff02::1:2", "fe80::1") {
		t.Fatal("the message of the test should be ignored")
	}
	last := func(dst, src string) bool {
		s.last.Store(0)
		admitted(bad, dst, src)
		return s.last.Load() != 0
	}
	if !last("ff02::1:2", "fe80::1") || last("fd00:20::1", "fe80::1") || last("fd00:20::1", "2001:db8::5") || last("ff02::1:2", "fd00:20::5") {
		t.Fatal("wrong senders read")
	}
	if a := s.replyTo(&net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 1234}, false, false); a.Port != 546 || a.Zone != "eth0" {
		t.Fatalf("reply to %v", a)
	}
	for a, want := range map[string]bool{"fd00:99::1": true, "fe80::1": true, "2001:db8::1": false, "8.8.8.8": false} {
		if got := v.e.infoRelay(netip.MustParseAddr(a)); got != want {
			t.Errorf("relay %s: %v", a, got)
		}
	}
}

// A flood on one interface leaves the others alone.
func TestLimitsPerInterface(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	s := New(0, nil)
	s.Engine = v.e
	s.present = map[int]bool{2: true, 3: true}
	read := func(ifIndex int, mt dhcpv6.MessageType, i int) bool {
		s.last.Store(0)
		ip := net.IP{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)}
		s.handle(nil, []byte{byte(mt)}, &ipv6.ControlMessage{IfIndex: ifIndex, Dst: allServers}, &net.UDPAddr{IP: ip})
		return s.last.Load() != 0
	}
	for _, mt := range []dhcpv6.MessageType{dhcpv6.MessageTypeInformationRequest, dhcpv6.MessageTypeRelayForward} {
		n := 0
		for i := range 15000 { // more than the senders a table holds
			if read(2, mt, i) {
				n++
			}
		}
		if n > 3000 {
			t.Fatalf("%v: %d read", mt, n)
		}
		if !read(3, mt, 1) {
			t.Fatalf("%v: other interface refused", mt)
		}
	}
}

// A crowded range: the last addresses are found, and a full one is not read
// at each request.
func TestCrowdedRange(t *testing.T) {
	v := newEnv(t, ScopeInput{Name: "big", Network: "fd00:20::/64", RangeStart: "fd00:20::1", RangeEnd: "fd00:20::ffff",
		Exclusions: []dhcpconf.Range{{Start: "fd00:20::10", End: "fd00:20::1f"}, {Start: "fd00:20::20", End: "fd00:20::2f"}}})
	e, s := v.e, v.e.scopes[v.sc.ID]
	e.mu.Lock()
	for lo := s.from; lo <= s.to; lo++ {
		if ip := join(s.hi, lo); !s.excluded(lo) && lo != 1 && lo != 0x8000 {
			e.set(&Lease{ScopeID: s.ID, IP: ip, DUID: fmt.Sprintf("00:04:%x", lo), IAID: "1", State: StateBound, Starts: v.now, Ends: v.now.Add(time.Hour)})
		}
	}
	e.mu.Unlock()
	if u := e.Usage()[s.ID]; u.Size != 65535-32-1 || u.Used != u.Size-1 { // fd00:20::1 is ours
		t.Fatalf("usage %+v", u)
	}
	if ip := v.request(client(1)); ip != "fd00:20::8000" {
		t.Fatalf("got %s", ip)
	}
	e.mu.Lock()
	start := time.Now()
	for i := range 5000 {
		if ip, ok := e.pick(s, &Lease{DUID: fmt.Sprint(i)}, netip.Addr{}, v.now, nil); ok {
			t.Fatalf("got %v", ip)
		}
	}
	e.mu.Unlock()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("5000 requests on a full range: %v", d)
	}
	if _, err := e.Release(ctx, s.ID, netip.MustParseAddr("fd00:20::4321")); err != nil {
		t.Fatal(err)
	}
	if ip := v.request(client(2)); ip != "fd00:20::4321" {
		t.Fatalf("freed address: got %s", ip)
	}
}

func TestMACInDUID(t *testing.T) {
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for want, d := range map[string]dhcpv6.DUID{
		"02:00:00:00:00:01": &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: hw},
		"":                  &dhcpv6.DUIDLL{HWType: iana.HWTypeInfiniband, LinkLayerAddr: hw},
	} {
		if got := macInDUID(hexColons(d.ToBytes())); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
	if got := macInDUID(hexColons((&dhcpv6.DUIDLLT{HWType: iana.HWTypeEthernet, Time: 5, LinkLayerAddr: hw}).ToBytes())); got != hw.String() {
		t.Errorf("DUID-LLT: %q", got)
	}
}

func TestRelaysSetting(t *testing.T) {
	c, errs := Normalize(Config{Relays: []string{" FD00::1 ", "fd00::1", ""}})
	if len(errs) != 0 || len(c.Relays) != 1 || c.Relays[0] != "fd00::1" {
		t.Fatalf("%+v %v", c, errs)
	}
	if _, errs = Normalize(Config{Relays: []string{"10.0.0.1"}}); errs["relays"] == "" {
		t.Fatal("IPv4 relay accepted")
	}
}

// A relay is known as a router some seconds after its first message, and
// stays one while it is checked again.
func TestRouterFoundLater(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	s := New(0, nil)
	s.Engine = v.e
	var asked atomic.Int32
	s.Router = func(int, netip.Addr) bool { return asked.Add(1) > 3 }
	a := netip.MustParseAddr("fd00:20::fe")
	if yes, known := s.isRouter(nil, 2, a); yes || known {
		t.Fatal("known at once")
	}
	for i := 0; ; i++ {
		if yes, known := s.isRouter(nil, 2, a); yes && known {
			break
		} else if known || i > 200 {
			t.Fatalf("after %d checks: %v %v", asked.Load(), yes, known)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.routers.mu.Lock()
	for k := range s.routers.m {
		s.routers.m[k] = routerState{yes: true} // out of date
	}
	s.routers.mu.Unlock()
	if yes, _ := s.isRouter(nil, 2, a); !yes {
		t.Fatal("forgotten")
	}
}

func TestNeighborRouter(t *testing.T) {
	hw, _ := net.ParseMAC("02:00:00:00:00:01")
	n := netlink.Neigh{IP: net.ParseIP("fe80::1"), HardwareAddr: hw, State: netlink.NUD_REACHABLE}
	if neighborRouter([]netlink.Neigh{n}, netip.MustParseAddr("fe80::1")) {
		t.Error("a host")
	}
	n.Flags = netlink.NTF_ROUTER
	if !neighborRouter([]netlink.Neigh{n}, netip.MustParseAddr("fe80::1")) || neighborRouter([]netlink.Neigh{n}, netip.MustParseAddr("fe80::2")) {
		t.Error("a router")
	}
}
