package dhcpsrv

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/prohand/leazone/internal/netif"
)

// A release or a refusal that changes nothing is not logged as done.
func TestEndEvents(t *testing.T) {
	e, _, now := newEngine(t)
	ctx := context.Background()
	ip, _ := dora(t, e, mac(1), 10)
	*now = now.Add(time.Hour / 4)
	var evs []Event
	e.OnEvent = func(ev Event) { evs = append(evs, ev) }
	for name, p := range map[string]Packet{
		"release never leased":      {Msg: release(mac(77), addr("10.0.10.140")), IfIndex: 10, Src: addr("10.0.10.140")},
		"release from other source": {Msg: release(mac(1), ip), IfIndex: 10, Src: addr("10.0.10.7")},
		"release by another client": {Msg: release(mac(78), ip), IfIndex: 10, Src: ip},
		"decline of another server": {Msg: decline(mac(1), ip, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(10, 0, 10, 9)))), IfIndex: 10},
		"decline of an old lease":   {Msg: decline(mac(1), ip), IfIndex: 10},
		"decline never leased":      {Msg: decline(mac(77), addr("10.0.10.141")), IfIndex: 10},
	} {
		evs = nil
		e.Handle(ctx, p)
		for _, ev := range evs {
			if ev.Kind != "ignored" {
				t.Errorf("%s: event %s %s %q while lease state is %v", name, ev.Kind, ev.IP, ev.Detail, stateOf(e, ip))
			}
		}
	}
}

// An INFORM gives no address: it is not an attribution.
func TestInformEvent(t *testing.T) {
	e, _, _ := newEngine(t)
	var evs []Event
	e.OnEvent = func(ev Event) { evs = append(evs, ev) }
	m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeInform), dhcpv4.WithHwAddr(mac(4)), dhcpv4.WithClientIP(net.IPv4(10, 0, 10, 50)))
	e.Handle(context.Background(), Packet{Msg: m, IfIndex: 10})
	for _, ev := range evs {
		if ev.Kind == "ack" {
			t.Errorf("INFORM logged as %+v; leases: %d", ev, len(e.Leases()))
		}
	}
}

// The node takes a virtual IP lower than its own address.
func TestRenewWithLowerVIP(t *testing.T) {
	e, _, now := newEngine(t)
	ctx := context.Background()
	hw := mac(5)
	ip, ack := dora(t, e, hw, 30)
	own := ipOf(ack.Msg.ServerIdentifier())
	e.Serves = func(uint8) bool { return false } // client of the partner's bucket
	renew := func() *Reply {
		*now = now.Add(time.Minute)
		m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest), dhcpv4.WithHwAddr(hw), dhcpv4.WithClientIP(net.IP(ip.AsSlice())))
		return e.Handle(ctx, Packet{Msg: m, IfIndex: 30, Src: ip, Dst: own})
	}
	if !isAck(renew()) {
		t.Fatal("unicast renewal before")
	}
	x := iface(30, "eth0.30", "10.0.30.1/24")
	x.Addresses = append(x.Addresses, iface(30, "", "10.0.30.2/24").Addresses...)
	e.SetInterfaces([]netif.Interface{x}, map[string]bool{"eth0.30": true})
	if r := renew(); !isAck(r) {
		t.Errorf("unicast renewal to the node's own address with a lower VIP: %+v", r)
	}
}

func stateOf(e *Engine, ip interface{ String() string }) any {
	for _, l := range e.Leases() {
		if l.IP.String() == ip.String() {
			return l.State
		}
	}
	return "none"
}

// The node takes a virtual IP lower than its own address between the offer and
// the request: the client named the address of the offer, and gets its lease
// from it.
func TestRequestAfterLowerVIP(t *testing.T) {
	e, _, _ := newEngine(t)
	ctx, hw := context.Background(), mac(5)
	off := e.Handle(ctx, Packet{Msg: discover(hw), IfIndex: 30})
	sid := ipOf(off.Msg.ServerIdentifier())
	x := iface(30, "eth0.30", "10.0.30.1/24")
	x.Addresses = append(x.Addresses, iface(30, "", "10.0.30.2/24").Addresses...)
	e.SetInterfaces([]netif.Interface{x}, map[string]bool{"eth0.30": true})
	r := e.Handle(ctx, Packet{Msg: request(hw, ipOf(off.Msg.YourIPAddr), sid), IfIndex: 30})
	if !isAck(r) || ipOf(r.Msg.ServerIdentifier()) != sid {
		t.Fatalf("offer of %v, then: %+v", sid, r)
	}
	// Another server is still another server.
	hw = mac(6)
	off = e.Handle(ctx, Packet{Msg: discover(hw), IfIndex: 30})
	if r := e.Handle(ctx, Packet{Msg: request(hw, ipOf(off.Msg.YourIPAddr), netip.MustParseAddr("10.0.30.77")), IfIndex: 30}); r != nil {
		t.Fatalf("answered for another server: %+v", r)
	}
}

// An INFORM sent to one node only is answered by that node, whoever serves the
// client; broadcast, by the node of the client, or by any after a while.
func TestInformToOneNode(t *testing.T) {
	e, _, _ := newEngine(t)
	inform := func(dst string, secs uint16) *Reply {
		m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeInform), dhcpv4.WithHwAddr(mac(4)), dhcpv4.WithClientIP(net.IPv4(10, 0, 10, 50)))
		m.NumSeconds = secs
		return e.Handle(context.Background(), Packet{Msg: m, IfIndex: 10, Src: netip.MustParseAddr("10.0.10.50"), Dst: netip.MustParseAddr(dst)})
	}
	m, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeInform), dhcpv4.WithHwAddr(mac(4)))
	other := ClientHash(m)
	e.Serves = func(b uint8) bool { return b != other }
	node := e.ifaces[10].IPv4()[0].String()
	if r := inform(node, 0); !isAck(r) {
		t.Errorf("sent to this node: %+v", r)
	}
	if r := inform("255.255.255.255", 0); r != nil {
		t.Errorf("broadcast, client of the other node: %+v", r)
	}
	if r := inform("255.255.255.255", LoadBalanceMaxSecs); !isAck(r) {
		t.Errorf("broadcast for a while: %+v", r)
	}
	e.Serves = func(uint8) bool { return false } // passive
	if r := inform("255.255.255.255", LoadBalanceMaxSecs); r != nil {
		t.Errorf("passive node: %+v", r)
	}
}
