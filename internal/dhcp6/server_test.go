package dhcp6

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"golang.org/x/net/ipv6"
)

// A client on the loopback interface asks for its DNS servers.
func TestServerLoopback(t *testing.T) {
	lo := loopbackName(t)
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here:", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	s := New(port, nil)
	s.Apply(Config{Enabled: true, Interfaces: []string{lo}, DNSServers: []string{"fd00::53"}, Domains: []string{"maison.lan"}, RefreshHours: 1})
	defer s.Close()
	st := s.Status()
	if !st.Listening {
		t.Fatalf("not listening: %+v", st)
	}

	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := infoRequest(t)
	if _, err := c.WriteTo(req.ToBytes(), &net.UDPAddr{IP: net.IPv6loopback, Port: port}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := dhcpv6.MessageFromBytes(buf[:n])
	if err != nil || rep.Type() != dhcpv6.MessageTypeReply || len(rep.Options.DNS()) != 1 {
		t.Fatalf("reply: %v %v", rep, err)
	}
	// The server counts the reply just after sending it: the client can read
	// the reply before the counter moves.
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st := s.Status()
		if st.Answered == 1 && st.LastRequest != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status: %+v", st)
		}
	}

	// Turned off: the port is closed.
	s.Apply(Config{Interfaces: []string{lo}})
	if st := s.Status(); st.Listening {
		t.Fatal("still listening")
	}
}

func loopbackName(t *testing.T) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback")
	return ""
}

// A relayed client gets an address over the network.
func TestServerRelayedLease(t *testing.T) {
	lo := loopbackName(t)
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here:", err)
	}
	defer c.Close()
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	v := newEnv(t, ScopeInput{DNSServers: []string{"fd00:20::53"}})
	s := New(port, nil)
	s.Engine = v.e
	s.SetDUID(NodeDUID("n1"))
	s.Apply(Config{Enabled: true, Interfaces: []string{lo}, DNSServers: []string{"fd00::53"}, RefreshHours: 1})
	defer s.Close()

	ask := func(m *dhcpv6.Message) *dhcpv6.Message {
		t.Helper()
		r, err := dhcpv6.EncapsulateRelay(m, dhcpv6.MessageTypeRelayForward, net.ParseIP("fd00:20::1"), net.ParseIP("fe80::9"))
		if err != nil {
			t.Fatal(err)
		}
		r.AddOption(dhcpv6.OptInterfaceID([]byte("vlan20")))
		if _, err := c.WriteTo(r.ToBytes(), &net.UDPAddr{IP: net.IPv6loopback, Port: port}); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		out, err := dhcpv6.FromBytes(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		rel, ok := out.(*dhcpv6.RelayMessage)
		if !ok || rel.MessageType != dhcpv6.MessageTypeRelayReply || string(rel.Options.InterfaceID()) != "vlan20" {
			t.Fatalf("not relayed back: %v", out)
		}
		in, err := rel.GetInnerMessage()
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	k := client(1)
	adv := ask(k.msg(dhcpv6.MessageTypeSolicit, nil, ""))
	ip, _ := given(adv)
	if ip == "" || !adv.Options.ServerID().Equal(NodeDUID("n1")) {
		t.Fatalf("advertise: %v", adv)
	}
	rep := ask(k.msg(dhcpv6.MessageTypeRequest, adv.Options.ServerID(), ip))
	if got, _ := given(rep); got != ip || v.lease(ip) == nil || v.lease(ip).Relay != "::1" {
		t.Fatalf("reply: %v", rep)
	}
	// The DNS servers of the scope, not those of the settings.
	if d := rep.Options.DNS(); len(d) != 1 || d[0].String() != "fd00:20::53" {
		t.Fatalf("DNS: %v", d)
	}
	if st := s.Status(); st.Assigned != 2 {
		t.Fatalf("status: %+v", st)
	}
}

// Who may ask for an address.
func TestAdmit(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	s := New(0, nil)
	s.Engine = v.e
	try := func(relay bool, dst, src string) bool {
		r := Request{IfIndex: 2}
		if relay {
			r.Relay, r.Hops = src, []Hop{{Src: netip.MustParseAddr(src), Link: netip.MustParseAddr("fd00:20::1")}}
		}
		release, ok := s.admit(nil, r, &ipv6.ControlMessage{IfIndex: 2, Dst: net.ParseIP(dst)}, &net.UDPAddr{IP: net.ParseIP(src)})
		if ok {
			release()
		}
		return ok
	}
	for _, c := range []struct {
		relay    bool
		dst, src string
		want     bool
	}{
		{false, "ff02::1:2", "fe80::5", true},
		{false, "fd00:20::1", "fe80::5", false}, // unicast
		{false, "ff02::1:2", "fd00:20::5", false},
		{false, "2001:db8::1", "2001:db8:9::1", false},
		{true, "2001:db8::1", "::1", true},            // this host
		{true, "2001:db8::1", "fd00:99::1", false},    // private address
		{true, "2001:db8::1", "2001:db8:9::1", false}, // anybody
	} {
		if got := try(c.relay, c.dst, c.src); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
	// A flood with forged addresses is cut for the interface.
	n := 0
	s.present = map[int]bool{2: true}
	for i := range 2000 {
		s.last.Store(0)
		s.handle(nil, []byte{byte(dhcpv6.MessageTypeSolicit)}, &ipv6.ControlMessage{IfIndex: 2, Dst: allServers},
			&net.UDPAddr{IP: net.IP{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}})
		if s.last.Load() != 0 {
			n++
		}
	}
	if n > 700 {
		t.Fatalf("%d requests let in", n)
	}
}
