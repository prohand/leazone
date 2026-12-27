package dhcp6

import (
	"net"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// With Rapid Commit, the first answer gives the address.
func TestRapidCommitEvent(t *testing.T) {
	v := newEnv(t, ScopeInput{RapidCommit: true})
	var kinds []string
	v.e.OnEvent = func(ev dhcpsrv.Event) { kinds = append(kinds, ev.Kind) }
	m := v.send(client(1).msg(dhcpv6.MessageTypeSolicit, nil, "", dhcpv6.WithRapidCommit))
	if len(kinds) != 1 || kinds[0] != "ack" {
		t.Fatalf("reply %s, leases %d, events %v", m.MessageType, len(v.e.Leases()), kinds)
	}
}

func TestRelayReplyPort(t *testing.T) {
	s := &Server{Port: 547}
	from := &net.UDPAddr{IP: net.ParseIP("fd00::9"), Port: 40000}
	forward := func(in dhcpv6.DHCPv6, opts ...dhcpv6.Option) dhcpv6.DHCPv6 {
		r, err := dhcpv6.EncapsulateRelay(in, dhcpv6.MessageTypeRelayForward, net.ParseIP("fd00:20::1"), net.ParseIP("fe80::9"))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range opts {
			r.AddOption(o)
		}
		return r
	}
	m := client(1).msg(dhcpv6.MessageTypeSolicit, nil, "")
	if a := s.replyTo(from, true, ownRelayPort(forward(m))); a.Port != 547 {
		t.Errorf("reply sent to port %d, want 547", a.Port)
	}
	// RFC 8357: the relay asks for its own port, and gets its option back.
	pkt := forward(forward(m), dhcpv6.OptRelayPort(1234))
	if a := s.replyTo(from, true, ownRelayPort(pkt)); a.Port != 40000 {
		t.Errorf("relay with its own port: reply sent to port %d", a.Port)
	}
	out, _ := wrap(pkt, m)
	rel := out.(*dhcpv6.RelayMessage)
	if rel.GetOneOption(dhcpv6.OptionRelayPort) == nil {
		t.Error("Relay Source Port option not sent back")
	}
	if in := rel.Options.RelayMessage().(*dhcpv6.RelayMessage); in.GetOneOption(dhcpv6.OptionRelayPort) != nil {
		t.Error("option sent to a relay that did not give it")
	}
}
