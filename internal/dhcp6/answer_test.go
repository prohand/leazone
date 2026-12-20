package dhcp6

import (
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

var (
	serverID = &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	clientID = &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}
	info     = Info{DNS: []net.IP{net.ParseIP("fd00::53")}, Domains: []string{"maison.lan"}, Refresh: 24 * time.Hour}
)

func infoRequest(t *testing.T, mods ...dhcpv6.Modifier) *dhcpv6.Message {
	t.Helper()
	m, err := dhcpv6.NewMessage(append([]dhcpv6.Modifier{dhcpv6.WithClientID(clientID)}, mods...)...)
	if err != nil {
		t.Fatal(err)
	}
	m.MessageType = dhcpv6.MessageTypeInformationRequest
	return m
}

func TestAnswerInformationRequest(t *testing.T) {
	req := infoRequest(t)
	out, why := Answer(req.ToBytes(), serverID, info)
	if out == nil {
		t.Fatalf("no answer: %s", why)
	}
	rep := out.(*dhcpv6.Message)
	if rep.Type() != dhcpv6.MessageTypeReply || rep.TransactionID != req.TransactionID {
		t.Fatalf("reply: %s", rep)
	}
	if dns := rep.Options.DNS(); len(dns) != 1 || !dns[0].Equal(net.ParseIP("fd00::53")) {
		t.Fatalf("dns: %v", dns)
	}
	if l := rep.Options.DomainSearchList(); l == nil || len(l.Labels) != 1 || l.Labels[0] != "maison.lan" {
		t.Fatalf("domains: %v", l)
	}
	if !rep.Options.ClientID().Equal(clientID) || !rep.Options.ServerID().Equal(serverID) {
		t.Fatal("ids")
	}
	if rep.Options.InformationRefreshTime(0) != 24*time.Hour {
		t.Fatal("refresh")
	}
}

func TestAnswerIgnored(t *testing.T) {
	sol, _ := dhcpv6.NewSolicit(net.HardwareAddr{2, 0, 0, 0, 0, 9})
	if out, why := Answer(sol.ToBytes(), serverID, info); out != nil || why != IgnoredStateful {
		t.Fatalf("solicit: %v %s", out, why)
	}
	other := infoRequest(t, dhcpv6.WithServerID(&dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{2, 0, 0, 0, 0, 7}}))
	if out, why := Answer(other.ToBytes(), serverID, info); out != nil || why != IgnoredOther {
		t.Fatalf("other server: %v %s", out, why)
	}
	withIA := infoRequest(t, dhcpv6.WithIAID([4]byte{1, 2, 3, 4}))
	if out, _ := Answer(withIA.ToBytes(), serverID, info); out != nil {
		t.Fatal("IA_NA in an Information-Request must be discarded")
	}
	if out, why := Answer([]byte{1, 2}, serverID, info); out != nil || why != IgnoredBad {
		t.Fatalf("garbage: %v %s", out, why)
	}
}

func TestAnswerRelay(t *testing.T) {
	req := infoRequest(t)
	fw, err := dhcpv6.EncapsulateRelay(req, dhcpv6.MessageTypeRelayForward, net.ParseIP("2001:db8:20::1"), net.ParseIP("fe80::9"))
	if err != nil {
		t.Fatal(err)
	}
	out, why := Answer(fw.ToBytes(), serverID, info)
	if out == nil {
		t.Fatalf("relay: %s", why)
	}
	if out.Type() != dhcpv6.MessageTypeRelayReply {
		t.Fatalf("type %s", out.Type())
	}
	inner, err := out.GetInnerMessage()
	if err != nil || inner.Type() != dhcpv6.MessageTypeReply || len(inner.Options.DNS()) != 1 {
		t.Fatalf("inner: %v %v", inner, err)
	}
	if rr := out.(*dhcpv6.RelayMessage); !rr.PeerAddr.Equal(net.ParseIP("fe80::9")) {
		t.Fatalf("peer %v", rr.PeerAddr)
	}
}

func TestNormalize(t *testing.T) {
	c, errs := Normalize(Config{Enabled: true, Interfaces: []string{"eth0", " eth0 ", "vlan20"}, DNSServers: []string{"FD00::53", ""}, Domains: []string{"Maison.LAN."}})
	if len(errs) != 0 || len(c.Interfaces) != 2 || c.DNSServers[0] != "fd00::53" || c.Domains[0] != "maison.lan" || c.RefreshHours != DefaultHours {
		t.Fatalf("%+v %v", c, errs)
	}
	_, errs = Normalize(Config{Enabled: true, DNSServers: []string{"10.0.0.1", "fe80::1%eth0"}, Domains: []string{"a b"}, RefreshHours: 500})
	for _, k := range []string{"interfaces", "dnsServers", "domains", "refreshHours"} {
		if errs[k] == "" {
			t.Errorf("no error for %s: %v", k, errs)
		}
	}
}
