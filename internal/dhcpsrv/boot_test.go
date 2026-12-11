package dhcpsrv

import (
	"context"
	"net/netip"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// pxeClasses: iPXE first (else it would chain-load itself), then BIOS and
// UEFI x64 by architecture.
func pxeClasses() []dhcpconf.Class {
	return []dhcpconf.Class{
		{Name: "iPXE", UserClass: "iPXE", Boot: dhcpconf.Boot{BootFile: "http://10.0.10.5/boot.ipxe"}},
		{Name: "BIOS", VendorClass: "PXEClient", Arch: []int{0}, Boot: dhcpconf.Boot{NextServer: "10.0.10.5", BootFile: "undionly.kpxe"}},
		{Name: "UEFI", VendorClass: "PXEClient", Arch: []int{7, 9}, Boot: dhcpconf.Boot{NextServer: "10.0.10.5", BootFile: "ipxe.efi",
			Options: []dhcpconf.Option{{Code: 150, Type: "ip", Value: "10.0.10.6"}}}},
	}
}

func TestClassesOverrideScopeOptions(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	scopes[id].Options = []dhcpconf.Option{{Code: 150, Type: "ip", Value: "10.0.10.9"}, {Code: 252, Type: "string", Value: "http://wpad/wpad.dat"}}
	scopes[id].Classes = pxeClasses()
	setConfig(e, scopes)
	vendor := dhcpv4.WithOption(dhcpv4.OptClassIdentifier("PXEClient:Arch:00007:UNDI:003016"))
	cases := []struct {
		name      string
		mods      []dhcpv4.Modifier
		file      string
		siaddr    string
		option150 string
	}{
		{"no class", nil, "", "10.0.10.2", "10.0.10.9"},
		{"BIOS", []dhcpv4.Modifier{vendor, dhcpv4.WithOption(dhcpv4.OptClientArch(iana.INTEL_X86PC))}, "undionly.kpxe", "10.0.10.5", "10.0.10.9"},
		{"UEFI x64", []dhcpv4.Modifier{vendor, dhcpv4.WithOption(dhcpv4.OptClientArch(iana.EFI_X86_64))}, "ipxe.efi", "10.0.10.5", "10.0.10.6"},
		// Option 60 does not match: the architecture alone is not enough.
		{"other vendor", []dhcpv4.Modifier{dhcpv4.WithOption(dhcpv4.OptClassIdentifier("MSFT 5.0")),
			dhcpv4.WithOption(dhcpv4.OptClientArch(iana.INTEL_X86PC))}, "", "10.0.10.2", "10.0.10.9"},
		// iPXE sends option 77 as a plain string; first match wins over BIOS.
		{"iPXE", []dhcpv4.Modifier{vendor, dhcpv4.WithOption(dhcpv4.OptClientArch(iana.INTEL_X86PC)),
			dhcpv4.WithOption(dhcpv4.OptUserClass("iPXE"))}, "http://10.0.10.5/boot.ipxe", "10.0.10.2", "10.0.10.9"},
		// RFC 3004 encoded user class.
		{"iPXE RFC 3004", []dhcpv4.Modifier{dhcpv4.WithOption(dhcpv4.OptRFC3004UserClass([]string{"other", "iPXE"}))},
			"http://10.0.10.5/boot.ipxe", "10.0.10.2", "10.0.10.9"},
	}
	for i, c := range cases {
		_, ack := dora(t, e, mac(100+i), 10, c.mods...)
		if ack == nil {
			t.Fatalf("%s: no ACK", c.name)
		}
		m := ack.Msg
		if m.BootFileName != c.file || m.ServerIPAddr.String() != c.siaddr {
			t.Errorf("%s: file %q siaddr %s", c.name, m.BootFileName, m.ServerIPAddr)
		}
		if got := net4(m.Options.Get(dhcpv4.GenericOptionCode(150))); got != c.option150 {
			t.Errorf("%s: option 150 = %s", c.name, got)
		}
		if got := string(m.Options.Get(dhcpv4.GenericOptionCode(252))); got != "http://wpad/wpad.dat" {
			t.Errorf("%s: scope option 252 lost: %q", c.name, got)
		}
	}
}

func net4(b []byte) string {
	if len(b) != 4 {
		return ""
	}
	return netip.AddrFrom4([4]byte(b)).String()
}

// A reservation's own settings win over its class and the scope; options
// 66/67 follow the boot settings when the client asks for them.
func TestReservationOptionsOverride(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	scopes[id].Options = []dhcpconf.Option{{Code: 150, Type: "ip", Value: "10.0.10.9"}}
	scopes[id].Classes = pxeClasses()
	res := &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(7).String(), IP: "10.0.10.20",
		Boot: dhcpconf.Boot{BootFile: "special.efi", Options: []dhcpconf.Option{{Code: 150, Type: "ip", Value: "10.0.10.7"}}}}
	setConfig(e, scopes, res)
	prl := dhcpv4.WithRequestedOptions(dhcpv4.OptionTFTPServerName, dhcpv4.OptionBootfileName)
	ip, ack := dora(t, e, mac(7), 10, dhcpv4.WithOption(dhcpv4.OptClassIdentifier("PXEClient")),
		dhcpv4.WithOption(dhcpv4.OptClientArch(iana.EFI_X86_64)), prl)
	if ip.String() != "10.0.10.20" || ack == nil {
		t.Fatalf("got %v", ip)
	}
	m := ack.Msg
	if m.BootFileName != "special.efi" || m.ServerIPAddr.String() != "10.0.10.5" {
		t.Fatalf("file %q siaddr %s", m.BootFileName, m.ServerIPAddr)
	}
	if got := net4(m.Options.Get(dhcpv4.GenericOptionCode(150))); got != "10.0.10.7" {
		t.Errorf("option 150 = %s", got)
	}
	if m.BootFileNameOption() != "special.efi" || string(m.Options.Get(dhcpv4.OptionTFTPServerName)) != "10.0.10.5" {
		t.Errorf("options 66/67 = %q %q", m.Options.Get(dhcpv4.OptionTFTPServerName), m.BootFileNameOption())
	}
}

func TestKnownClientsOnly(t *testing.T) {
	e, _, _ := newEngine(t)
	var events []Event
	e.OnEvent = func(ev Event) { events = append(events, ev) }
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	scopes[id].KnownOnly = true
	res := &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(7).String(), IP: "10.0.10.20"}
	setConfig(e, scopes, res)
	if ip, r := dora(t, e, mac(1), 10); ip.IsValid() || r != nil {
		t.Fatalf("unknown client got %v", ip)
	}
	// INIT-REBOOT of an unknown client: ignored, not refused.
	if r := e.Handle(context.Background(), Packet{Msg: request(mac(2), netip.MustParseAddr("10.0.10.120"), netip.Addr{}), IfIndex: 10}); r != nil {
		t.Fatalf("unknown client answered: %v", r.Msg.MessageType())
	}
	if len(events) != 2 || events[0].Kind != "ignored" || events[0].Detail != unknownClient || events[0].ScopeID != id {
		t.Fatalf("events = %+v", events)
	}
	if ip, _ := dora(t, e, mac(7), 10); ip.String() != "10.0.10.20" {
		t.Fatalf("known client got %v", ip)
	}
	// Other scopes are not affected.
	if ip, _ := dora(t, e, mac(1), 20); !ip.IsValid() {
		t.Fatal("other scope refused an unknown client")
	}
}

func TestNextFreeIP(t *testing.T) {
	e, _, _ := newEngine(t)
	scopes := scopesOf(e)
	id := firstScope(e, "eth0.10")
	sc := scopes[id]
	// 10.0.10.0/24, range .100-.149, gateway .1, DNS .2 (also eth0.10).
	sc.NTPServers = []string{"10.0.10.3"}
	res := &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(7).String(), IP: "10.0.10.4"}
	setConfig(e, scopes, res)
	e.SetHostAddresses([]netip.Addr{netip.MustParseAddr("10.0.10.5")})
	if ip, inRange, ok := e.NextFreeIP(id); !ok || inRange || ip.String() != "10.0.10.6" {
		t.Fatalf("got %v %v %v", ip, inRange, ok)
	}
	// Leased addresses are skipped too.
	sc.RangeStart, sc.RangeEnd = "10.0.10.6", "10.0.10.6"
	setConfig(e, scopes, res)
	if ip, _ := dora(t, e, mac(1), 10); ip.String() != "10.0.10.6" {
		t.Fatalf("lease: %v", ip)
	}
	if ip, _, _ := e.NextFreeIP(id); ip.String() != "10.0.10.7" {
		t.Fatalf("after lease: %v", ip)
	}
	// Nothing left outside the range: inside it, never an excluded address.
	sc.Network, sc.RangeStart, sc.RangeEnd = "10.0.10.0/29", "10.0.10.6", "10.0.10.6"
	setConfig(e, scopes, res)
	if _, _, ok := e.NextFreeIP(id); ok {
		t.Fatal("full network gave an address")
	}
	sc.Network, sc.RangeStart, sc.RangeEnd = "10.0.10.0/28", "10.0.10.6", "10.0.10.14"
	sc.Exclusions = []dhcpconf.Range{{Start: "10.0.10.7", End: "10.0.10.13"}}
	setConfig(e, scopes, res)
	if ip, inRange, ok := e.NextFreeIP(id); !ok || !inRange || ip.String() != "10.0.10.14" {
		t.Fatalf("in range: %v %v %v", ip, inRange, ok)
	}
	if _, _, ok := e.NextFreeIP("nope"); ok {
		t.Fatal("unknown scope")
	}
}
