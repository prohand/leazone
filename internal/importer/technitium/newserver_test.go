package technitium

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/netif"
)

func lines(rep *Report) string {
	var out []string
	for _, i := range rep.Items {
		out = append(out, i.Action+" "+i.Kind+" "+i.Name+" : "+i.Detail)
	}
	return strings.Join(out, "\n")
}

// "Use this DNS server": Technitium lists its own address, which must not be
// left to the clients without a word.
func TestScopeUsingTheOldServerAsDNS(t *testing.T) {
	api := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/dhcp/scopes/list":
			w.Write([]byte(`{"status":"ok","response":{"scopes":[{"name":"lan","enabled":true}]}}`))
		case "/api/dhcp/scopes/get":
			w.Write([]byte(`{"status":"ok","response":{"name":"lan","startingAddress":"192.168.5.100","endingAddress":"192.168.5.200",
				"subnetMask":"255.255.255.0","leaseTimeDays":1,"routerAddress":"192.168.5.1","useThisDnsServer":true,"dnsServers":["192.168.5.2"]}}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	}
	for _, c := range []struct {
		name, host, note string
		dns              []string
	}{
		{"direct", "192.168.5.3/24", "DNS donné aux clients : 192.168.5.3", []string{"192.168.5.3"}},
		{"relay", "10.0.0.3/24", "aucun DNS n'est donné aux clients", []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			im, url := newImporter(t, api)
			im.Ifaces = func() []netif.Interface {
				return []netif.Interface{{Name: "eth0", Addresses: []netif.Address{{Prefix: netip.MustParsePrefix(c.host)}}}}
			}
			for _, dry := range []*bool{yes(), no()} {
				rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: dry, Zones: no(), Forwarders: no()})
				if err != nil {
					t.Fatal(err)
				}
				if got := lines(rep); !strings.Contains(got, c.note) || !strings.HasPrefix(got, "create") {
					t.Fatalf("dry=%v: %s", *dry, got)
				}
			}
			var l []*dhcpconf.Scope
			l, err := im.DHCP.Scopes(context.Background())
			if err != nil || len(l) != 1 || !slices.Equal(l[0].DNSServers, c.dns) {
				t.Fatalf("DNS of the scope: %v %v", l[0].DNSServers, err)
			}
		})
	}
}

// A FWD record sends the queries of its own name, not those of the whole
// zone, and the other records of the zone are not lost without a word.
func TestForwarderZoneSubdomain(t *testing.T) {
	im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"corp.example","type":"Forwarder"}]}}`))
		case "/api/zones/records/get":
			w.Write([]byte(`{"status":"ok","response":{"records":[
				{"name":"corp.example","type":"SOA","rData":{}},
				{"name":"corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.1"}},
				{"name":"Paris.corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.2"}},
				{"name":"lyon.corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.3"}},
				{"name":"nas.corp.example","type":"A","rData":{"ipAddress":"10.0.0.5"}},
				{"name":"off.corp.example","type":"A","disabled":true,"rData":{"ipAddress":"10.0.0.6"}}]}}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	ctx := context.Background()
	if _, err := im.DNS.CreateForwarder(ctx, dnsconf.ForwarderInput{Domain: "lyon.corp.example", Protocol: "udp", Address: "192.0.2.9"}); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []*bool{yes(), no()} {
		rep, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: dry, DHCP: no()})
		if err != nil {
			t.Fatal(err)
		}
		got := lines(rep)
		if !strings.Contains(got, "skip forwarder corp.example : autres enregistrements de cette zone non importés (1)") || !strings.Contains(got, "nas.corp.example A") ||
			strings.Contains(got, "off.") || !strings.Contains(got, "skip forwarder lyon.corp.example") || rep.Created != 2 {
			t.Fatalf("dry=%v:\n%s", *dry, got)
		}
	}
	list, err := im.DNS.Forwarders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range list {
		got[f.Address] = f.Domain
	}
	if len(got) != 3 || got["192.0.2.1"] != "corp.example" || got["192.0.2.2"] != "paris.corp.example" {
		t.Fatalf("forwarders: %v", got)
	}
}

// A FWD record on "*.x" is for x: Leazone forwards a domain with all the names
// under it. Not when x has a server of its own, which would share its queries.
func TestForwarderZoneWildcard(t *testing.T) {
	im, url := newImporter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"corp.example","type":"Forwarder"}]}}`))
		case "/api/zones/records/get":
			w.Write([]byte(`{"status":"ok","response":{"records":[
				{"name":"*.corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.1"}},
				{"name":"corp.example","type":"FWD","disabled":true,"rData":{"protocol":"Udp","forwarder":"192.0.2.4"}},
				{"name":"*.paris.corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.2"}},
				{"name":"paris.corp.example","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.3"}}]}}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	})
	ctx := context.Background()
	for _, dry := range []*bool{yes(), no()} {
		rep, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: dry, DHCP: no()})
		if err != nil {
			t.Fatal(err)
		}
		if got := lines(rep); rep.Created != 3 || rep.Errors != 0 ||
			!strings.Contains(got, "skip forwarder *.paris.corp.example : le domaine paris.corp.example a déjà son propre redirecteur") {
			t.Fatalf("dry=%v:\n%s", *dry, got)
		}
	}
	list, err := im.DNS.Forwarders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range list {
		if f.Enabled {
			got[f.Address] = f.Domain
		}
	}
	if len(got) != 2 || got["192.0.2.1"] != "corp.example" || got["192.0.2.3"] != "paris.corp.example" {
		t.Fatalf("forwarders: %v", got)
	}
}

// The preview and the import give the same numbers, and name each record left
// out with the reason.
func TestRefusedRecordsNamed(t *testing.T) {
	export := "$ORIGIN example.org.\n@ 3600 IN SOA ns1 admin 1 900 300 604800 900\n@ 3600 IN NS ns1\n@ 3600 IN MX 0 .\nns1 3600 IN A 10.0.0.1\n" +
		"e 3600 IN TXT \"\"\n1/25 3600 IN PTR a.example.\nx 3600 IN SSHFP 1 1 00112233445566778899aabbccddeeff00112233\n"
	im, url := newImporter(t, fakeAPI(export, nil))
	for _, dry := range []*bool{yes(), no()} {
		rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: dry, Forwarders: no(), DHCP: no()})
		if err != nil {
			t.Fatal(err)
		}
		got := lines(rep)
		for _, want := range []string{"create zone example.org : 4 enregistrements", ", 1 non pris en charge (types SSHFP)",
			"error zone 1/25.example.org. PTR : "} {
			if !strings.Contains(got, want) {
				t.Errorf("dry=%v: no %q in\n%s", *dry, want, got)
			}
		}
		if len(rep.Items) != 2 {
			t.Errorf("dry=%v:\n%s", *dry, got)
		}
	}
	z, err := im.DNS.ZoneByName(context.Background(), "example.org")
	if err != nil || z.RecordCount != 4 {
		t.Fatalf("zone: %+v %v", z, err)
	}
}

func TestForwarderTargets(t *testing.T) {
	for in, want := range map[string]struct {
		ip, name string
		port     int
	}{
		"192.0.2.1":                      {"192.0.2.1", "", 0},
		"192.0.2.1:8853":                 {"192.0.2.1", "", 8853},
		"[2001:db8::1]:853":              {"2001:db8::1", "", 853},
		"dns.example (192.0.2.1)":        {"192.0.2.1", "dns.example", 0},
		"dns.example (192.0.2.1:853)":    {"192.0.2.1", "dns.example", 853},
		"dns.example:8853 (192.0.2.1)":   {"192.0.2.1", "dns.example", 8853},
		"dns.example (2001:db8::1)":      {"2001:db8::1", "dns.example", 0},
		"dns.example ([2001:db8::1]:99)": {"2001:db8::1", "dns.example", 99},
	} {
		got, err := fwdTarget("Tls", in)
		if err != nil || got.Address != want.ip || got.TLSServerName != want.name || got.Port != want.port {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
}
