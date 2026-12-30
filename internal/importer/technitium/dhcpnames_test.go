package technitium

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
)

// leaseAPI is a Technitium with a scope and the zones its DHCP server writes to.
func leaseAPI(scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/api/settings/get":
			w.Write([]byte(`{"status":"ok","response":{"version":"15.0"}}`))
		case "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"maison.lan","type":"Primary"},{"name":"5.168.192.in-addr.arpa","type":"Primary"}]}}`))
		case "/api/zones/export":
			if r.PostForm.Get("zone") == "maison.lan" {
				w.Write([]byte("$ORIGIN maison.lan.\n$TTL 900\nnas IN A 192.168.5.2\nlaptop IN A 192.168.5.120\n"))
			} else {
				w.Write([]byte("$ORIGIN 5.168.192.in-addr.arpa.\n$TTL 900\n120 IN PTR laptop.maison.lan.\n"))
			}
		case "/api/zones/records/get":
			if r.PostForm.Get("zone") == "maison.lan" {
				w.Write([]byte(`{"status":"ok","response":{"records":[
					{"name":"nas.maison.lan","type":"A","disabled":false,"comments":"","rData":{"ipAddress":"192.168.5.2"}},
					{"name":"laptop.maison.lan","type":"A","disabled":false,"comments":"Via 'lan' DHCP scope","rData":{"ipAddress":"192.168.5.120"}}]}}`))
			} else {
				w.Write([]byte(`{"status":"ok","response":{"records":[
					{"name":"120.5.168.192.in-addr.arpa","type":"PTR","disabled":false,"comments":"Via 'lan' DHCP scope","rData":{"ptrName":"laptop.maison.lan"}}]}}`))
			}
		case "/api/dhcp/scopes/list":
			w.Write([]byte(`{"status":"ok","response":{"scopes":[{"name":"lan","enabled":true}]}}`))
		case "/api/dhcp/scopes/get":
			w.Write([]byte(`{"status":"ok","response":` + scope + `}`))
		default:
			w.Write([]byte(`{"status":"ok","response":{}}`))
		}
	}
}

const lanScope = `{"name":"lan","startingAddress":"192.168.5.100","endingAddress":"192.168.5.200","subnetMask":"255.255.255.0",
	"leaseTimeDays":1,"routerAddress":"192.168.5.101","domainName":"maison.lan","dnsUpdates":true,
	"dnsServers":["192.168.5.150","192.168.5.151","192.168.5.152","9.9.9.9"],"winsServers":["192.168.5.153"],"ntpServers":["192.168.5.150"],
	"exclusions":[{"startingAddress":"192.168.5.151","endingAddress":"192.168.5.151"}],
	"ntpServerDomainNames":["pool.example"],"capwapAcIpAddresses":["192.168.5.9"],"blockLocallyAdministeredMacAddresses":true,
	"reservedLeases":[{"hardwareAddress":"00-11-22-33-44-55","address":"192.168.5.152"}]}`

func recordNames(t *testing.T, im *Importer, zone string) (names []string) {
	t.Helper()
	z, err := im.DNS.ZoneByName(context.Background(), zone)
	if err != nil {
		t.Fatalf("%s: %v", zone, err)
	}
	recs, err := im.DNS.Records(context.Background(), z.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		names = append(names, r.Name)
	}
	return names
}

// The names of the leases are not frozen as records made by hand, whether the
// scope comes in the same import or came before.
func TestLeaseNamesLeftOut(t *testing.T) {
	ctx := context.Background()
	for name, runs := range map[string][]Options{
		"together":    {{}},
		"scope first": {{Zones: no()}, {DHCP: no()}},
	} {
		t.Run(name, func(t *testing.T) {
			im, url := newImporter(t, leaseAPI(lanScope))
			var out string
			for _, o := range runs {
				o.URL, o.Token, o.DryRun = url, "t", no()
				rep, err := im.Run(ctx, o)
				if err != nil {
					t.Fatal(err)
				}
				out += lines(rep)
			}
			if got := recordNames(t, im, "maison.lan"); !slices.Equal(got, []string{"nas"}) {
				t.Errorf("records %v\n%s", got, out)
			}
			if got := recordNames(t, im, "5.168.192.in-addr.arpa"); len(got) != 0 {
				t.Errorf("reverse records %v", got)
			}
			if !strings.Contains(out, "1 noms de baux DHCP non importés") {
				t.Errorf("not said in the report:\n%s", out)
			}
		})
	}
	// The leases stay in Technitium: their names are needed.
	im, url := newImporter(t, leaseAPI(lanScope))
	if _, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no(), DHCP: no()}); err != nil {
		t.Fatal(err)
	}
	if got := recordNames(t, im, "maison.lan"); len(got) != 2 {
		t.Errorf("zones only: records %v", got)
	}
}

// A zone with records made by hand is never touched, even created with a scope.
func TestZoneOfScopeWithRecordsKept(t *testing.T) {
	ctx := context.Background()
	im, url := newImporter(t, leaseAPI(lanScope))
	z, err := im.DNS.EnsureZone(ctx, "maison.lan")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := im.DNS.CreateRecord(ctx, z.ID, dnsconf.RecordInput{Name: "mine", Type: "A", Data: dnsconf.RecordData{IP: "192.168.5.3"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := im.Run(ctx, Options{URL: url, Token: "t", DryRun: no()}); err != nil {
		t.Fatal(err)
	}
	if got := recordNames(t, im, "maison.lan"); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("records %v", got)
	}
}

// A scope imported alone gets its zones, like one created by hand.
func TestScopeZonesCreated(t *testing.T) {
	im, url := newImporter(t, leaseAPI(lanScope))
	if _, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: no(), Zones: no(), Forwarders: no()}); err != nil {
		t.Fatal(err)
	}
	recordNames(t, im, "maison.lan")
	recordNames(t, im, "5.168.192.in-addr.arpa")
}

// The addresses that Technitium never leases stay out of the range, and the
// settings Leazone does not have are named.
func TestScopeServersProtected(t *testing.T) {
	im, url := newImporter(t, leaseAPI(lanScope))
	rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: no(), Zones: no(), Forwarders: no()})
	if err != nil {
		t.Fatal(err)
	}
	scopes, _ := im.DHCP.Scopes(context.Background())
	if len(scopes) != 1 {
		t.Fatalf("scope not imported:\n%s", lines(rep))
	}
	var got []string
	for _, e := range scopes[0].Exclusions {
		got = append(got, e.Start+"-"+e.End)
	}
	slices.Sort(got)
	want := []string{"192.168.5.101-192.168.5.101", "192.168.5.150-192.168.5.150", "192.168.5.151-192.168.5.151", "192.168.5.153-192.168.5.153"}
	if !slices.Equal(got, want) {
		t.Errorf("exclusions %v", got)
	}
	for _, o := range []dhcpconf.Option{{Code: 44, Type: "ips", Value: "192.168.5.153"}, {Code: 138, Type: "ips", Value: "192.168.5.9"}} {
		if !slices.Contains(scopes[0].Options, o) {
			t.Errorf("no option %d: %v", o.Code, scopes[0].Options)
		}
	}
	for _, s := range []string{"pool.example", "adresses MAC aléatoires", "192.168.5.101 192.168.5.150 192.168.5.153"} {
		if !strings.Contains(lines(rep), s) {
			t.Errorf("%q not in the report:\n%s", s, lines(rep))
		}
	}
}

// The names of a scope that Leazone refuses stay: nothing else would give them.
func TestLeaseNamesOfRefusedScopeKept(t *testing.T) {
	bad := strings.Replace(lanScope, `"endingAddress":"192.168.5.200"`, `"endingAddress":"192.168.6.200"`, 1)
	im, url := newImporter(t, leaseAPI(bad))
	yes := true
	preview, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: &yes})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: no(), Approved: preview.Approved})
	if err != nil {
		t.Fatal(err)
	}
	if got := recordNames(t, im, "maison.lan"); !slices.Contains(got, "laptop") {
		t.Errorf("records %v\n%s", got, lines(rep))
	}
	if got := recordNames(t, im, "5.168.192.in-addr.arpa"); len(got) != 1 {
		t.Errorf("reverse records %v", got)
	}
}

// A wider reverse zone of Technitium takes the names of the scope: a zone of
// the scope next to it would hide its records.
func TestScopeUsesImportedReverseZone(t *testing.T) {
	api := leaseAPI(lanScope)
	im, url := newImporter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.URL.Path == "/api/zones/list":
			w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"168.192.in-addr.arpa","type":"Primary"}]}}`))
		case r.URL.Path == "/api/zones/export":
			w.Write([]byte("$ORIGIN 168.192.in-addr.arpa.\n$TTL 900\n2.5 IN PTR nas.maison.lan.\n"))
		case r.URL.Path == "/api/zones/records/get":
			w.Write([]byte(`{"status":"ok","response":{"records":[]}}`))
		default:
			api(w, r)
		}
	}))
	if _, err := im.Run(context.Background(), Options{URL: url, Token: "t", DryRun: no()}); err != nil {
		t.Fatal(err)
	}
	if got := recordNames(t, im, "168.192.in-addr.arpa"); len(got) != 1 {
		t.Errorf("records %v", got)
	}
	if _, err := im.DNS.ZoneByName(context.Background(), "5.168.192.in-addr.arpa"); err == nil {
		t.Error("a narrower zone was created")
	}
}
