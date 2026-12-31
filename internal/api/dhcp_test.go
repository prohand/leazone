package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/querylog"
)

func addVLANIface(h *harness) {
	h.ifaces.list = append(h.ifaces.list, netif.Interface{Index: 20, Name: "eth0.20", Type: netif.TypeVLAN, VLANID: 20,
		Parent: "eth0", Up: true, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("10.20.0.2/24")}}})
	for _, fn := range h.ifaces.subs {
		fn(h.ifaces.list)
	}
}

// lease runs DISCOVER/REQUEST against the engine as if received on ifindex 20.
func lease(t *testing.T, h *harness, mac net.HardwareAddr, host string) netip.Addr {
	t.Helper()
	ctx := context.Background()
	d, _ := dhcpv4.NewDiscovery(mac, dhcpv4.WithOption(dhcpv4.OptHostName(host)))
	off := h.dhcp.Engine.Handle(ctx, dhcpsrv.Packet{Msg: d, IfIndex: 20})
	if off == nil {
		t.Fatal("no offer")
	}
	req, _ := dhcpv4.NewRequestFromOffer(off.Msg, dhcpv4.WithOption(dhcpv4.OptHostName(host)))
	ack := h.dhcp.Engine.Handle(ctx, dhcpsrv.Packet{Msg: req, IfIndex: 20})
	if ack == nil || ack.Msg.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("no ack: %v", ack)
	}
	a, _ := netip.AddrFromSlice(ack.Msg.YourIPAddr.To4())
	return a
}

func waitLookup(t *testing.T, c *testClient, name, typ, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lr struct {
		Rcode   string
		Answers []string
	}
	for time.Now().Before(deadline) {
		c.do("POST", "/api/v1/dns/lookup", map[string]string{"name": name, "type": typ}, &lr)
		joined := strings.Join(lr.Answers, " ")
		if (want == "" && lr.Rcode == "NXDOMAIN") || (want != "" && strings.Contains(joined, want)) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("lookup %s %s: want %q, got %+v", name, typ, want, lr)
}

func TestDHCPScopeLeaseDDNSAndVLANView(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)

	var sc struct {
		ID           string
		Mode         string
		ReverseZones []string
	}
	in := map[string]any{"name": "20 - Invités", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "gateway": "10.20.0.1", "dnsServers": []string{"10.20.0.2"}, "interface": "eth0.20",
		"ddnsDomain": "invites.lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 || sc.Mode != "direct" || sc.ReverseZones[0] != "0.20.10.in-addr.arpa" {
		t.Fatalf("create scope: %d %+v", s, sc)
	}
	// The reverse zone and the DDNS zone were created.
	var zones struct{ Items []struct{ Name string } }
	c.do("GET", "/api/v1/dns/zones", nil, &zones)
	names := ""
	for _, z := range zones.Items {
		names += z.Name + " "
	}
	if !strings.Contains(names, "invites.lan") || !strings.Contains(names, "0.20.10.in-addr.arpa") {
		t.Fatalf("auto zones: %s", names)
	}
	// DHCP must be enabled on the interface before anything is served.
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("enable DHCP: %d", s)
	}
	ip := lease(t, h, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "Tablette")
	if !netip.MustParsePrefix("10.20.0.0/24").Contains(ip) {
		t.Fatalf("lease ip %v", ip)
	}
	var leases struct {
		Items []struct {
			IP, State, MAC string
			DNSName        *string
			VLANID         *int
		}
	}
	c.do("GET", "/api/v1/dhcp/leases?vlan=20", nil, &leases)
	if len(leases.Items) != 1 || leases.Items[0].State != "bound" || leases.Items[0].DNSName == nil || *leases.Items[0].DNSName != "tablette.invites.lan." {
		t.Fatalf("leases: %+v", leases)
	}
	waitLookup(t, c, "tablette.invites.lan", "A", ip.String())
	waitLookup(t, c, ip.String()[len("10.20.0."):]+".0.20.10.in-addr.arpa", "PTR", "tablette.invites.lan.")

	// VLAN view.
	var vl struct {
		Items []struct {
			VLANID     int
			Name       string
			Interfaces []struct{ Name string }
			Scopes     []struct {
				ActiveLeases int
				Size         int
				Mode         string
			}
		}
	}
	c.do("GET", "/api/v1/vlans", nil, &vl)
	if len(vl.Items) != 1 || vl.Items[0].VLANID != 20 || vl.Items[0].Name != "Invités" || len(vl.Items[0].Interfaces) != 1 ||
		vl.Items[0].Scopes[0].ActiveLeases != 1 || vl.Items[0].Scopes[0].Size != 100 {
		t.Fatalf("vlans: %+v", vl)
	}

	// Operators manage leases and reservations, read-only users do not.
	h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password")
	op := h.client()
	op.login("op", "operator password")
	var res struct{ ID, IP string }
	if s := op.do("POST", "/api/v1/dhcp/leases/"+sc.ID+"/"+ip.String()+"/reserve", nil, &res); s != 201 || res.IP != ip.String() {
		t.Fatalf("lease -> reservation: %d %+v", s, res)
	}
	op.expect("POST", "/api/v1/dhcp/scopes", in, 403, TForbidden)
	if s := op.do("DELETE", "/api/v1/dhcp/leases/"+sc.ID+"/"+ip.String(), nil, nil); s != 204 {
		t.Fatalf("release: %d", s)
	}
	// Releasing removes the DNS name.
	waitLookup(t, c, "tablette.invites.lan", "A", "")

	// An IPv6 address is not a lease: 404, and the DHCP engine keeps working.
	if s := op.do("DELETE", "/api/v1/dhcp/leases/"+sc.ID+"/::1", nil, nil); s != 404 {
		t.Fatalf("release of an IPv6 address: %d", s)
	}
	// A client moving to its new reservation: releasing its old lease keeps
	// the DNS records of the new one.
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	old := lease(t, h, hw, "Phone")
	if s := op.do("POST", "/api/v1/dhcp/reservations", map[string]any{"scopeId": sc.ID, "mac": hw.String(), "ip": "10.20.0.50"}, nil); s != 201 {
		t.Fatalf("reservation: %d", s)
	}
	if nw := lease(t, h, hw, "Phone"); nw.String() != "10.20.0.50" {
		t.Fatalf("moved lease: %v", nw)
	}
	if s := op.do("DELETE", "/api/v1/dhcp/leases/"+sc.ID+"/"+old.String(), nil, nil); s != 204 {
		t.Fatalf("release of the old lease: %d", s)
	}
	var zl struct{ Items []struct{ ID, Name string } }
	c.do("GET", "/api/v1/dns/zones", nil, &zl)
	var recs struct {
		Items []struct {
			Name, Type, Source string
			Data               struct{ IP string }
		}
	}
	for _, z := range zl.Items {
		if z.Name == "invites.lan" {
			c.do("GET", "/api/v1/dns/zones/"+z.ID+"/records", nil, &recs)
		}
	}
	found := false
	for _, r := range recs.Items {
		found = found || (r.Name == "phone" && r.Type == "A" && r.Data.IP == "10.20.0.50")
	}
	if !found {
		t.Fatalf("DNS record of the new lease removed: %+v", recs)
	}
}

// fakeTechnitium serves the subset of the Technitium API used by the import.
func fakeTechnitium(t *testing.T) *httptest.Server {
	ok := func(w http.ResponseWriter, resp any) {
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "response": resp})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/settings/get", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			json.NewEncoder(w).Encode(map[string]any{"status": "invalid-token"})
			return
		}
		ok(w, map[string]any{"version": "13.6", "forwarders": []string{"dns.quad9.net (9.9.9.9:853)"}, "forwarderProtocol": "Tls"})
	})
	mux.HandleFunc("/api/zones/list", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{"zones": []map[string]any{
			{"name": "maison.lan", "type": "Primary", "internal": false},
			{"name": "corp.local", "type": "Forwarder", "internal": false},
			{"name": "localhost", "type": "Primary", "internal": true},
			{"name": "example.org", "type": "Secondary", "internal": false},
		}})
	})
	mux.HandleFunc("/api/zones/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("$ORIGIN maison.lan.\n@ 3600 IN SOA ns.maison.lan. hostmaster.maison.lan. 1 3600 600 604800 300\n" +
			"nas 3600 IN A 192.168.1.10\nwww 3600 IN CNAME nas\n@ 3600 IN MX 10 nas\n" +
			"app 3600 IN APP \"Split Horizon\" \"x\" \"y\"\n")) // a Technitium-only type
	})
	mux.HandleFunc("/api/zones/records/get", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{"records": []map[string]any{
			{"name": "corp.local", "type": "FWD", "ttl": 3600, "rData": map[string]any{"protocol": "Udp", "forwarder": "10.0.0.53"}},
		}})
	})
	mux.HandleFunc("/api/dhcp/scopes/list", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{"scopes": []map[string]any{{"name": "Bureau", "enabled": true}}})
	})
	mux.HandleFunc("/api/dhcp/scopes/get", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{"name": "Bureau", "startingAddress": "10.20.0.50", "endingAddress": "10.20.0.90",
			"subnetMask": "255.255.255.0", "leaseTimeDays": 1, "leaseTimeHours": 0, "leaseTimeMinutes": 0,
			"domainName": "bureau.lan", "dnsUpdates": true, "routerAddress": "10.20.0.1", "dnsServers": []string{"10.20.0.2"},
			"genericOptions": []map[string]any{{"code": 66, "value": "74:66:74:70"}},
			"exclusions":     []map[string]any{{"startingAddress": "10.20.0.60", "endingAddress": "10.20.0.62"}},
			"reservedLeases": []map[string]any{{"hostName": "imprimante", "hardwareAddress": "00-11-22-33-44-55", "address": "10.20.0.10", "comments": "RDC"}}})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func TestTechnitiumImport(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	tech := fakeTechnitium(t)
	h.srv.importClient = tech.Client()
	c := adminClient(t, h)

	var rep struct {
		DryRun                   bool
		Source                   string
		Created, Skipped, Errors int
		Items                    []struct{ Kind, Name, Action, Detail string }
	}
	body := map[string]any{"url": tech.URL, "token": "tok", "dryRun": true}
	if s := c.do("POST", "/api/v1/import/technitium", body, &rep); s != 200 || !rep.DryRun || rep.Source != "Technitium DNS Server 13.6" {
		t.Fatalf("preview: %d %+v", s, rep)
	}
	// Preview writes nothing.
	var zones struct{ Items []struct{ Name string } }
	c.do("GET", "/api/v1/dns/zones", nil, &zones)
	if len(zones.Items) != 0 {
		t.Fatalf("dry run created zones: %+v", zones)
	}
	body["dryRun"] = false
	c.do("POST", "/api/v1/import/technitium", body, &rep)
	got := map[string]string{}
	for _, it := range rep.Items {
		got[it.Kind+" "+it.Name] = it.Action
	}
	want := map[string]string{
		"zone maison.lan": "create", "zone example.org": "skip", "forwarder corp.local → 10.0.0.53": "create",
		"forwarder global → dns.quad9.net (9.9.9.9:853)": "create", "scope Bureau": "create", "reservation 10.20.0.10": "create",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q (report %+v)", k, got[k], v, rep.Items)
		}
	}
	// Imported data is live.
	waitLookup(t, c, "nas.maison.lan", "A", "192.168.1.10")
	var fw struct {
		Items []struct{ Domain, Protocol, Address, TLSServerName string }
	}
	c.do("GET", "/api/v1/dns/forwarders", nil, &fw)
	if len(fw.Items) != 2 || fw.Items[0].Protocol != "dot" || fw.Items[0].TLSServerName != "dns.quad9.net" || fw.Items[1].Domain != "corp.local" {
		t.Fatalf("forwarders: %+v", fw)
	}
	var scopes struct {
		Items []struct {
			Name, Mode string
			Interface  *string
			VLANID     *int
			LeaseTime  int
			Options    []struct{ Code int }
		}
	}
	c.do("GET", "/api/v1/dhcp/scopes", nil, &scopes)
	sc := scopes.Items[0]
	if sc.Mode != "direct" || *sc.Interface != "eth0.20" || *sc.VLANID != 20 || sc.LeaseTime != 86400 || sc.Options[0].Code != 66 {
		t.Fatalf("scope: %+v", sc)
	}
	// Running it again skips everything.
	c.do("POST", "/api/v1/import/technitium", body, &rep)
	if rep.Created != 0 {
		t.Fatalf("second import created %d objects: %+v", rep.Created, rep.Items)
	}
	// A wrong token gives a clear error.
	body["token"] = "bad"
	var p problemResp
	if s := c.do("POST", "/api/v1/import/technitium", body, &p); s != 502 || p.Type != TUpstream {
		t.Fatalf("bad token: %d %+v", s, p)
	}
}

// Reservation import (all or nothing, leases.write) and next free address.
func TestReservationImportAndNextFreeIP(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	var sc struct{ ID string }
	in := map[string]any{"name": "LAN", "network": "10.20.0.0/24", "rangeStart": "10.20.0.100", "rangeEnd": "10.20.0.199",
		"gateway": "10.20.0.1", "interface": "eth0.20", "ddnsDomain": "lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 {
		t.Fatalf("create scope: %d", s)
	}
	var next struct {
		IP      *string
		InRange bool
	}
	// .1 gateway, .2 this server (eth0.20).
	if s := c.do("GET", "/api/v1/dhcp/scopes/"+sc.ID+"/next-free-ip", nil, &next); s != 200 || next.IP == nil || *next.IP != "10.20.0.3" {
		t.Fatalf("next free ip: %d %+v", s, next)
	}
	c.expect("GET", "/api/v1/dhcp/scopes/nope/next-free-ip", nil, 404, TNotFound)

	h.auth.CreateUser(context.Background(), "ro", auth.RoleReadonly, "readonly password")
	ro := h.client()
	ro.login("ro", "readonly password")
	csv := "mac;ip;hostname\n02:00:00:00:00:01;10.20.0.3;nas\n02:00:00:00:00:02;10.20.0.4;\n"
	ro.expect("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": csv, "scopeId": sc.ID, "dryRun": true}, 403, TForbidden)

	h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password")
	op := h.client()
	op.login("op", "operator password")
	var res struct {
		Applied bool
		Created int
		Errors  int
		Lines   []struct {
			Line   int
			Action string
			Error  string
		}
	}
	if s := op.do("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": csv + "zz;10.20.0.5;\n", "scopeId": sc.ID}, &res); s != 200 ||
		res.Applied || res.Errors != 1 || res.Lines[2].Line != 4 || res.Lines[2].Action != "error" {
		t.Fatalf("import with an error: %d %+v", s, res)
	}
	if s := op.do("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": csv, "scopeId": sc.ID}, &res); s != 200 ||
		!res.Applied || res.Created != 2 {
		t.Fatalf("import: %d %+v", s, res)
	}
	if s := c.do("GET", "/api/v1/dhcp/scopes/"+sc.ID+"/next-free-ip", nil, &next); s != 200 || *next.IP != "10.20.0.5" {
		t.Fatalf("next free ip after import: %+v", next)
	}
	op.expect("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": "", "scopeId": sc.ID}, 422, TValidation)

	// The virtual IP and the addresses of the nodes, as when one is typed in.
	h.dhcp.Engine.SetHostAddresses([]netip.Addr{netip.MustParseAddr("10.20.0.10")})
	for _, ip := range []string{"10.20.0.10", "10.20.0.2"} {
		c.expect("POST", "/api/v1/dhcp/reservations", map[string]any{"scopeId": sc.ID, "mac": "02:00:00:00:00:03", "ip": ip}, 422, TValidation)
		for _, dry := range []bool{true, false} {
			if s := op.do("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": csv + "02:00:00:00:00:03;" + ip + ";\n",
				"scopeId": sc.ID, "dryRun": dry}, &res); s != 200 || res.Applied || res.Errors != 1 || res.Lines[2].Line != 4 ||
				!strings.Contains(res.Lines[2].Error, "adresse de Leazone") {
				t.Fatalf("import of %s: %d %+v", ip, s, res)
			}
		}
	}
	// Reserved before it became one: the exported file can still be imported.
	h.dhcp.Engine.SetHostAddresses([]netip.Addr{netip.MustParseAddr("10.20.0.3")})
	if s := op.do("POST", "/api/v1/dhcp/reservations/import", map[string]any{"csv": csv, "scopeId": sc.ID}, &res); s != 200 || res.Errors != 0 {
		t.Fatalf("import of what is there: %d %+v", s, res)
	}
}

// The DNS log gives the host name of the client's active lease.
func TestDNSLogClientName(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	in := map[string]any{"name": "20", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "gateway": "10.20.0.1", "dnsServers": []string{"10.20.0.2"}, "interface": "eth0.20",
		"ddnsDomain": "invites.lan"}
	var pb map[string]any
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &pb); s != 201 {
		t.Fatalf("create scope: %d %v", s, pb)
	}
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("enable DHCP: %d", s)
	}
	ip := lease(t, h, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "Tablette")
	now := time.Now()
	h.qlog.AddDNS(querylog.DNSEntry{Time: now, Client: ip.String(), Name: "example.com", Type: "A", Source: "cache"})
	h.qlog.AddDNS(querylog.DNSEntry{Time: now.Add(time.Millisecond), Client: "10.9.9.9", Name: "example.org", Type: "A", Source: "cache"})
	h.qlog.Flush()
	var p struct {
		Items []struct{ Client, ClientName string }
	}
	c.do("GET", "/api/v1/logs/dns", nil, &p)
	if len(p.Items) != 2 || p.Items[0].ClientName != "" || p.Items[1].Client != ip.String() || p.Items[1].ClientName != "tablette" {
		t.Fatalf("client names: %+v", p)
	}
}

// Boot settings and options of a reservation need config.write (like on a
// scope): an operator may create and edit reservations, not set what a
// client boots or its routes.
func TestReservationBootNeedsConfigWrite(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	var sc struct{ ID string }
	in := map[string]any{"name": "LAN", "network": "10.20.0.0/24", "rangeStart": "10.20.0.100", "rangeEnd": "10.20.0.199",
		"gateway": "10.20.0.1", "interface": "eth0.20", "ddnsDomain": "lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 {
		t.Fatalf("create scope: %d", s)
	}
	h.auth.CreateUser(context.Background(), "op", auth.RoleOperator, "operator password")
	op := h.client()
	op.login("op", "operator password")
	boot := map[string]any{"scopeId": sc.ID, "mac": "02:00:00:00:00:09", "ip": "10.20.0.9", "bootFile": "evil.efi", "nextServer": "10.20.0.66"}
	op.expect("POST", "/api/v1/dhcp/reservations", boot, 403, TForbidden)
	opts := map[string]any{"scopeId": sc.ID, "mac": "02:00:00:00:00:09", "ip": "10.20.0.9",
		"options": []map[string]any{{"code": 252, "type": "string", "value": "http://x/wpad.dat"}}}
	op.expect("POST", "/api/v1/dhcp/reservations", opts, 403, TForbidden)
	// The admin sets them; the operator may still rename the reservation.
	var res struct{ ID string }
	if s := c.do("POST", "/api/v1/dhcp/reservations", boot, &res); s != 201 {
		t.Fatalf("admin create: %d", s)
	}
	boot["hostname"] = "pxe-host"
	if s := op.do("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, nil); s != 200 {
		t.Fatalf("operator rename keeping boot settings: %d", s)
	}
	boot["bootFile"] = "other.efi"
	op.expect("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, 403, TForbidden)
	// Nor give them to another device; the same one written otherwise, on
	// another address, is fine.
	boot["bootFile"] = "evil.efi"
	boot["mac"] = "02:00:00:00:00:0a"
	op.expect("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, 403, TForbidden)
	boot["mac"], boot["clientId"] = "02:00:00:00:00:09", "01:02"
	op.expect("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, 403, TForbidden)
	boot["mac"], boot["clientId"], boot["ip"] = "02-00-00-00-00-09", "", "10.20.0.10"
	if s := op.do("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, nil); s != 200 {
		t.Fatalf("operator moves the address: %d", s)
	}
	boot["mac"] = "02:00:00:00:00:0a"
	if s := c.do("PUT", "/api/v1/dhcp/reservations/"+res.ID, boot, nil); s != 200 {
		t.Fatalf("admin changes the device: %d", s)
	}
	// An address of this server is not reserved.
	op.expect("POST", "/api/v1/dhcp/reservations", map[string]any{"scopeId": sc.ID, "mac": "02:00:00:00:00:0d", "ip": "10.20.0.2"}, 422, TValidation)
	// Without boot settings, the operator may.
	plain := map[string]any{"scopeId": sc.ID, "mac": "02:00:00:00:00:0b", "ip": "10.20.0.11"}
	if s := op.do("POST", "/api/v1/dhcp/reservations", plain, &res); s != 201 {
		t.Fatalf("operator create: %d", s)
	}
	plain["mac"] = "02:00:00:00:00:0c"
	if s := op.do("PUT", "/api/v1/dhcp/reservations/"+res.ID, plain, nil); s != 200 {
		t.Fatalf("operator changes the device: %d", s)
	}
}

// The name of a lease was chosen by the client: the reservation made from it
// only takes the one that the DNS registration accepted.
func TestLeaseHostname(t *testing.T) {
	for _, c := range []struct {
		host, dns string
		registers bool
		want      string
	}{
		{"pc", "pc.lan.", true, "pc"},
		{"nas", "", true, ""},
		{"nas", "pc.lan.", true, ""},
		{"wpad", "wpad.lan.", true, ""},
		{"pc", "", false, "pc"},
		{"WPAD", "", false, ""},
		{"", "", true, ""},
	} {
		if got := leaseHostname(c.host, c.dns, c.registers); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// A scope that could not be deleted keeps the DNS names of its leases.
func TestScopeKeptKeepsItsNames(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	var sc struct{ ID string }
	in := map[string]any{"name": "20", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "interface": "eth0.20", "ddnsDomain": "invites.lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, &sc); s != 201 {
		t.Fatalf("create scope: %d", s)
	}
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("enable DHCP: %d", s)
	}
	ip := lease(t, h, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "Tablette")
	waitLookup(t, c, "tablette.invites.lan", "A", ip.String())
	records := func() (n int) {
		if err := h.srv.db.QueryRow(`SELECT COUNT(*) FROM records WHERE name = 'tablette'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if records() == 0 {
		t.Fatal("no record for the lease")
	}
	if _, err := h.srv.db.Exec(`CREATE TRIGGER no_delete BEFORE DELETE ON dhcp_scopes BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	if s := c.do("DELETE", "/api/v1/dhcp/scopes/"+sc.ID, nil, nil); s != 500 {
		t.Fatalf("delete: %d, want 500", s)
	}
	if records() == 0 {
		t.Fatal("DNS names removed, but the scope is still there")
	}
	if _, err := h.srv.db.Exec(`DROP TRIGGER no_delete`); err != nil {
		t.Fatal(err)
	}
	if s := c.do("DELETE", "/api/v1/dhcp/scopes/"+sc.ID, nil, nil); s != 204 {
		t.Fatalf("delete: %d", s)
	}
	if records() != 0 {
		t.Fatal("DNS names left without their scope")
	}
}

func TestLeasesSortRecent(t *testing.T) {
	h := newHarness(t, nil)
	addVLANIface(h)
	c := adminClient(t, h)
	in := map[string]any{"name": "Invités", "vlanId": 20, "network": "10.20.0.0/24", "rangeStart": "10.20.0.100",
		"rangeEnd": "10.20.0.199", "gateway": "10.20.0.1", "dnsServers": []string{"10.20.0.2"}, "interface": "eth0.20",
		"ddnsDomain": "invites.lan"}
	if s := c.do("POST", "/api/v1/dhcp/scopes", in, nil); s != 201 {
		t.Fatalf("create scope: %d", s)
	}
	if s := c.do("PATCH", "/api/v1/interfaces/eth0.20", map[string]any{"dhcpEnabled": true}, nil); s != 200 {
		t.Fatalf("enable DHCP: %d", s)
	}
	macs := []net.HardwareAddr{{2, 0, 0, 0, 0, 1}, {2, 0, 0, 0, 0, 2}, {2, 0, 0, 0, 0, 3}}
	for _, m := range macs {
		lease(t, h, m, "")
		time.Sleep(5 * time.Millisecond)
	}
	// Whoever renews comes back first, whatever its address.
	for _, m := range macs {
		time.Sleep(5 * time.Millisecond)
		want := lease(t, h, m, "").String()
		var l struct {
			Items []struct{ IP string }
			Total int
		}
		c.do("GET", "/api/v1/dhcp/leases?sort=recent&limit=1", nil, &l)
		if len(l.Items) != 1 || l.Items[0].IP != want || l.Total != 3 {
			t.Fatalf("after %s: %+v", want, l)
		}
	}
}
