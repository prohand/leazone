package dnsconf

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/store"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return New(db)
}

func TestReverseZone(t *testing.T) {
	cases := map[string]string{
		"192.168.20.0/24": "20.168.192.in-addr.arpa",
		"10.0.0.0/8":      "10.in-addr.arpa",
		"172.16.0.0/16":   "16.172.in-addr.arpa",
		"2001:db8::/32":   "8.b.d.0.1.0.0.2.ip6.arpa",
	}
	for in, want := range cases {
		got, err := ReverseZone(netip.MustParsePrefix(in))
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := ReverseZone(netip.MustParsePrefix("192.168.1.0/25")); err == nil {
		t.Error("/25 accepted")
	}
}

func TestNames(t *testing.T) {
	cases := []struct{ in, want string }{
		{"@", "@"}, {"", "@"}, {"WWW", "www"}, {"www.maison.lan", "www"}, {"www.maison.lan.", "www"},
		{"maison.lan.", "@"}, {"*.dev", "*.dev"}, {"_sip._tcp", "_sip._tcp"},
	}
	for _, c := range cases {
		got, err := RelativeName(c.in, "maison.lan")
		if err != nil || got != c.want {
			t.Errorf("RelativeName(%q) = %q %v, want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"www.other.lan.", "a..b", "-bad", "dev.*", "é"} {
		if _, err := RelativeName(bad, "maison.lan"); err == nil {
			t.Errorf("RelativeName(%q) accepted", bad)
		}
	}
	if h, _ := HostTarget("mail", "maison.lan"); h != "mail.maison.lan." {
		t.Error(h)
	}
	if h, _ := HostTarget("mail.maison.lan", "maison.lan"); h != "mail.maison.lan." {
		t.Error("no double zone suffix expected, got", h)
	}
	if h, _ := HostTarget("smtp.example.com.", "maison.lan"); h != "smtp.example.com." {
		t.Error(h)
	}
}

// Part of a /24 given to someone else (RFC 2317): "/" is allowed in the
// reverse zones, and nowhere else.
func TestClasslessReverseNames(t *testing.T) {
	const parent, part = "2.0.192.in-addr.arpa", "0/26.2.0.192.in-addr.arpa"
	if name, kind, err := NormalizeZoneName("0/26.2.0.192.IN-ADDR.arpa."); err != nil || name != part || kind != KindReverse {
		t.Fatalf("zone: %q %q %v", name, kind, err)
	}
	for in, want := range map[string]string{"0/26": "0/26", part + ".": "0/26", "1.0/26": "1.0/26"} {
		if got, err := RelativeName(in, parent); err != nil || got != want {
			t.Errorf("RelativeName(%q) = %q %v", in, got, err)
		}
		if got, err := HostTarget(in, parent); err != nil || got != want+"."+parent+"." {
			t.Errorf("HostTarget(%q) = %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"0/26.maison.lan", "/26." + parent, "0/." + parent} {
		if _, _, err := NormalizeZoneName(bad); err == nil {
			t.Errorf("zone %q accepted", bad)
		}
	}
	if _, err := RelativeName("0/26", "maison.lan"); err == nil {
		t.Error("name with a / accepted in a forward zone")
	}
	if _, err := HostTarget("a/b.maison.lan.", parent); err == nil {
		t.Error("target with a / accepted outside of the reverse zones")
	}

	// Kept, served, exported and read back.
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: parent})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []RecordInput{
		{Name: "0/26", Type: "NS", Data: RecordData{Host: "ns.client.example."}},
		{Name: "1", Type: "CNAME", Data: RecordData{Target: "1.0/26"}},
		{Name: "vide", Type: "TXT"},
	} {
		if _, err := s.CreateRecord(ctx, z.ID, in); err != nil {
			t.Fatalf("%+v: %v", in, err)
		}
	}
	text, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Import(ctx, z.ID, text, true); err != nil {
		t.Fatalf("%v in\n%s", err, text)
	}
	list, err := s.Records(ctx, z.ID)
	got := map[string]string{}
	for _, r := range list {
		if r.Type != "NS" || r.Name != "@" {
			got[r.Name] = r.Value
		}
	}
	if err != nil || len(got) != 3 || got["0/26"] != "ns.client.example." || got["1"] != "1.0/26.2.0.192.in-addr.arpa." || got["vide"] != `""` {
		t.Fatalf("%v %v", got, err)
	}
}

func TestRecordsRules(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.CreateZone(ctx, ZoneInput{Name: "Maison.LAN."})
	if err != nil {
		t.Fatal(err)
	}
	if z.Name != "maison.lan" || z.Kind != KindPrimary || z.SOA.PrimaryNS != "ns.maison.lan." {
		t.Fatalf("%+v", z)
	}
	if _, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"}); !errors.As(err, new(ErrConflict)) {
		t.Fatalf("duplicate zone: %v", err)
	}
	add := func(name, typ string, d RecordData) error {
		_, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: name, Type: typ, Data: d})
		return err
	}
	if err := add("www", "A", RecordData{IP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if err := add("www", "A", RecordData{IP: "192.168.1.10"}); !errors.As(err, new(ErrConflict)) {
		t.Fatalf("duplicate record: %v", err)
	}
	if err := add("www", "CNAME", RecordData{Target: "web"}); !errors.As(err, new(ErrConflict)) {
		t.Fatalf("CNAME next to A: %v", err)
	}
	if err := add("@", "CNAME", RecordData{Target: "web"}); err == nil {
		t.Fatal("CNAME at apex accepted")
	}
	if err := add("v6", "A", RecordData{IP: "::1"}); err == nil {
		t.Fatal("IPv6 in A accepted")
	}
	if err := add("@", "MX", RecordData{Preference: 10, Exchange: "mail"}); err != nil {
		t.Fatal(err)
	}
	if err := add("_sip._tcp", "SRV", RecordData{Priority: 10, Weight: 5, Port: 5060, Target: "pbx"}); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 300)
	if err := add("@", "TXT", RecordData{Text: long}); err != nil {
		t.Fatal(err)
	}
	recs, _ := s.Records(ctx, z.ID)
	if len(recs) != 4 {
		t.Fatalf("records = %d", len(recs))
	}
	z2, _ := s.Zone(ctx, z.ID)
	if z2.Serial <= z.Serial {
		t.Fatalf("serial not increased: %d -> %d", z.Serial, z2.Serial)
	}

	// Export then import into a new zone gives the same records.
	out, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "mail.maison.lan.") || !strings.Contains(out, "SOA") {
		t.Fatalf("export:\n%s", out)
	}
	if err := s.DeleteZone(ctx, z.ID); err != nil {
		t.Fatal(err)
	}
	z3, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	res, err := s.Import(ctx, z3.ID, out, false)
	if err != nil || res.Imported != 4 || res.Skipped != 1 { // SOA skipped
		t.Fatalf("import: %+v %v", res, err)
	}
}

func TestForwarderValidationAndOrder(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if _, err := ValidateForwarder(ForwarderInput{Protocol: "doh", DoHURL: "https://dns.quad9.net/dns-query"}); err == nil {
		t.Fatal("DoH without bootstrap IP accepted")
	}
	f, err := ValidateForwarder(ForwarderInput{Protocol: "doh", DoHURL: "https://1.1.1.1/dns-query"})
	if err != nil || f.Port != 443 || f.Address != "1.1.1.1" {
		t.Fatalf("%+v %v", f, err)
	}
	// The IP of the URL wins over an address left from an older URL.
	for url, want := range map[string]string{"https://1.1.1.1/dns-query": "1.1.1.1", "https://[2606:4700:4700::1111]/dns-query": "2606:4700:4700::1111",
		"https://dns.quad9.net/dns-query": "9.9.9.9"} {
		if f, err := ValidateForwarder(ForwarderInput{Protocol: "doh", DoHURL: url, Address: "9.9.9.9"}); err != nil || f.Address != want {
			t.Errorf("%s: %q %v, want %s", url, f.Address, err, want)
		}
	}
	a, _ := s.CreateForwarder(ctx, ForwarderInput{Protocol: "udp", Address: "192.168.1.1"})
	b, _ := s.CreateForwarder(ctx, ForwarderInput{Protocol: "dot", Address: "9.9.9.9", TLSServerName: "dns.quad9.net"})
	c, _ := s.CreateForwarder(ctx, ForwarderInput{Protocol: "tcp", Address: "10.0.0.53", Domain: "corp.local"})
	if a.Position != 0 || b.Position != 1 || c.Position != 0 || b.Port != 853 {
		t.Fatalf("positions %d %d %d", a.Position, b.Position, c.Position)
	}
	zero := 0
	if _, err := s.UpdateForwarder(ctx, b.ID, ForwarderInput{Protocol: "dot", Address: "9.9.9.9", Position: &zero}); err != nil {
		t.Fatal(err)
	}
	list, _ := s.Forwarders(ctx)
	if list[0].ID != b.ID || list[1].ID != a.ID || list[2].Domain != "corp.local" {
		t.Fatalf("order: %v %v %v", list[0].ID, list[1].ID, list[2].Domain)
	}
}

// The certificate of a DoH server may have another name than the URL. By
// default it is the one of the URL.
func TestForwarderDoHServerName(t *testing.T) {
	for _, x := range []struct{ url, name, want, field string }{
		{"https://10.0.0.5/dns-query", "", "10.0.0.5", ""},
		{"https://10.0.0.5/dns-query", "DNS.corp.lan", "dns.corp.lan", ""},
		{"https://dns.corp.lan/dns-query", "10.0.0.5", "10.0.0.5", ""},
		{"https://10.0.0.5/dns-query", "dns corp", "", "tlsServerName"},
	} {
		f, err := ValidateForwarder(ForwarderInput{Protocol: "doh", DoHURL: x.url, Address: "10.0.0.5", TLSServerName: x.name})
		var v Validation
		if errors.As(err, &v); x.field != "" {
			if v[x.field] == "" {
				t.Errorf("%+v: %v, want an error for %s", x, err, x.field)
			}
		} else if err != nil || f.TLSServerName != x.want {
			t.Errorf("%+v: %q %v", x, f.TLSServerName, err)
		}
	}
}

// A lease that ends must not remove the records the same client registered
// since for a newer address.
func TestDeleteDHCPOwnerAtKeepsNewerLease(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.EnsureZone(ctx, "lan.test")
	if err != nil {
		t.Fatal(err)
	}
	owner := "scope|01:aa"
	if err := s.PutDHCPRecord(ctx, z.ID, "pc", "A", 300, RecordData{IP: "10.0.0.200"}, owner); err != nil {
		t.Fatal(err)
	}
	// The old lease (.100) ends: the records of .200 stay.
	if n, err := s.DeleteDHCPOwnerAt(ctx, owner, netip.MustParseAddr("10.0.0.100")); err != nil || n != 0 {
		t.Fatalf("old lease removed %d records (%v), want 0", n, err)
	}
	// The current lease ends: its records go.
	if n, err := s.DeleteDHCPOwnerAt(ctx, owner, netip.MustParseAddr("10.0.0.200")); err != nil || n != 1 {
		t.Fatalf("current lease removed %d records (%v), want 1", n, err)
	}
}

// An update cannot hide the records of a view under a DNAME, as in the page.
func TestUpdateDNAMEOverView(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateView(ctx, ViewInput{Name: "VPN", Networks: []string{"10.8.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "nas.old", Type: "A", Data: RecordData{IP: "10.8.0.10"}, ViewID: &v.ID}); err != nil {
		t.Fatal(err)
	}
	for owner, want := range map[string]bool{"old": false, "free": true} {
		r, _ := dns.NewRR(owner + ".maison.lan. 300 IN DNAME new.maison.lan.")
		if _, err := s.ApplyUpdate(ctx, z.ID, nil, []dns.RR{r}, func(string, string) bool { return true }); err != nil {
			t.Fatal(err)
		}
		recs, err := s.Records(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		if has := slices.ContainsFunc(recs, func(r *Record) bool { return r.Type == "DNAME" && r.Name == owner }); has != want {
			t.Errorf("%s: DNAME added: %v", owner, has)
		}
	}
}
