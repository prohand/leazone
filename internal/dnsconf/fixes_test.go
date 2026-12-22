package dnsconf

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The line by line fallback (used here because of the ALIAS record) reads
// units in $TTL, relative $ORIGIN, omitted owners and records on several
// lines.
func TestParseZoneLenientFallback(t *testing.T) {
	content := `$TTL 1h30m
@ IN SOA ns1 admin (
    1 ; serial
    3600 600 86400 300 )
www IN A 10.0.0.1
x IN ALIAS foo.
mail IN TXT ( "a (b"
  "c" ) ; comment (
 IN A 10.0.0.9
$ORIGIN sub
host A 10.0.0.2
$ORIGIN ex.lan
top A 10.0.0.3
$ORIGIN dev.ex.lan
pc A 10.0.0.4
open TXT ( "never closed"
`
	rrs, skipped, errs := ParseZoneLenient(content, "ex.lan", 300)
	var got []string
	for _, rr := range rrs {
		if rr.Header().Ttl != 5400 {
			t.Errorf("TTL %d: %v", rr.Header().Ttl, rr)
		}
		got = append(got, rr.Header().Name+" "+dns.TypeToString[rr.Header().Rrtype])
	}
	want := []string{"ex.lan. SOA", "www.ex.lan. A", "mail.ex.lan. TXT", "mail.ex.lan. A", "host.sub.ex.lan. A", "top.ex.lan. A", "pc.dev.ex.lan. A"}
	if !slices.Equal(got, want) {
		t.Errorf("records:\n got %v\nwant %v", got, want)
	}
	if skipped != 2 || len(errs) != 2 || !strings.Contains(errs[1], "parenthèse") {
		t.Errorf("skipped %d, errors %v", skipped, errs)
	}
}

// The owner of a line that is not understood is still the one of the next
// lines.
func TestParseZoneLenientOwnerOfSkippedLine(t *testing.T) {
	rrs, _, _ := ParseZoneLenient("www IN A 10.0.0.1\nx IN ALIAS foo.\n IN A 10.0.0.9\n", "ex.lan", 300)
	if len(rrs) != 2 || rrs[1].Header().Name != "x.ex.lan." {
		t.Fatalf("records: %v", rrs)
	}
}

func TestParseTTL(t *testing.T) {
	for in, want := range map[string]uint32{"3600": 3600, "1h": 3600, "1D12h": 129600, "2w": 1209600, "1h5": 3605} {
		if v, ok := parseTTL(in); !ok || v != want {
			t.Errorf("%s: %d %v, want %d", in, v, ok, want)
		}
	}
	for _, in := range []string{"", "h", "1x", "-1", "99999999999", "9999999w"} {
		if v, ok := parseTTL(in); ok {
			t.Errorf("%q accepted: %d", in, v)
		}
	}
}

// "Replace" with the file of another zone keeps the records.
func TestImportReplaceWrongFile(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "ex.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "www", Type: "A", Data: RecordData{IP: "10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	ips := func() (out []string) {
		recs, err := s.Records(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Type == "A" {
				out = append(out, r.Data.IP)
			}
		}
		return out
	}
	_, err = s.Import(ctx, z.ID, "www.other.org. 300 IN A 10.0.0.2\n", true)
	if _, ok := err.(Validation); !ok {
		t.Fatalf("wrong file: %v, want a validation error", err)
	}
	if got := ips(); !slices.Equal(got, []string{"10.0.0.1"}) {
		t.Fatalf("records after a refused replace: %v", got)
	}
	if res, err := s.Import(ctx, z.ID, "www.ex.lan. 300 IN A 10.0.0.2\n", true); err != nil || res.Imported != 1 {
		t.Fatalf("replace: %+v %v", res, err)
	}
	if got := ips(); !slices.Equal(got, []string{"10.0.0.2"}) {
		t.Fatalf("records after a replace: %v", got)
	}
}

// A wider reverse zone is used as is: a /24 below it would hide its PTR
// records. Unless it delegates the /24.
func TestEnsureReverseZonesUnderWiderZone(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	wide, err := s.CreateZone(ctx, ZoneInput{Name: "192.168.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	ensure := func(p, want string) {
		t.Helper()
		got, err := s.EnsureReverseZones(ctx, netip.MustParsePrefix(p))
		if err != nil || !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v %v, want %s", p, got, err, want)
		}
	}
	ensure("192.168.20.0/24", "168.192.in-addr.arpa")
	ensure("192.168.20.0/23", "168.192.in-addr.arpa")
	ensure("10.0.10.0/24", "10.0.10.in-addr.arpa")
	if _, err := s.CreateRecord(ctx, wide.ID, RecordInput{Name: "30", Type: "NS", Data: RecordData{Host: "ns.autre.lan"}}); err != nil {
		t.Fatal(err)
	}
	ensure("192.168.30.0/24", "30.168.192.in-addr.arpa")
	ensure("192.168.31.0/24", "168.192.in-addr.arpa")
	// IPv6: one zone, cut at a hexadecimal digit.
	ensure("fd00:0:0:12::/64", "2.1.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa")
	ensure("fd00:0:0:13:8000::/66", "3.1.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa")
}

func TestZoneAdminEmail(t *testing.T) {
	s := newStore(t)
	i := 0
	for email, ok := range map[string]bool{
		"john.doe@Example.com": true, "root@localhost": true, "a+b@x.fr": true,
		"x@b..c": false, "x@.fr": false, "x y@b.fr": false, `x\@b.fr`: false, "@b.fr": false, "x@": false,
		"a@b@c.fr": false, strings.Repeat("a", 64) + "@b.fr": false,
	} {
		i++
		_, err := s.CreateZone(context.Background(), ZoneInput{Name: fmt.Sprintf("z%d.lan", i), SOA: &SOA{AdminEmail: email}})
		if (err == nil) != ok {
			t.Errorf("%q: %v", email, err)
		}
	}
	z := &Zone{Name: "ex.lan", SOA: SOA{AdminEmail: "john.doe@Example.com"}}
	if got := SOARecord(z).Mbox; got != `john\.doe.example.com.` {
		t.Errorf("mbox %s", got)
	}
}

// AllRecords gives the engine the records of each zone, as Records does but
// for the two fields made for the screens.
func TestAllRecordsByZone(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	ttl := uint32(60)
	var zones []*Zone
	for _, n := range []string{"a.lan", "b.lan", "empty.lan"} {
		z, err := s.CreateZone(ctx, ZoneInput{Name: n})
		if err != nil {
			t.Fatal(err)
		}
		zones = append(zones, z)
	}
	for i := range 6 {
		in := RecordInput{Name: fmt.Sprintf("h%d", i), Type: "A", TTL: &ttl, Data: RecordData{IP: fmt.Sprintf("192.0.2.%d", i)}}
		if _, err := s.CreateRecord(ctx, zones[i%2].ID, in); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.AllRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range zones {
		want, err := s.Records(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		got := all[z.ID]
		slices.SortFunc(got, func(a, b *Record) int { return strings.Compare(a.Name, b.Name) })
		if len(got) != len(want) {
			t.Fatalf("%s: %d records, want %d", z.Name, len(got), len(want))
		}
		for i, r := range got {
			w := *want[i]
			w.FQDN, w.Value = "", ""
			if !reflect.DeepEqual(*r, w) {
				t.Errorf("%s: %+v, want %+v", z.Name, *r, w)
			}
		}
	}
}

// A manual record created after a client registered the name replaces the
// DHCP one in the answers; it comes back when the manual one is deleted.
func TestManualRecordHidesDHCP(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.CreateZone(ctx, ZoneInput{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	for typ, ip := range map[string]string{"A": "10.0.0.66", "AAAA": "fd00::66"} {
		if err := s.PutDHCPRecord(ctx, z.ID, "nas", typ, 300, RecordData{IP: ip}, "x"); err != nil {
			t.Fatal(err)
		}
	}
	served := func() string {
		all, err := s.AllRecords(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range all[z.ID] {
			if r.Name == "nas" {
				out = append(out, r.Source+" "+r.Type)
			}
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	for _, c := range []struct {
		in   RecordInput
		want string
	}{
		{RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.0.0.5"}}, "manual A"},
		{RecordInput{Name: "nas", Type: "AAAA", Data: RecordData{IP: "fd00::5"}}, "dhcp A, manual AAAA"},
		{RecordInput{Name: "nas", Type: "TXT", Data: RecordData{Text: "x"}}, "dhcp A, dhcp AAAA, manual TXT"},
	} {
		r, err := s.CreateRecord(ctx, z.ID, c.in)
		if err != nil {
			t.Fatal(err)
		}
		if got := served(); got != c.want {
			t.Errorf("%s: %q", c.in.Type, got)
		}
		if err := s.DeleteRecord(ctx, z.ID, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	if got := served(); got != "dhcp A, dhcp AAAA" {
		t.Errorf("manual records deleted: %q", got)
	}
}
