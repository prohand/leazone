package dnsconf

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestViewsCRUD(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	vpn, err := s.CreateView(ctx, ViewInput{Name: " VPN ", Networks: []string{"10.8.0.7/24", "10.8.0.0/24", "", "fd00:8::/64", "10.9.0.1"}})
	if err != nil || vpn.Name != "VPN" || strings.Join(vpn.Networks, " ") != "10.8.0.0/24 fd00:8::/64 10.9.0.1/32" {
		t.Fatalf("%+v %v", vpn, err)
	}
	for field, in := range map[string]ViewInput{
		"name":     {Name: "vpn", Networks: []string{"10.1.0.0/24"}},
		"networks": {Name: "Autre", Networks: []string{"10.8.0.0/24"}}, // in VPN already
	} {
		_, err := s.CreateView(ctx, in)
		var v Validation
		if !errors.As(err, &v) || v[field] == "" {
			t.Errorf("%+v: %v", in, err)
		}
	}
	for _, in := range []ViewInput{{Name: "", Networks: []string{"10.1.0.0/24"}}, {Name: `a"b`, Networks: []string{"10.1.0.0/24"}},
		{Name: "x"}, {Name: "x", Networks: []string{"nope"}}, {Name: "x", Networks: []string{"::ffff:10.0.0.0/104"}}} {
		if _, err := s.CreateView(ctx, in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
	// 50 characters, not 50 bytes.
	if v, err := s.CreateView(ctx, ViewInput{Name: strings.Repeat("é", 50), Networks: []string{"10.2.0.0/24"}}); err != nil {
		t.Error(err)
	} else if err := s.DeleteView(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// A view may keep its own networks, and be nested in another one.
	if _, err := s.UpdateView(ctx, vpn.ID, ViewInput{Name: "VPN 2", Networks: vpn.Networks}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateView(ctx, ViewInput{Name: "Large", Networks: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	rec, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.8.0.10"}, ViewID: &vpn.ID})
	if err != nil {
		t.Fatal(err)
	}
	var c ErrConflict
	if err := s.DeleteView(ctx, vpn.ID); !errors.As(err, &c) {
		t.Fatalf("view in use deleted: %v", err)
	}
	// An update without view keeps it.
	if rec, err = s.UpdateRecord(ctx, z.ID, rec.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.8.0.11"}}); err != nil || rec.ViewID != vpn.ID {
		t.Fatalf("%+v %v", rec, err)
	}
	if err := s.DeleteRecord(ctx, z.ID, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteView(ctx, vpn.ID); err != nil {
		t.Fatal(err)
	}
}

func TestViewRecordConsistency(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	a, _ := s.CreateView(ctx, ViewInput{Name: "A", Networks: []string{"10.8.0.0/24"}})
	b, _ := s.CreateView(ctx, ViewInput{Name: "B", Networks: []string{"10.9.0.0/24"}})
	def, unknown := "", "nope"
	add := func(view *string, name, typ string) error {
		d := RecordData{IP: "10.0.0.1"}
		switch typ {
		case "CNAME":
			d = RecordData{Target: "other"}
		case "TXT":
			d = RecordData{Text: "x"}
		}
		_, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: name, Type: typ, Data: d, ViewID: view})
		return err
	}
	for i, c := range []struct {
		view      *string
		name, typ string
		ok        bool
	}{
		{&def, "n1", "A", true},
		{&a.ID, "n1", "A", true}, // same value, other view
		{&a.ID, "n1", "A", false},
		{&b.ID, "n1", "CNAME", true}, // replaces the A for B
		{&b.ID, "n1", "A", false},
		{nil, "n1", "TXT", false}, // B would get it with the CNAME
		{&def, "n2", "CNAME", true},
		{&a.ID, "n2", "A", true}, // replaces the CNAME
		{&def, "n3", "TXT", true},
		{&a.ID, "n3", "A", true},
		{&b.ID, "n3", "CNAME", false}, // the TXT stays common
		{&a.ID, "n4", "TXT", false},   // not a type of a view
		{&unknown, "n4", "A", false},
	} {
		if err := add(c.view, c.name, c.typ); (err == nil) != c.ok {
			t.Errorf("%d: %s %s: %v", i, c.name, c.typ, err)
		}
	}
	// DHCP names are not taken by the record of a view.
	if o, err := s.Owners(ctx, z.ID, "n1"); err != nil || len(o) != 1 {
		t.Fatalf("owners: %v %v", o, err)
	}
}

func TestViewExportImport(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	v, _ := s.CreateView(ctx, ViewInput{Name: "Accès VPN", Networks: []string{"10.8.0.0/24"}})
	s.CreateRecord(ctx, z.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "192.168.1.10"}})
	s.CreateRecord(ctx, z.ID, RecordInput{Name: "nas", Type: "A", TTL: ptr(60), Data: RecordData{IP: "10.8.0.10"}, ViewID: &v.ID})
	text, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Another server only sees the default records.
	zp := dns.NewZoneParser(strings.NewReader(text), "", "")
	n := 0
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if rr.Header().Rrtype == dns.TypeA && !strings.HasSuffix(rr.String(), "192.168.1.10") {
			t.Fatalf("record of a view exported to everyone: %v", rr)
		}
		n++
	}
	if zp.Err() != nil || n != 2 {
		t.Fatalf("%d records, %v\n%s", n, zp.Err(), text)
	}
	list := func() string {
		recs, _ := s.Records(ctx, z.ID)
		var out []string
		for _, r := range recs {
			out = append(out, r.Name+" "+r.Value+" "+r.ViewID)
		}
		return strings.Join(out, "|")
	}
	want := list()
	if res, err := s.Import(ctx, z.ID, text, true); err != nil || res.Imported != 2 || list() != want {
		t.Fatalf("round trip: %+v %v\n%s\n%s", res, err, list(), want)
	}
	// A file without views replaces the default records only.
	if _, err := s.Import(ctx, z.ID, "nas IN A 192.168.1.20\n", true); err != nil || strings.Count(list(), v.ID) != 1 || !strings.Contains(list(), "192.168.1.20") {
		t.Fatalf("%v: %s", err, list())
	}
	// Unknown view: skipped, never given to everyone.
	res, err := s.Import(ctx, z.ID, "a IN A 192.168.1.21\n;@vue \"Autre\" b.maison.lan. 60 IN A 10.0.0.1\n", false)
	if err != nil || res.Imported != 1 || res.Skipped != 1 || len(res.Errors) != 1 || strings.Contains(list(), "10.0.0.1") {
		t.Fatalf("%+v %v", res, err)
	}
}

// A dynamic update only sees and changes the default records.
func TestUpdateIgnoresViews(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	v, _ := s.CreateView(ctx, ViewInput{Name: "VPN", Networks: []string{"10.8.0.0/24"}})
	s.CreateRecord(ctx, z.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.8.0.10"}, ViewID: &v.ID})
	s.CreateRecord(ctx, z.ID, RecordInput{Name: "alias", Type: "CNAME", Data: RecordData{Target: "nas"}, ViewID: &v.ID})
	all := func(string, string) bool { return true }
	rr := func(s string) dns.RR { r, _ := dns.NewRR(s); return r }
	del := &dns.ANY{Hdr: dns.RR_Header{Name: "nas.maison.lan.", Rrtype: dns.TypeANY, Class: dns.ClassANY}}
	unused := &dns.ANY{Hdr: dns.RR_Header{Name: "nas.maison.lan.", Rrtype: dns.TypeANY, Class: dns.ClassNONE}}
	res, err := s.ApplyUpdate(ctx, z.ID, []dns.RR{unused}, []dns.RR{del, rr("nas.maison.lan. 60 IN A 192.168.1.10"),
		rr(`alias.maison.lan. 60 IN TXT "x"`), rr("alias.maison.lan. 60 IN A 192.168.1.11")}, all)
	if err != nil || res.Rcode != dns.RcodeSuccess || len(res.Changes) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	recs, _ := s.Records(ctx, z.ID)
	views := 0
	for _, r := range recs {
		if r.ViewID != "" {
			views++
		}
	}
	if len(recs) != 4 || views != 2 {
		t.Fatalf("%d records, %d in the view", len(recs), views)
	}
}

func ptr(v uint32) *uint32 { return &v }
