package dnsconf

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func zoneWithLease(t *testing.T) (*Store, *Zone) {
	s := newStore(t)
	z, err := s.CreateZone(context.Background(), ZoneInput{Name: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutDHCPRecord(context.Background(), z.ID, "nas", "A", 300, RecordData{IP: "10.0.0.66"}, "x"); err != nil {
		t.Fatal(err)
	}
	return s, z
}

func TestManualCNAMEOverDHCP(t *testing.T) {
	s, z := zoneWithLease(t)
	if _, err := s.CreateRecord(context.Background(), z.ID, RecordInput{Name: "nas", Type: "CNAME", Data: RecordData{Target: "srv.lan."}}); err != nil {
		t.Fatal(err)
	}
}

func TestManualSameIPAsDHCP(t *testing.T) {
	s, z := zoneWithLease(t)
	if _, err := s.CreateRecord(context.Background(), z.ID, RecordInput{Name: "nas", Type: "A", Data: RecordData{IP: "10.0.0.66"}}); err != nil {
		t.Fatal(err)
	}
}

func TestImportOverDHCP(t *testing.T) {
	s, z := zoneWithLease(t)
	r, err := s.Import(context.Background(), z.ID, "nas 300 IN CNAME srv.lan.\nsrv 300 IN A 10.0.0.1\n", true)
	if err != nil || r.Imported != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestExportWithoutDHCP(t *testing.T) {
	s, z := zoneWithLease(t)
	ctx := context.Background()
	if _, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "srv", Type: "A", Data: RecordData{IP: "10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	out, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "10.0.0.66") {
		t.Errorf("DHCP record exported:\n%s", out)
	}
	// Lease over, file imported again: the lease becomes a manual record.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM records WHERE source = 'dhcp'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Import(ctx, z.ID, out, true); err != nil {
		t.Fatal(err)
	}
	recs, _ := s.Records(ctx, z.ID)
	for _, r := range recs {
		if r.Name == "nas" {
			t.Errorf("after import: nas %s %s source=%s", r.Type, r.Value, r.Source)
		}
	}
}

// A dynamic update creates manual records too: they go before those of the DHCP.
func TestUpdateOverDHCP(t *testing.T) {
	for _, add := range []string{"nas.lan. 300 IN CNAME srv.lan.", "nas.lan. 300 IN A 10.0.0.66"} {
		s, z := zoneWithLease(t)
		ctx := context.Background()
		rr, _ := dns.NewRR(add)
		m := new(dns.Msg)
		m.SetUpdate("lan.")
		m.Insert([]dns.RR{rr})
		if res, err := s.ApplyUpdate(ctx, z.ID, nil, m.Ns, func(string, string) bool { return true }); err != nil || res.Rcode != dns.RcodeSuccess {
			t.Fatal(add, res, err)
		}
		recs, err := s.Records(ctx, z.ID)
		if err != nil || !slices.ContainsFunc(recs, func(r *Record) bool { return r.Name == "nas" && r.Source == "manual" }) {
			t.Errorf("%s: not stored (%v)", add, err)
		}
	}
}
