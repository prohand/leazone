package dnsconf

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// CAA, HTTPS and SVCB records: validation, wire format, and a zone file
// export that imports back to the same records.
func TestNewTypesRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	inputs := []RecordInput{
		{Name: "@", Type: "CAA", Data: RecordData{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01"}},
		{Name: "@", Type: "CAA", Data: RecordData{Tag: "issuewild", Value: ";"}},
		{Name: "@", Type: "CAA", Data: RecordData{Flags: 128, Tag: "IODEF", Value: "mailto:admin@maison.lan"}},
		{Name: "www", Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".",
			Params: `port=8443 alpn="h2,h3" ipv6hint=fd00:0::10 ipv4hint=192.168.1.10 mandatory=alpn,port ech=AEX+DQBB`}},
		{Name: "alias", Type: "HTTPS", Data: RecordData{Target: "www"}},
		{Name: "_dns", Type: "SVCB", Data: RecordData{Priority: 2, Target: "ns1.maison.lan.", Params: "alpn=h2 no-default-alpn dohpath=/dns-query{?dns}"}},
	}
	for _, in := range inputs {
		if _, err := s.CreateRecord(ctx, z.ID, in); err != nil {
			t.Fatalf("%s %s: %v", in.Name, in.Type, err)
		}
	}
	recs, _ := s.Records(ctx, z.ID)
	byType := map[string][]*Record{}
	for _, r := range recs {
		byType[r.Type] = append(byType[r.Type], r)
	}
	var www *Record
	for _, r := range byType["HTTPS"] {
		if r.Name == "www" {
			www = r
		}
	}
	// Parameters are stored sorted by key, values normalized.
	if www == nil || www.Data.Params != "mandatory=alpn,port alpn=h2,h3 port=8443 ipv4hint=192.168.1.10 ech=AEX+DQBB ipv6hint=fd00::10" {
		t.Fatalf("HTTPS params: %+v", www)
	}
	if !strings.Contains(www.Value, `alpn="h2,h3"`) {
		t.Fatalf("HTTPS value: %s", www.Value)
	}
	for _, r := range byType["CAA"] {
		if r.Data.Tag == "iodef" && r.Data.Flags != 128 {
			t.Fatalf("CAA: %+v", r.Data)
		}
	}

	// Every record survives the wire.
	for _, r := range recs {
		rr, err := ToRR(r.Name, z.Name, r.Type, 300, r.Data)
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		m.SetQuestion(rr.Header().Name, rr.Header().Rrtype)
		m.Answer = []dns.RR{rr}
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("%s: %v", rr, err)
		}
		var back dns.Msg
		if err := back.Unpack(wire); err != nil || !dns.IsDuplicate(back.Answer[0], rr) {
			t.Fatalf("%s: %v %v", rr, err, back.Answer)
		}
	}

	// Export, then import into another zone with the same records.
	text, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	z2, _ := s.CreateZone(ctx, ZoneInput{Name: "copie.lan"})
	text = strings.ReplaceAll(text, "maison.lan.", "copie.lan.")
	res, err := s.Import(ctx, z2.ID, text, false)
	if err != nil || res.Imported != len(inputs) {
		t.Fatalf("import: %+v %v\n%s", res, err, text)
	}
	recs2, _ := s.Records(ctx, z2.ID)
	key := func(r *Record) string {
		d := r.Data
		d.Target = strings.ReplaceAll(d.Target, "maison.lan.", "copie.lan.")
		return r.Name + " " + r.Type + " " + d.Target + " " + d.Params + " " + d.Tag + " " + d.Value
	}
	want := map[string]bool{}
	for _, r := range recs {
		want[key(r)] = true
	}
	for _, r := range recs2 {
		if !want[key(r)] {
			t.Errorf("imported record differs: %s", key(r))
		}
	}
}

func TestNewTypesValidation(t *testing.T) {
	bad := []struct {
		in    RecordInput
		field string
	}{
		{RecordInput{Type: "CAA", Data: RecordData{Tag: "issuer", Value: "letsencrypt.org"}}, "data.tag"},
		{RecordInput{Type: "CAA", Data: RecordData{Flags: 1, Tag: "issue", Value: "letsencrypt.org"}}, "data.flags"},
		{RecordInput{Type: "CAA", Data: RecordData{Tag: "issue", Value: ""}}, "data.value"},
		{RecordInput{Type: "CAA", Data: RecordData{Tag: "issue", Value: "bad domain"}}, "data.value"},
		{RecordInput{Type: "CAA", Data: RecordData{Tag: "issue", Value: `le.org; "x"=1`}}, "data.value"},
		{RecordInput{Type: "CAA", Data: RecordData{Tag: "iodef", Value: "ftp://x"}}, "data.value"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 0, Target: "www", Params: "alpn=h2"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "foo=1"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "port=99999"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "ipv4hint=fd00::1"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "ipv6hint=10.0.0.1"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "ech=!!"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "mandatory=port"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "mandatory=mandatory"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "no-default-alpn"}}, "data.params"},
		{RecordInput{Type: "HTTPS", Data: RecordData{Priority: 1, Target: ".", Params: "alpn=h2 alpn=h3"}}, "data.params"},
		{RecordInput{Type: "SVCB", Data: RecordData{Priority: 1, Target: ".", Params: "dohpath=/q"}}, "data.params"},
		{RecordInput{Type: "SVCB", Data: RecordData{Priority: 1, Target: ""}}, "data.target"},
	}
	for _, c := range bad {
		_, _, errs := normalize(c.in, "maison.lan")
		if errs[c.field] == "" {
			t.Errorf("%s %+v accepted (%v)", c.in.Type, c.in.Data, errs)
		}
	}
}

// A MX "0 ." says that the name gets no mail (RFC 7505): accepted, alone, and
// kept by an export and an import.
func TestNullMX(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.CreateZone(ctx, ZoneInput{Name: "example.org"})
	if err != nil {
		t.Fatal(err)
	}
	mx := func(name string, pref uint16, host string) RecordInput {
		return RecordInput{Name: name, Type: "MX", Data: RecordData{Preference: pref, Exchange: host}}
	}
	if _, err := s.CreateRecord(ctx, z.ID, mx("@", 10, ".")); err == nil {
		t.Error("null MX with a preference accepted")
	}
	r, err := s.CreateRecord(ctx, z.ID, mx("@", 0, "."))
	if err != nil || r.Value != "0 ." {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := s.UpdateRecord(ctx, z.ID, r.ID, mx("@", 0, ".")); err != nil {
		t.Errorf("same value saved again: %v", err)
	}
	if _, err := s.CreateRecord(ctx, z.ID, mx("@", 10, "mail")); err == nil {
		t.Error("another MX accepted next to a null MX")
	}
	if _, err := s.CreateRecord(ctx, z.ID, mx("sub", 10, "mail")); err != nil {
		t.Error(err)
	}
	if _, err := s.CreateRecord(ctx, z.ID, mx("sub", 0, ".")); err == nil {
		t.Error("null MX accepted next to another MX")
	}
	text, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Import(ctx, z.ID, text, true)
	if err != nil || res.Imported != 2 || len(res.Errors) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}
