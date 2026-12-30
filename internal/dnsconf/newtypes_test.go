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

const sha256hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TLSA, SSHFP, NAPTR, URI and DNAME: stored form, wire format, and an export
// that imports back to the same records.
func TestMoreTypesRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	inputs := []RecordInput{
		{Name: "_443._tcp.www", Type: "TLSA", Data: RecordData{Usage: 3, Selector: 1, MatchingType: 1, Certificate: strings.ToUpper(sha256hex)}},
		{Name: "_25._tcp.mail", Type: "TLSA", Data: RecordData{Certificate: "30:82 01\n0a"}},
		{Name: "srv", Type: "SSHFP", Data: RecordData{Algorithm: 4, FingerprintType: 2, Fingerprint: sha256hex}},
		{Name: "srv", Type: "SSHFP", Data: RecordData{Algorithm: 1, FingerprintType: 1, Fingerprint: sha256hex[:40]}},
		{Name: "tel", Type: "NAPTR", Data: RecordData{Order: 10, Preference: 20, NaptrFlags: "u", Service: "E2U+sip", Regexp: `!^\+33(.*)$!sip:0\1@maison.lan!`}},
		{Name: "tel", Type: "NAPTR", Data: RecordData{Order: 10, NaptrFlags: "S", Service: "SIP+D2U", Replacement: "_sip._udp"}},
		{Name: "tel", Type: "NAPTR", Data: RecordData{Order: 20, Replacement: "suite"}},
		{Name: "_http._tcp", Type: "URI", Data: RecordData{Priority: 10, Weight: 1, URI: "https://www.maison.lan/chemin?a=1&b=%20;c"}},
		{Name: "ancien", Type: "DNAME", Data: RecordData{Target: "nouveau"}},
		{Name: "ancien", Type: "A", Data: RecordData{IP: "10.0.0.1"}},
	}
	for _, in := range inputs {
		r, err := s.CreateRecord(ctx, z.ID, in)
		if err != nil {
			t.Fatalf("%+v: %v", in, err)
		}
		if r.Value == "" {
			t.Errorf("%s: no value", r.Type)
		}
		rr, err := ToRR(r.Name, z.Name, r.Type, 300, r.Data)
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("%s: %v", rr, err)
		}
		var back dns.Msg
		if err := back.Unpack(wire); err != nil {
			t.Fatalf("%s: %v", rr, err)
		}
		// What a client or another server gets is read back as the same record.
		again, ok := fromRR(back.Answer[0], z)
		if _, d, errs := normalize(again, z.Name); !ok || len(errs) > 0 || d != r.Data {
			t.Errorf("%s: read back as %+v (%v), want %+v", r.Type, d, errs, r.Data)
		}
	}
	// The backslash of the expression is one byte on the wire.
	recs, _ := s.Records(ctx, z.ID)
	for _, r := range recs {
		if r.Type == "NAPTR" && r.Data.Regexp != "" && r.Data.Regexp != inputs[4].Data.Regexp {
			t.Errorf("regexp: %q", r.Data.Regexp)
		}
		if r.Type == "TLSA" && r.Data.MatchingType == 1 && r.Data.Certificate != sha256hex {
			t.Errorf("certificate: %q", r.Data.Certificate)
		}
	}
	text, err := s.Export(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	z2, _ := s.CreateZone(ctx, ZoneInput{Name: "copie.lan"})
	res, err := s.Import(ctx, z2.ID, strings.ReplaceAll(text, "maison.lan", "copie.lan"), false)
	if err != nil || res.Imported != len(inputs) {
		t.Fatalf("import: %+v %v\n%s", res, err, text)
	}
}

func TestMoreTypesValidation(t *testing.T) {
	bad := []struct {
		in    RecordInput
		field string
	}{
		{RecordInput{Type: "TLSA", Data: RecordData{Usage: 4, Certificate: "00"}}, "data.usage"},
		{RecordInput{Type: "TLSA", Data: RecordData{Selector: 2, Certificate: "00"}}, "data.selector"},
		{RecordInput{Type: "TLSA", Data: RecordData{MatchingType: 3, Certificate: "00"}}, "data.matchingType"},
		{RecordInput{Type: "TLSA", Data: RecordData{MatchingType: 1, Certificate: "00"}}, "data.certificate"},
		{RecordInput{Type: "TLSA", Data: RecordData{MatchingType: 2, Certificate: sha256hex}}, "data.certificate"},
		{RecordInput{Type: "TLSA", Data: RecordData{Certificate: "xyz"}}, "data.certificate"},
		{RecordInput{Type: "TLSA", Data: RecordData{Certificate: strings.Repeat("00", maxTLSABytes+1)}}, "data.certificate"},
		{RecordInput{Type: "SSHFP", Data: RecordData{Algorithm: 5, FingerprintType: 2, Fingerprint: sha256hex}}, "data.algorithm"},
		{RecordInput{Type: "SSHFP", Data: RecordData{Algorithm: 4, Fingerprint: sha256hex}}, "data.fingerprintType"},
		{RecordInput{Type: "SSHFP", Data: RecordData{Algorithm: 4, FingerprintType: 1, Fingerprint: sha256hex}}, "data.fingerprint"},
		{RecordInput{Type: "NAPTR", Data: RecordData{NaptrFlags: "U!"}}, "data.naptrFlags"},
		{RecordInput{Type: "NAPTR", Data: RecordData{Regexp: "é"}}, "data.regexp"},
		{RecordInput{Type: "NAPTR", Data: RecordData{Regexp: "!a!b!", Replacement: "x"}}, "data.replacement"},
		{RecordInput{Type: "URI", Data: RecordData{}}, "data.uri"},
		{RecordInput{Type: "URI", Data: RecordData{URI: "www.maison.lan"}}, "data.uri"},
		{RecordInput{Type: "URI", Data: RecordData{URI: "https://a/" + strings.Repeat("b", 255)}}, "data.uri"},
		{RecordInput{Name: "a", Type: "DNAME", Data: RecordData{Target: "a"}}, "data.target"},
		{RecordInput{Name: "a", Type: "DNAME", Data: RecordData{Target: "b.a"}}, "data.target"},
		{RecordInput{Name: "*.a", Type: "DNAME", Data: RecordData{Target: "b"}}, "name"},
	}
	for _, c := range bad {
		if _, _, errs := normalize(c.in, "maison.lan"); errs[c.field] == "" {
			t.Errorf("%s %+v accepted (%v)", c.in.Type, c.in.Data, errs)
		}
	}
}

// A DNAME redirects the names below its own: nothing may be there, whichever
// comes first, by hand, by an import or by a dynamic update.
func TestDNAMETree(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	z, _ := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	add := func(name, typ string, d RecordData) (*Record, error) {
		return s.CreateRecord(ctx, z.ID, RecordInput{Name: name, Type: typ, Data: d})
	}
	a := RecordData{IP: "10.0.0.1"}
	if _, err := add("ancien", "DNAME", RecordData{Target: "nouveau"}); err != nil {
		t.Fatal(err)
	}
	below, err := add("x.y.site_b", "A", a)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, typ string
		d         RecordData
	}{
		{"nas.ancien", "A", a},
		{"a.b.ancien", "TXT", RecordData{Text: "x"}},
		{"ancien", "DNAME", RecordData{Target: "autre"}},
		{"ancien", "CNAME", RecordData{Target: "autre"}},
		{"ancien", "NS", RecordData{Host: "ns"}},
		{"site_b", "DNAME", RecordData{Target: "autre"}},
		{"@", "DNAME", RecordData{Target: "autre.lan."}},
	} {
		if _, err := add(c.name, c.typ, c.d); err == nil {
			t.Errorf("%s %s accepted", c.name, c.typ)
		}
	}
	// "_" is no wildcard of the search: this name is not above x.y.site_b.
	if _, err := add("site-b", "DNAME", RecordData{Target: "autre"}); err != nil {
		t.Errorf("site-b: %v", err)
	}
	if _, err := s.UpdateRecord(ctx, z.ID, below.ID, RecordInput{Name: "x.ancien", Type: "A", Data: a}); err == nil {
		t.Error("record moved below a DNAME")
	}

	res, err := s.Import(ctx, z.ID, "nas.ancien A 10.0.0.2\nsite_b DNAME autre\nlibre DNAME autre\nq.libre A 10.0.0.3\nok A 10.0.0.4\n", false)
	if err != nil || res.Imported != 2 {
		t.Errorf("import: %+v %v", res, err)
	}

	up := func(lines ...string) int {
		var rrs []dns.RR
		for _, l := range lines {
			del := strings.HasPrefix(l, "-")
			rr, err := dns.NewRR(strings.TrimPrefix(l, "-"))
			if err != nil {
				t.Fatal(err)
			}
			if del {
				rr.Header().Class, rr.Header().Ttl = dns.ClassNONE, 0
			}
			rrs = append(rrs, rr)
		}
		r, err := s.ApplyUpdate(ctx, z.ID, nil, rrs, func(string, string) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		return r.Rcode
	}
	if rc := up("nas.ancien.maison.lan. 300 A 10.0.0.9"); rc != dns.RcodeRefused {
		t.Errorf("update below a DNAME: %d", rc)
	}
	if rc := up("site_b.maison.lan. 300 DNAME autre.lan."); rc != dns.RcodeRefused {
		t.Errorf("DNAME above records: %d", rc)
	}
	// In one update: the record below goes, then the DNAME comes; the second
	// DNAME of a name replaces the first.
	if rc := up("-x.y.site_b.maison.lan. 0 A 10.0.0.1", "site_b.maison.lan. 300 DNAME autre.lan.", "ancien.maison.lan. 300 DNAME autre.lan."); rc != 0 {
		t.Errorf("replacement: %d", rc)
	}
	recs, _ := s.Records(ctx, z.ID)
	n := 0
	for _, r := range recs {
		if r.Type == "DNAME" && r.Data.Target == "autre.lan." {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d DNAME to autre.lan., want 2", n)
	}
}
