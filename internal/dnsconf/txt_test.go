package dnsconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The TXT text is stored as typed: backslashes, quotes and long texts
// reach the wire unchanged, and survive an export and a re-import.
func TestTXTRawText(t *testing.T) {
	long := strings.Repeat(`ab\"`, 80) // 320 bytes, escapes across the 255-byte cut
	for _, text := range []string{`path=C:\temp\new`, `\065`, `fin\`, `dit "bonjour"`, "tab\there", long} {
		rr, err := ToRR("t", "maison.lan", "TXT", 300, RecordData{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		m.SetQuestion("t.maison.lan.", dns.TypeTXT)
		m.Answer = []dns.RR{rr}
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		var got dns.Msg
		if err := got.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		// Raw bytes on the wire: each character-string, in order.
		var raw []string
		for _, s := range got.Answer[0].(*dns.TXT).Txt {
			raw = append(raw, unescapeTXT(s))
		}
		if strings.Join(raw, "") != text {
			t.Fatalf("wire text %q, want %q", strings.Join(raw, ""), text)
		}
		for _, s := range raw {
			if len(s) > 255 {
				t.Fatalf("character-string of %d bytes", len(s))
			}
		}
		// Export then import (zone file).
		rrs, _, errs := ParseZoneLenient(rr.String()+"\n", "maison.lan", 300)
		if len(errs) > 0 || len(rrs) != 1 {
			t.Fatalf("%q: export not parsed: %v", text, errs)
		}
		in, ok := fromRR(rrs[0], &Zone{Name: "maison.lan", TTL: 300})
		if !ok || in.Data.Text != text {
			t.Fatalf("re-imported text %q, want %q", in.Data.Text, text)
		}
	}
}

// olderData is RecordData as an earlier version knows it.
type olderData struct {
	Text string `json:"text,omitempty"`
}

// A TXT with several strings keeps them, to the byte, whatever way it comes in
// or goes out.
func TestTXTStringsKept(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	all := func(string, string) bool { return true }
	stored := func(id string) string {
		var raw string
		if err := s.db.QueryRowContext(ctx, `SELECT data FROM records WHERE id = ?`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	parts := func(rr dns.RR) []string {
		var out []string
		for _, p := range rr.(*dns.TXT).Txt {
			out = append(out, unescapeTXT(p))
		}
		return out
	}
	long := strings.Repeat("é", 200) // 400 bytes, cut inside a letter
	for i, c := range []struct {
		parts []string
		plain bool // the text is enough
	}{
		{[]string{"txtvers=1", "rp=ipp/print", "note=Bureau du 1er étage"}, false},
		{[]string{"", ""}, false},
		{[]string{"a", ""}, false},
		{[]string{`a" "b`, `c\`, "tab\t", ";"}, false},
		{[]string{"\x00\xff\xfe", "\xc3", "\xa9"}, false},
		{[]string{"\xff"}, false},
		{[]string{long[:255], long[255:]}, true},
		{[]string{long[:254], long[254:]}, false},
		{[]string{"v=spf1 -all"}, true},
		{[]string{""}, true},
	} {
		name := fmt.Sprintf("t%d.maison.lan.", i)
		rr := &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: wireTXT(c.parts)}
		// As received from the network.
		buf := make([]byte, 1024)
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := dns.UnpackRR(buf[:n], 0)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := s.ApplyUpdate(ctx, z.ID, nil, []dns.RR{got}, all); err != nil || len(res.Changes) != 1 {
			t.Fatalf("%q: update: %+v %v", c.parts, res, err)
		}
		recs, err := s.queryRecords(ctx, z, `WHERE zone_id = ? AND name = ?`, z.ID, fmt.Sprintf("t%d", i))
		if err != nil || len(recs) != 1 {
			t.Fatal(recs, err)
		}
		r := recs[0]
		out, err := ToRR(r.Name, z.Name, r.Type, 60, r.Data)
		if err != nil || !slices.Equal(parts(out), c.parts) {
			t.Fatalf("%q served as %q (%v)", c.parts, parts(out), err)
		}
		raw := stored(r.ID)
		if c.plain != !strings.Contains(raw, "strings") {
			t.Errorf("%q stored as %s", c.parts, raw)
		}
		// An earlier version reads the row and serves the same text.
		var older olderData
		if err := json.Unmarshal([]byte(raw), &older); err != nil || older.Text != validText(strings.Join(c.parts, "")) {
			t.Errorf("%q: an earlier version reads %q (%v)", c.parts, older.Text, err)
		}
		// Saved again without a change, or by a client that only knows the text.
		var data RecordData
		back, _ := json.Marshal(r.Data)
		if err := json.Unmarshal(back, &data); err != nil {
			t.Fatal(err)
		}
		for _, d := range []RecordData{data, {Text: data.Text}, {Text: data.Text, Strings: data.Strings}} {
			if _, err := s.UpdateRecord(ctx, z.ID, r.ID, RecordInput{Name: r.Name, Type: "TXT", TTL: r.TTL, Data: d}); err != nil {
				t.Fatalf("%q: saved again: %v", c.parts, err)
			}
			if now := stored(r.ID); now != raw {
				t.Fatalf("%q: saved again: %s, was %s", c.parts, now, raw)
			}
		}
		// Not the same strings: another record. The same ones: this one.
		gone := func(p []string) int {
			d := &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassNONE}, Txt: wireTXT(p)}
			res, err := s.ApplyUpdate(ctx, z.ID, nil, []dns.RR{d}, all)
			if err != nil {
				t.Fatal(err)
			}
			return len(res.Changes)
		}
		if n := gone(append([]string{""}, c.parts...)); n != 0 {
			t.Errorf("%q deleted with other strings", c.parts)
		}
		file, err := s.Export(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n := gone(c.parts); n != 1 {
			t.Errorf("%q not deleted", c.parts)
		}
		if res, err := s.Import(ctx, z.ID, file, true); err != nil || res.Imported != 1 {
			t.Fatalf("%q: import: %+v %v\n%s", c.parts, res, err, file)
		}
		if recs, _ = s.Records(ctx, z.ID); stored(recs[0].ID) != raw {
			t.Errorf("%q: imported as %s, was %s", c.parts, stored(recs[0].ID), raw)
		}
		if n := gone(c.parts); n != 1 {
			t.Errorf("%q not deleted after the import", c.parts)
		}
	}
}

// The text and the strings of a TXT say the same thing: which one is read.
func TestTXTTextOrStrings(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	const two = `"a=1" "b=2"`
	in := func(d RecordData) RecordInput { return RecordInput{Name: "t", Type: "TXT", Data: d} }
	for _, bad := range []RecordData{{Text: "x", Strings: two}, {Strings: `"a`}, {Strings: `a\`},
		{Strings: strings.Repeat("a ", maxTXTStrings+1)}, {Strings: strings.Repeat("a", maxTXT+1)}} {
		var errs Validation
		if _, err := s.CreateRecord(ctx, z.ID, in(bad)); !errors.As(err, &errs) || errs["data.strings"] == "" {
			t.Errorf("%.40q %.40q accepted: %v", bad.Text, bad.Strings, err)
		}
	}
	r, err := s.CreateRecord(ctx, z.ID, in(RecordData{Strings: " a=1\n\"b=2\" "}))
	if err != nil || r.Data != (RecordData{Text: "a=1b=2", Strings: two}) || r.Value != two {
		t.Fatalf("%+v %v", r, err)
	}
	for _, c := range []struct{ sent, want RecordData }{
		{RecordData{Text: "a=1b=3", Strings: two}, RecordData{Text: "a=1b=3"}}, // strings sent back as they were
		{RecordData{Text: "a=1b=3"}, RecordData{Text: "a=1b=3"}},
		{RecordData{Text: "a=1b=2", Strings: `"a=1b" "=2"`}, RecordData{Text: "a=1b=2", Strings: `"a=1b" "=2"`}},
		{RecordData{Text: "a=1b=2", Strings: `a c`}, RecordData{Text: "ac", Strings: `"a" "c"`}}, // text sent back as it was
		{RecordData{Strings: `"a=1b=2"`}, RecordData{Text: "a=1b=2"}},                            // joined on purpose
	} {
		if _, err := s.UpdateRecord(ctx, z.ID, r.ID, in(RecordData{Strings: two})); err != nil {
			t.Fatal(err)
		}
		got, err := s.UpdateRecord(ctx, z.ID, r.ID, in(c.sent))
		if err != nil || got.Data != c.want {
			t.Errorf("%+v gives %+v (%v), want %+v", c.sent, got, err, c.want)
		}
	}
	if _, err := s.UpdateRecord(ctx, z.ID, r.ID, in(RecordData{Text: "x", Strings: `"y" "z"`})); err == nil {
		t.Error("two different changes accepted")
	}
	// Written by an earlier version next to strings it does not know.
	if p := txtParts(RecordData{Text: "new", Strings: two}); !slices.Equal(p, []string{"new"}) {
		t.Errorf("%q", p)
	}
}
