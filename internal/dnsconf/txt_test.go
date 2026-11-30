package dnsconf

import (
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
