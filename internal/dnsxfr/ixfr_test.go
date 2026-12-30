package dnsxfr

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnssrv"
)

// What an update accepts from the other server: anything that does not fit the
// copy exactly is refused, and the caller copies the whole zone.
func TestUpdate(t *testing.T) {
	s7, s8, s9 := soa(t, 7), soa(t, 8), soa(t, 9)
	a, b, c := rr(t, "a.maison.lan. 300 IN A 192.0.2.1"), rr(t, "b.maison.lan. 300 IN A 192.0.2.2"), rr(t, "c.maison.lan. 300 IN A 192.0.2.3")
	bTTL := rr(t, "b.maison.lan. 60 IN A 192.0.2.2")
	upper := rr(t, "B.Maison.LAN. 300 IN A 192.0.2.2")
	held := []dns.RR{s7, a, b}
	one := func(rrs ...dns.RR) []msg { return []msg{{rrs: rrs}} }
	split := func(rrs ...dns.RR) (out []msg) {
		for _, r := range rrs {
			out = append(out, msg{rrs: []dns.RR{r}})
		}
		return out
	}
	quick := Limits{Bytes: 1 << 20, Records: 100, Time: time.Second}
	for _, x := range []struct {
		name string
		k    *dnssrv.TSIGKey
		msgs []msg
		lim  Limits
		want []dns.RR // nil = refused
	}{
		{"nothing new", nil, one(s7), quick, held},
		{"one version", nil, one(s8, s7, b, s8, c, s8), quick, []dns.RR{s8, a, c}},
		{"one record per message", nil, split(s8, s7, b, s8, c, s8), quick, []dns.RR{s8, a, c}},
		{"signed", key, split(s8, s7, b, s8, c, s8), quick, []dns.RR{s8, a, c}},
		{"two versions", nil, one(s9, s7, b, s8, c, s8, c, s9, b, s9), quick, []dns.RR{s9, a, b}},
		{"only a new serial", nil, one(s8, s7, s8, s8), quick, []dns.RR{s8, a, b}},
		{"other case of the owner", nil, one(s8, s7, upper, s8, s8), quick, []dns.RR{s8, a}},
		{"whole zone", nil, one(s8, a, c, s8), quick, []dns.RR{s8, a, c}},
		{"whole empty zone", nil, one(s8, s8), quick, []dns.RR{s8}},
		{"removes what is not held", nil, one(s8, s7, c, s8, s8), quick, nil},
		{"removes with another TTL", nil, one(s8, s7, bTTL, s8, s8), quick, nil},
		{"adds what is held", nil, one(s8, s7, s8, b, s8), quick, nil},
		{"from another serial", nil, one(s9, s8, s9, c, s9), quick, nil},
		{"goes past the end", nil, one(s8, s7, s9, c, s8), quick, nil},
		{"jump between two versions", nil, one(s9, s7, b, s8, c, s7, c, s9, s9), quick, nil},
		{"records after the end", nil, one(s8, s7, b, s8, c, s8, a), quick, nil},
		{"older", nil, one(soa(t, 6)), quick, nil},
		{"not known", nil, []msg{{rcode: dns.RcodeNotImplemented}}, quick, nil},
		{"SOA alone", nil, one(s8), quick, nil},
		{"end not signed", key, []msg{{rrs: []dns.RR{s8, s7, b, s8}}, {rrs: []dns.RR{c, s8}, unsigned: true}}, quick, nil},
		{"too many records", nil, one(s8, s7, s8, c, rr(t, "d.maison.lan. 300 IN A 192.0.2.4"), s8), Limits{1 << 20, 4, time.Second}, nil},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			got, _, err := Update(context.Background(), fakeServer(t, x.k, x.msgs), zone, x.k, x.lim, held)
			if x.want == nil {
				if err == nil {
					t.Fatalf("accepted: %v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			text := func(l []dns.RR) string {
				var out []string
				for _, r := range l[1:] {
					out = append(out, r.String())
				}
				slices.Sort(out)
				return l[0].String() + "\n" + strings.Join(out, "\n")
			}
			if text(got) != text(x.want) {
				t.Errorf("got\n%s\nwant\n%s", text(got), text(x.want))
			}
		})
	}
}

// The text of some records takes seconds to make: the primary chooses them, it
// must not hold the work on the copy.
func TestUpdateSlowRecords(t *testing.T) {
	s7, s8 := soa(t, 7), soa(t, 8)
	held := []dns.RR{s7}
	for _, o := range []string{"a", "b", "c"} {
		n := &dns.NSEC{Hdr: dns.RR_Header{Name: o + ".maison.lan.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: "b.maison.lan."}
		for i := 1; i < 65535; i++ {
			n.TypeBitMap = append(n.TypeBitMap, uint16(i))
		}
		held = append(held, n)
	}
	start := time.Now()
	rrs, _, err := Update(context.Background(), fakeServer(t, nil, []msg{{rrs: []dns.RR{s8, s7, s8, s8}}}), zone, nil, DefaultLimits, held)
	if err != nil || len(rrs) != len(held) {
		t.Fatal(len(rrs), err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}
