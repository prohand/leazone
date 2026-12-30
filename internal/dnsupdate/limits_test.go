package dnsupdate

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dnsconf"
)

// The NS records of the zone are out of reach, whatever the change.
func TestUpdateKeepsZoneNS(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.dns.CreateRecord(ctx, e.zone.ID, dnsconf.RecordInput{Name: "@", Type: "NS", Data: dnsconf.RecordData{Host: "ns1"}}); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		t.Helper()
		if ns := e.records("@", "NS"); len(ns) != 1 || ns[0].Data.Host != "ns1.maison.lan." {
			t.Fatalf("%s: NS %+v", what, ns)
		}
	}
	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, "maison.lan. 300 IN NS ns.evil.example.")})
	m.Remove([]dns.RR{rr(t, "maison.lan. 0 IN NS ns1.maison.lan.")})
	wantRcode(t, e.full256(m), dns.RcodeRefused, "replace")
	check("replace")
	m = update("maison.lan")
	m.Remove([]dns.RR{rr(t, "maison.lan. 0 IN NS ns1.maison.lan.")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "delete one")
	check("delete one")
	// Sent again as it is: nothing to change.
	m = update("maison.lan")
	m.Insert([]dns.RR{rr(t, "maison.lan. 300 IN NS ns1.maison.lan.")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "same NS")
	check("same NS")
	// A type without a name is not "every type".
	m = update("maison.lan")
	m.Ns = append(m.Ns, &dns.RFC3597{Hdr: dns.RR_Header{Name: "maison.lan.", Rrtype: 65400, Class: dns.ClassANY}})
	m.Ns = append(m.Ns, &dns.RFC3597{Hdr: dns.RR_Header{Name: "www.maison.lan.", Rrtype: 65400, Class: dns.ClassANY}})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "unknown type")
	check("unknown type")
	if len(e.records("www", "A")) != 1 {
		t.Fatal("unknown type: www deleted")
	}
	m = update("maison.lan")
	m.Answer = append(m.Answer, &dns.RFC3597{Hdr: dns.RR_Header{Name: "www.maison.lan.", Rrtype: 65400, Class: dns.ClassANY}})
	wantRcode(t, e.full256(m), dns.RcodeNXRrset, "prerequisite on an unknown type")
}

// A key limited to names needs the NS type to delegate one of them.
func TestKeyNSNeedsType(t *testing.T) {
	for _, c := range []struct {
		names, types []string
		want         bool
	}{
		{nil, nil, true}, {[]string{"k8s"}, nil, false}, {[]string{"k8s"}, []string{"NS"}, true}, {[]string{"k8s"}, []string{"A"}, false},
	} {
		k := &Key{Names: c.names, Types: c.types}
		if c.types == nil && k.Allows("k8s", "DNAME") != c.want {
			t.Errorf("names %v: DNAME allowed = %v", c.names, !c.want)
		}
		if k.Allows("k8s", "NS") != c.want {
			t.Errorf("%+v: want %v", c, c.want)
		}
	}
	if k := (&Key{Names: []string{"k8s"}}); !k.Allows("k8s", "A") {
		t.Error("the other types stay allowed")
	}
}

func TestUpdateNameLimit(t *testing.T) {
	e := newEnv(t)
	add := func(from, n, rcode int) {
		t.Helper()
		m := update("maison.lan")
		for i := range n {
			m.Ns = append(m.Ns, rr(t, fmt.Sprintf("_acme-challenge.maison.lan. 60 IN TXT \"%d\"", from+i)))
		}
		if got := e.h.Update(context.Background(), "acme.maison.lan.", m, netip.MustParseAddr("192.0.2.1")); got != rcode {
			t.Fatalf("records from %d: rcode %s", from, dns.RcodeToString[got])
		}
	}
	add(0, dnsconf.MaxNameRecords, dns.RcodeSuccess)
	add(9000, 1, dns.RcodeRefused)
	if n := len(e.records("_acme-challenge", "TXT")); n != dnsconf.MaxNameRecords {
		t.Fatalf("%d records", n)
	}
}

// What a client chooses does not make new throttle keys, and a flood of
// accepted updates is grouped, each entry bounded.
func TestUpdateAuditBounded(t *testing.T) {
	throttles := map[string]int{}
	var last audit.Entry
	e := newEnv(t, func(h *Handler) {
		h.Audit = func(_ context.Context, en audit.Entry, throttle string) {
			throttles[throttle]++
			last = en
		}
	})
	send := func(key string, m *dns.Msg, rcode int, what string) {
		t.Helper()
		if got := e.h.Update(context.Background(), key, m, netip.MustParseAddr("192.0.2.1")); got != rcode {
			t.Fatalf("%s: rcode %s", what, dns.RcodeToString[got])
		}
	}
	for i := range 5 {
		send("full.", update(fmt.Sprintf("random%d.example", i)), dns.RcodeNotAuth, "unknown zone")
	}
	for i := range 5 {
		m := update("maison.lan")
		m.Insert([]dns.RR{rr(t, fmt.Sprintf("n%d.maison.lan. 60 IN A 10.0.0.1", i))})
		send("acme.maison.lan.", m, dns.RcodeRefused, "name not allowed")
	}
	if len(throttles) != 2 || throttles[""] != 0 {
		t.Fatalf("throttle keys: %v", throttles)
	}
	m := update("maison.lan")
	for i := range 15 {
		m.Ns = append(m.Ns, rr(t, fmt.Sprintf("big.maison.lan. 60 IN TXT \"%d\" \"%s\"", i, strings.Repeat("x", 50))))
	}
	for i := range 15 {
		m.Ns = append(m.Ns, rr(t, fmt.Sprintf("h%d.maison.lan. 60 IN A 10.0.0.1", i)))
	}
	send("full.", m, dns.RcodeSuccess, "large update")
	if got := last.Details["changes"].([]string); len(got) != auditChanges || last.Details["changeCount"] != 30 || throttles[""] != 1 {
		t.Fatalf("entry: %+v, keys %v", last.Details, throttles)
	}

	h, now := &Handler{}, time.Now()
	n := 0
	for range 1000 {
		if h.detailed("k.", now) {
			n++
		}
	}
	if n != auditBurst || h.detailed("k.", now.Add(time.Second)) || !h.detailed("k.", now.Add(time.Minute)) || !h.detailed("other.", now) {
		t.Fatalf("%d entries at once", n)
	}
}
