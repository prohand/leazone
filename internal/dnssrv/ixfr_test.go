package dnssrv

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

// What is remembered of the transfers is bounded, and the oldest goes first.
func TestSentCopiesBounded(t *testing.T) {
	h := zoneHolder{client: mustAddr("192.0.2.1")}
	content := func(serial, n int) (*dns.SOA, map[string]dns.RR) {
		soa := mustRR(t, fmt.Sprintf("a.lan. 300 IN SOA ns. h. %d 1 1 1 1", serial)).(*dns.SOA)
		m := map[string]dns.RR{}
		for i := range n {
			m[fmt.Sprint(serial, " ", i)] = soa
		}
		return soa, m
	}
	var s sentCopies
	for i := 1; i <= maxSentCopies+2; i++ {
		soa, m := content(i, 3)
		s.add("a.lan.", soa, m, h)
		s.add("a.lan.", soa, m, h) // the same again takes no room
	}
	if len(s.list) != maxSentCopies || s.find("a.lan.", 2, h) != nil || s.find("a.lan.", 3, h) == nil {
		t.Fatalf("%d contents of one zone", len(s.list))
	}
	if s.find("a.lan.", 3, zoneHolder{client: h.client, key: "k"}) != nil || s.find("b.lan.", 3, h) != nil {
		t.Fatal("found for another secondary, or another zone")
	}
	for i := range 4 {
		soa, m := content(100+i, maxSentRecords/2-10)
		s.add(fmt.Sprintf("big%d.lan.", i), soa, m, h)
	}
	records := 0
	for _, c := range s.list {
		records += len(c.rrs)
	}
	if records > maxSentRecords || s.find("big3.lan.", 103, h) == nil || s.find("big0.lan.", 100, h) != nil {
		t.Fatalf("%d records kept", records)
	}
	soa, m := content(200, maxSentRecords/2+1)
	s.add("huge.lan.", soa, m, h)
	if s.find("huge.lan.", 200, h) != nil || s.find("big3.lan.", 103, h) == nil {
		t.Fatal("a huge zone pushed the others out")
	}
	s.keep(map[string]transferRule{"big3.lan.": {}})
	if len(s.list) != 1 {
		t.Fatal("zones no longer copied are kept")
	}
}
