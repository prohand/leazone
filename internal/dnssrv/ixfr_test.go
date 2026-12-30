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

// Two secondaries behind one address that hold different contents with the same
// serial never get differences for it, even once one of them is forgotten.
func TestSentCopiesSameSerial(t *testing.T) {
	shared, other := zoneHolder{client: mustAddr("192.0.2.1")}, zoneHolder{client: mustAddr("192.0.2.2")}
	content := func(serial, n int) (*dns.SOA, map[string]dns.RR) {
		m := map[string]dns.RR{}
		for i := range n {
			m[fmt.Sprint(i)] = nil
		}
		return mustRR(t, fmt.Sprintf("a.lan. 300 IN SOA ns. h. %d 1 1 1 1", serial)).(*dns.SOA), m
	}
	for name, second := range map[string]int{"small": 3, "too large to keep": maxSentRecords/2 + 1} {
		var s sentCopies
		add := func(serial, n int, h zoneHolder) {
			soa, m := content(serial, n)
			s.add("a.lan.", soa, m, h)
		}
		add(5, 2, shared)
		add(5, second, shared)
		for serial := 6; serial < 6+maxSentCopies-1; serial++ {
			if s.find("a.lan.", 5, shared) != nil {
				t.Errorf("%s: differences from one of two contents", name)
			}
			add(serial, serial, other)
		}
		if s.find("a.lan.", 5, shared) != nil {
			t.Errorf("%s: differences from one of two contents, the other forgotten", name)
		}
	}
	// The first content is forgotten before the second secondary comes.
	var s sentCopies
	for n := range maxSentCopies + 1 {
		soa, m := content(5, n+1)
		h := other
		if n == 0 {
			h = shared
		}
		s.add("a.lan.", soa, m, h)
	}
	soa, m := content(5, 9)
	s.add("a.lan.", soa, m, shared)
	if s.find("a.lan.", 5, shared) != nil {
		t.Error("differences from the second content, sent after the first was forgotten")
	}
	soa, m = content(6, 9)
	s.add("a.lan.", soa, m, shared)
	if s.find("a.lan.", 6, shared) == nil {
		t.Error("no differences from the next serial")
	}
}
