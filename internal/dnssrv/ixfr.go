package dnssrv

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// Incremental transfers (IXFR, RFC 1995).
//
// A serial alone does not tell what a secondary holds: DHCP records and the
// signatures change before the serial is raised, the two nodes of a cluster
// may differ for a moment, and nothing is known of what was sent before a
// start. Differences from the wrong content would leave the secondary wrong
// until its next whole copy, without anybody noticing. So they are only given
// from a content that this server sent itself to that same client under that
// serial. In any other case it gets the whole zone.

const (
	// maxSentCopies is how many contents are remembered for a zone: a
	// secondary that missed more changes copies the whole zone.
	maxSentCopies = 4
	// maxSentRecords bounds the memory of all of them, in records.
	maxSentRecords = 200_000
	// maxSentClients is for one content; the others get whole zones.
	maxSentClients = 64
)

// zoneHolder is a secondary: several of them may share an address.
type zoneHolder struct {
	client netip.Addr
	key    string // TSIG key id
}

type sentCopy struct {
	zone string
	soa  *dns.SOA
	rrs  map[string]dns.RR   // without the SOA
	to   map[zoneHolder]bool // false: it may hold another content with this serial
}

// sentCopies remembers what was sent, oldest first.
type sentCopies struct {
	mu   sync.Mutex
	list []*sentCopy
	// forgotten holds, for each zone, the newest serial of a content that is no
	// longer in list, or never was: who holds it is not known.
	forgotten map[string]uint32
}

func (s *sentCopies) forget(zone string, serial uint32) {
	if s.forgotten == nil {
		s.forgotten = map[string]uint32{}
	}
	if old, ok := s.forgotten[zone]; !ok || SerialNewer(serial, old) {
		s.forgotten[zone] = serial
	}
}

// RRKey tells two records apart, whatever the case of the owner. It is the wire
// form: the text of some records is very slow to make, and a server chooses
// what it sends to its secondaries.
func RRKey(rr dns.RR) string {
	c := dns.Copy(rr)
	c.Header().Name = strings.ToLower(c.Header().Name)
	b := make([]byte, dns.Len(c)+1)
	n, err := dns.PackRR(c, b, 0, nil, false)
	if err != nil { // never a record that came from the network
		return fmt.Sprintf("%v %p", err, rr)
	}
	return string(b[:n])
}

// recordMap indexes the records of a transfer, SOA left out.
func recordMap(rrs []dns.RR) map[string]dns.RR {
	m := make(map[string]dns.RR, len(rrs))
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeSOA {
			m[RRKey(rr)] = rr
		}
	}
	return m
}

func sameRecords(a, b map[string]dns.RR) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// add remembers that h now holds these records.
func (s *sentCopies) add(zone string, soa *dns.SOA, rrs map[string]dns.RR, h zoneHolder) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Several secondaries may share an address: one may hold what was sent
	// before with this serial, and another one what is sent now.
	old, ok := s.forgotten[zone]
	sure := !ok || SerialNewer(soa.Serial, old)
	for _, c := range s.list {
		if _, had := c.to[h]; had && c.zone == zone && c.soa.Serial == soa.Serial && !sameRecords(c.rrs, rrs) {
			c.to[h], sure = false, false
		}
	}
	if len(rrs) > maxSentRecords/2 {
		s.forget(zone, soa.Serial)
		return // it would push out all the others
	}
	i := slices.IndexFunc(s.list, func(c *sentCopy) bool {
		return c.zone == zone && c.soa.Serial == soa.Serial && sameRecords(c.rrs, rrs)
	})
	if i < 0 {
		s.list = append(s.list, &sentCopy{zone: zone, soa: soa, rrs: rrs, to: map[zoneHolder]bool{}})
		i = len(s.list) - 1
	}
	c := s.list[i]
	if _, had := c.to[h]; !had && len(c.to) < maxSentClients {
		c.to[h] = sure
	} else if !had {
		s.forget(zone, soa.Serial)
	}
	ofZone, records := 0, 0
	for i := len(s.list) - 1; i >= 0; i-- { // the newest ones stay
		c := s.list[i]
		records += len(c.rrs)
		if c.zone == zone {
			ofZone++
		}
		if records > maxSentRecords || c.zone == zone && ofZone > maxSentCopies {
			records -= len(c.rrs)
			s.forget(c.zone, c.soa.Serial)
			s.list = slices.Delete(s.list, i, i+1)
		}
	}
}

// find returns what h holds with this serial, nil when it is not known, or
// when it was sent several contents under it.
func (s *sentCopies) find(zone string, serial uint32, h zoneHolder) *sentCopy {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.zone == zone && c.soa.Serial == serial && c.to[h] {
			return c
		}
	}
	return nil
}

// keep forgets the zones that are no longer copied by anybody.
func (s *sentCopies) keep(rules map[string]transferRule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = slices.DeleteFunc(s.list, func(c *sentCopy) bool { _, ok := rules[c.zone]; return !ok })
	maps.DeleteFunc(s.forgotten, func(zone string, _ uint32) bool { _, ok := rules[zone]; return !ok })
}

// differences lists what leads from old to the records now: the new SOA, the
// old one and what goes away, the new one and what comes, the new one again.
// nil when the whole zone is not longer.
func differences(old *sentCopy, soa *dns.SOA, now map[string]dns.RR) []dns.RR {
	out := []dns.RR{soa, old.soa}
	for k, rr := range old.rrs {
		if _, ok := now[k]; !ok {
			out = append(out, rr)
		}
	}
	out = append(out, soa)
	for k, rr := range now {
		if _, ok := old.rrs[k]; !ok {
			out = append(out, rr)
		}
	}
	if len(out) > len(now) {
		return nil
	}
	return append(out, soa)
}
