package dnsconf

import (
	"encoding/json"

	"github.com/miekg/dns"
)

// Refused is a record that an import leaves out, and why.
type Refused struct{ Name, Type, Reason string }

// CheckImport tells what Import would do with records in a new zone: those it
// takes, those it refuses, and those of a type Leazone does not have (the SOA,
// made by the zone itself, is in none of them). A preview can so show the same
// numbers as the import.
func CheckImport(rrs []dns.RR, zone string) (taken []dns.RR, refused []Refused, unknown []dns.RR) {
	z := &Zone{Name: zone}
	idx := &recordIndex{byName: map[string][]sibling{}}
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeSOA {
			continue
		}
		in, ok := fromRR(rr, z)
		if !ok {
			unknown = append(unknown, rr)
			continue
		}
		name, data, errs := normalize(in, zone)
		var err error
		if len(errs) > 0 {
			err = errs
		} else {
			raw, _ := json.Marshal(data)
			err = idx.add(newRecord{name: name, typ: in.Type, data: string(raw)})
		}
		if err != nil {
			refused = append(refused, Refused{Name: in.Name, Type: in.Type, Reason: humanErr(err)})
			continue
		}
		taken = append(taken, rr)
	}
	return taken, refused, unknown
}
