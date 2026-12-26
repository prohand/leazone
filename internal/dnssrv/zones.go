// Package dnssrv is the DNS server: authoritative answers for local zones,
// a cache, forwarding to upstream resolvers (UDP, TCP, DoT, DoH) with
// failover, and per-IP listeners reconciled at runtime.
package dnssrv

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
)

// zoneData is the in-memory content of one authoritative zone.
type zoneData struct {
	name  string // FQDN, lowercase
	soa   *dns.SOA
	rrs   map[string]map[uint16][]dns.RR // owner FQDN -> type -> records
	names map[string]bool                // existing names, including empty non-terminals
	sec   *signedZone                    // nil = not signed
	// expires is set for a secondary zone only: when it stops answering
	// (unix seconds).
	expires *atomic.Int64
}

// zoneSet is an immutable snapshot of all local zones.
type zoneSet struct {
	zones map[string]*zoneData
}

// signing is the DNSSEC input of buildZones (nil = no signing).
type signing struct {
	keys  map[string][]*dnssec.Key // by zone id
	nsec  map[string]string        // NSEC mode by zone id
	now   time.Time
	cache *sigCache
}

func buildZones(zones []*dnsconf.Zone, recs map[string][]*dnsconf.Record, sg *signing) *zoneSet {
	zs := &zoneSet{zones: map[string]*zoneData{}}
	for _, z := range zones {
		zd := &zoneData{name: dns.Fqdn(z.Name), soa: dnsconf.SOARecord(z), rrs: map[string]map[uint16][]dns.RR{}, names: map[string]bool{}}
		zd.add(zd.soa)
		for _, r := range recs[z.ID] {
			ttl := z.TTL
			if r.TTL != nil {
				ttl = *r.TTL
			}
			rr, err := dnsconf.ToRR(r.Name, z.Name, r.Type, ttl, r.Data)
			if err == nil {
				zd.add(rr)
			}
		}
		if len(zd.rrs[zd.name][dns.TypeNS]) == 0 {
			zd.add(dnsconf.DefaultNS(z))
		}
		if sg != nil && len(sg.keys[z.ID]) > 0 {
			zd.sign(sg.keys[z.ID], sg.nsec[z.ID] != "nsec", sg.now, sg.cache)
		}
		zs.zones[zd.name] = zd
	}
	return zs
}

func (z *zoneData) add(rr dns.RR) {
	owner := strings.ToLower(rr.Header().Name)
	rr.Header().Name = owner
	if z.rrs[owner] == nil {
		z.rrs[owner] = map[uint16][]dns.RR{}
	}
	t := rr.Header().Rrtype
	z.rrs[owner][t] = append(z.rrs[owner][t], rr)
	// Mark the owner and every ancestor up to the apex as existing
	// (empty non-terminals answer NODATA, not NXDOMAIN).
	for n := owner; n != "."; n = parentName(n) {
		z.names[n] = true
		if n == z.name {
			break
		}
	}
}

// find returns the zone with the longest suffix match for qname.
func (zs *zoneSet) find(qname string) *zoneData {
	if zs == nil {
		return nil
	}
	for n := qname; n != "."; n = parentName(n) {
		if z, ok := zs.zones[n]; ok {
			return z
		}
	}
	return nil
}

// zoneFor returns the zone that answers name/qtype: the longest suffix
// match, except for a DS at the apex of a local zone delegated from a local
// parent zone, which the parent answers (RFC 4035 §3.1.4.1).
func (zs *zoneSet) zoneFor(name string, qtype uint16) *zoneData {
	z := zs.find(name)
	if z == nil || qtype != dns.TypeDS || z.name != name || name == "." {
		return z
	}
	if p := zs.find(parentName(name)); p != nil && len(p.rrs[name][dns.TypeNS]) > 0 {
		return p
	}
	return z
}

func copyRRs(in []dns.RR, owner string) []dns.RR {
	out := make([]dns.RR, len(in))
	for i, rr := range in {
		c := dns.Copy(rr)
		if owner != "" {
			c.Header().Name = owner
		}
		out[i] = c
	}
	return out
}

func (z *zoneData) negativeSOA() dns.RR {
	soa := dns.Copy(z.soa).(*dns.SOA)
	if soa.Minttl < soa.Hdr.Ttl {
		soa.Hdr.Ttl = soa.Minttl
	}
	return soa
}

// authResult is what the zone lookup produced.
type authResult struct {
	msg        *dns.Msg
	cnameOut   string // CNAME target outside local zones that still needs resolving
	authorized bool
	referral   bool     // msg is a referral to a delegated sub-zone
	ref        *dns.Msg // referral to the sub-zone of a local zone where cnameOut is, else nil
	expired    bool     // the name is in a secondary zone without usable content
}

// end closes an answer whose alias leads to a delegated sub-zone that nobody
// is asked about: like an answer without an alias, it says who to ask. Without
// it, the client takes the target for a name without records.
func (r *authResult) end() {
	if r.ref != nil {
		r.msg.Ns, r.msg.Extra = append(r.msg.Ns, r.ref.Ns...), append(r.msg.Extra, r.ref.Extra...)
	}
}

// answer resolves qname/qtype inside the local zones. It follows CNAMEs
// across local zones (8 hops max). When a CNAME leaves the local zones, the
// external target is returned in cnameOut for the forwarder.
//
// With minimalANY, a query of type ANY gets a single RRset (RFC 8482):
// the full set of a name is a large answer for a small query, the base of
// reflection attacks.
func (zs *zoneSet) answer(qname string, qtype uint16, minimalANY bool) authResult {
	m := new(dns.Msg)
	m.Authoritative = true
	name := strings.ToLower(qname)
	seen := map[string]bool{}
	for hop := 0; hop < 8; hop++ {
		z := zs.zoneFor(name, qtype)
		if z == nil {
			if hop == 0 {
				return authResult{}
			}
			return authResult{msg: m, cnameOut: name, authorized: true}
		}
		if z.expired() {
			return authResult{msg: new(dns.Msg), authorized: true, expired: true}
		}
		// Delegation below the apex: referral, not authoritative.
		if ref := z.referral(name, qtype); ref != nil {
			if hop == 0 {
				ref.Authoritative = false
				return authResult{msg: ref, authorized: true, referral: true}
			}
			return authResult{msg: m, cnameOut: name, ref: ref, authorized: true}
		}
		// A DNAME above the name (only in secondary zones) redirects it.
		if d := z.dname(name); d != nil {
			target, ok := renamed(name, d)
			m.Answer = append(m.Answer, copyRRs([]dns.RR{d}, "")...)
			if !ok {
				m.Rcode = dns.RcodeYXDomain
				return authResult{msg: m, authorized: true}
			}
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: d.Hdr.Ttl}, Target: target})
			if seen[target] || qtype == dns.TypeCNAME || qtype == dns.TypeANY {
				return authResult{msg: m, authorized: true}
			}
			seen[target] = true
			name = target
			continue
		}
		owner := name
		sets, ok := z.rrs[name]
		exists := z.names[name]
		if !ok && !exists {
			// Wildcard: "*.<closest encloser>". It may be an empty
			// non-terminal ("a.*.zone" exists): no data then (RFC 4592 §2.2.2).
			if w := z.wildcardOwner(name); w != "" {
				sets, ok = z.rrs[w]
				exists = true
			}
		}
		if !ok {
			if exists {
				m.Ns = append(m.Ns, z.negativeSOA())
				return authResult{msg: m, authorized: true}
			}
			m.Rcode = dns.RcodeNameError
			m.Ns = append(m.Ns, z.negativeSOA())
			return authResult{msg: m, authorized: true}
		}
		if qtype == dns.TypeANY {
			if minimalANY {
				// The RRset of the lowest type (deterministic).
				var best uint16
				for t, s := range sets {
					if len(s) > 0 && (best == 0 || t < best) {
						best = t
					}
				}
				m.Answer = append(m.Answer, copyRRs(sets[best], owner)...)
				return authResult{msg: m, authorized: true}
			}
			for _, s := range sets {
				m.Answer = append(m.Answer, copyRRs(s, owner)...)
			}
			return authResult{msg: m, authorized: true}
		}
		if _, exact := z.rrs[name]; exact && z.sec != nil {
			// The DNSSEC records of a signed zone are asked for too.
			if s := z.sec.records(name, qtype); len(s) > 0 {
				m.Answer = append(m.Answer, s...)
				return authResult{msg: m, authorized: true}
			}
		}
		if s := sets[qtype]; len(s) > 0 {
			m.Answer = append(m.Answer, copyRRs(s, owner)...)
			return authResult{msg: m, authorized: true}
		}
		if c := sets[dns.TypeCNAME]; len(c) > 0 && qtype != dns.TypeCNAME {
			m.Answer = append(m.Answer, copyRRs(c, owner)...)
			target := strings.ToLower(c[0].(*dns.CNAME).Target)
			if seen[target] {
				return authResult{msg: m, authorized: true} // loop: stop here
			}
			seen[target] = true
			name = target
			continue
		}
		// NODATA.
		m.Ns = append(m.Ns, z.negativeSOA())
		return authResult{msg: m, authorized: true}
	}
	return authResult{msg: m, authorized: true}
}

// cut returns the delegation or the DNAME that takes name away from the zone,
// "" if none: the highest one, as the servers of the parent side know nothing
// of what is below (RFC 1034 §4.3.2). The DS set of a delegation lives in the
// parent zone.
func (z *zoneData) cut(name string, qtype uint16) (owner string, typ uint16) {
	for n := name; n != "."; n = parentName(n) {
		switch {
		case n != z.name && len(z.rrs[n][dns.TypeNS]) > 0 && !(n == name && qtype == dns.TypeDS):
			owner, typ = n, dns.TypeNS
		case n != name && len(z.rrs[n][dns.TypeDNAME]) > 0:
			owner, typ = n, dns.TypeDNAME
		}
		if n == z.name {
			break
		}
	}
	return owner, typ
}

// referral returns a referral when name is at or below a delegation point.
func (z *zoneData) referral(name string, qtype uint16) *dns.Msg {
	owner, typ := z.cut(name, qtype)
	if typ != dns.TypeNS {
		return nil
	}
	m := new(dns.Msg)
	ns := z.rrs[owner][dns.TypeNS]
	m.Ns = copyRRs(ns, "")
	for _, rr := range ns {
		host := strings.ToLower(rr.(*dns.NS).Ns)
		if dns.IsSubDomain(z.name, host) {
			m.Extra = append(m.Extra, copyRRs(z.rrs[host][dns.TypeA], "")...)
			m.Extra = append(m.Extra, copyRRs(z.rrs[host][dns.TypeAAAA], "")...)
		}
	}
	return m
}

// dname returns the DNAME record that redirects name, nil if none.
func (z *zoneData) dname(name string) *dns.DNAME {
	owner, typ := z.cut(name, 0)
	if typ != dns.TypeDNAME {
		return nil
	}
	d, _ := z.rrs[owner][dns.TypeDNAME][0].(*dns.DNAME)
	return d
}

// renamed applies a DNAME to a name below its owner (RFC 6672). It fails
// when the result is too long.
func renamed(name string, d *dns.DNAME) (string, bool) {
	out := strings.TrimSuffix(name, d.Hdr.Name) + strings.TrimPrefix(strings.ToLower(d.Target), ".")
	_, ok := dns.IsDomainName(out)
	return out, ok
}
