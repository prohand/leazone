package dnssrv

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// Secondary zones: a zone copied from another server is served as it is,
// with its own signatures when it is signed. Its records come from the
// network: ZoneCopy checks them before they reach the server.

// Secondary is a zone copied from other servers.
type Secondary struct {
	ID        string
	Name      string       // FQDN, lowercase
	Primaries []netip.Addr // may send a NOTIFY
	Copy      *ZoneCopy    // nil = nothing transferred yet
}

// ZoneCopy is the content of a secondary zone. It does not change, except
// for its expiry, pushed back each time a primary confirms it.
type ZoneCopy struct {
	z       *zoneData
	expires atomic.Int64 // unix seconds
	records int
}

// NewZoneCopy checks the records of a transferred zone and prepares them.
// Records that have no place in a zone are left out.
func NewZoneCopy(name string, rrs []dns.RR) (*ZoneCopy, error) {
	name = strings.ToLower(dns.Fqdn(name))
	z := &zoneData{name: name, rrs: map[string]map[uint16][]dns.RR{}, names: map[string]bool{}}
	c := &ZoneCopy{z: z}
	z.expires = &c.expires
	sigs := map[string]map[uint16][]dns.RR{}
	nsec := map[string]*dns.NSEC{}
	var nsec3 []*dns.NSEC3
	for _, rr := range rrs {
		h := rr.Header()
		h.Name = strings.ToLower(h.Name)
		// An empty RDATA leaves the record unset: a nil address, no target.
		if h.Class != dns.ClassINET || h.Rdlength == 0 || !dns.IsSubDomain(name, h.Name) || !zoneType(h.Rrtype) {
			continue
		}
		switch v := rr.(type) {
		case *dns.SOA:
			if h.Name == name && z.soa == nil {
				z.soa = v
				z.add(v)
			}
			continue
		case *dns.RRSIG:
			if sigs[h.Name] == nil {
				sigs[h.Name] = map[uint16][]dns.RR{}
			}
			sigs[h.Name][v.TypeCovered] = append(sigs[h.Name][v.TypeCovered], v)
		case *dns.NSEC:
			nsec[h.Name] = v
		case *dns.NSEC3:
			nsec3 = append(nsec3, v)
		default:
			z.add(rr)
		}
		c.records++
	}
	if z.soa == nil {
		return nil, errors.New("pas de SOA pour la zone")
	}
	c.records++
	if len(z.rrs[name][dns.TypeDNSKEY]) == 0 || len(sigs[name][dns.TypeSOA]) == 0 {
		return c, nil // not signed
	}
	sz := &signedZone{sigs: sigs}
	if len(nsec) > 0 {
		sz.nsec = nsec
		for n := range nsec {
			sz.nsecNames = append(sz.nsecNames, n)
		}
		slices.SortFunc(sz.nsecNames, canonicalCompare)
		z.sec = sz
		return c, nil
	}
	for _, rr := range z.rrs[name][dns.TypeNSEC3PARAM] {
		p, ok := rr.(*dns.NSEC3PARAM)
		if !ok || p.Hash != dns.SHA1 {
			continue
		}
		if p.Iterations > maxNSEC3Iterations {
			return nil, fmt.Errorf("zone signée avec trop d'itérations NSEC3 (%d, au plus %d)", p.Iterations, maxNSEC3Iterations)
		}
		sz.nsec3, sz.iter, sz.salt, sz.n3 = true, p.Iterations, p.Salt, map[string]*dns.NSEC3{}
		// Another chain may be there while the parameters change.
		for _, n := range nsec3 {
			label, _, _ := strings.Cut(n.Hdr.Name, ".")
			if n.Hash == p.Hash && n.Iterations == p.Iterations && strings.EqualFold(n.Salt, p.Salt) && parentName(n.Hdr.Name) == name {
				sz.n3[strings.ToUpper(label)] = n
			}
		}
		for hash := range sz.n3 {
			sz.n3hashes = append(sz.n3hashes, hash)
		}
		sort.Strings(sz.n3hashes)
		if len(sz.n3hashes) > 0 {
			z.sec = sz
			return c, nil
		}
	}
	// Without a denial chain no negative answer could be proved.
	return nil, errors.New("zone signée sans enregistrements NSEC ou NSEC3")
}

// zoneType tells the types that may be in a zone from those of the protocol
// (OPT, TSIG, AXFR, ANY...).
func zoneType(t uint16) bool {
	return t != 0 && t != dns.TypeOPT && (t < 128 || t > 255) && t != 65535
}

// SOA returns the SOA of the zone (not to be changed).
func (c *ZoneCopy) SOA() *dns.SOA { return c.z.soa }

// Len is the number of records.
func (c *ZoneCopy) Len() int { return c.records }

// Signed reports whether the zone is signed.
func (c *ZoneCopy) Signed() bool { return c.z.sec != nil }

// SetExpiry sets when the zone stops being served.
func (c *ZoneCopy) SetExpiry(t time.Time) { c.expires.Store(t.Unix()) }

// CopiedRecord is a record of a secondary zone, for display.
type CopiedRecord struct {
	Name  string `json:"name"` // relative to the zone, @ for the apex
	FQDN  string `json:"fqdn"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// Records lists the records whose name, type or value contains search, at
// most limit, and how many match. The signatures and the denial chain are
// left out.
func (c *ZoneCopy) Records(search string, limit int) ([]CopiedRecord, int) {
	search = strings.ToLower(strings.TrimSpace(search))
	owners := make([]string, 0, len(c.z.rrs))
	for o := range c.z.rrs {
		owners = append(owners, o)
	}
	slices.SortFunc(owners, canonicalCompare)
	out, total := []CopiedRecord{}, 0
	for _, o := range owners {
		types := make([]uint16, 0, len(c.z.rrs[o]))
		for t := range c.z.rrs[o] {
			types = append(types, t)
		}
		slices.Sort(types)
		for _, t := range types {
			for _, rr := range c.z.rrs[o][t] {
				r := CopiedRecord{Name: strings.TrimSuffix(strings.TrimSuffix(o, c.z.name), "."), FQDN: o, Type: dns.Type(t).String(),
					TTL: rr.Header().Ttl, Value: strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))}
				if r.Name == "" {
					r.Name = "@"
				}
				if search != "" && !strings.Contains(o, search) && !strings.Contains(strings.ToLower(r.Type+" "+r.Value), search) {
					continue
				}
				if total++; len(out) < limit {
					out = append(out, r)
				}
			}
		}
	}
	return out, total
}

// SetSecondaries sets the secondary zones used by the next Load.
func (e *Engine) SetSecondaries(l []*Secondary) { e.secondaryCfg.Store(&l) }

// addSecondaries adds the secondary zones to the local ones. A zone never
// transferred is there too: its names must fail, not be asked elsewhere.
func addSecondaries(zs *zoneSet, l []*Secondary) map[string]*Secondary {
	out := map[string]*Secondary{}
	for _, s := range l {
		if zs.zones[s.Name] != nil {
			continue // a zone of this server first
		}
		out[s.Name] = s
		if s.Copy != nil {
			zs.zones[s.Name] = s.Copy.z
		} else {
			zs.zones[s.Name] = &zoneData{name: s.Name, expires: new(atomic.Int64)}
		}
	}
	return out
}

// expired reports a secondary zone without usable content: never
// transferred, or not confirmed by a primary for too long.
func (z *zoneData) expired() bool {
	return z.expires != nil && time.Now().Unix() >= z.expires.Load()
}

// publish lists the zones other servers copy, with a digest of their content.
func publish(zones []*dnsconf.Zone, zs *zoneSet, keys map[string]TSIGKey, window uint64) []PublishedZone {
	var out []PublishedZone
	for _, z := range zones {
		zd := zs.zones[dns.Fqdn(z.Name)]
		if zd == nil || !z.Transfer.Enabled() && len(z.Transfer.Notify) == 0 {
			continue
		}
		p := PublishedZone{ID: z.ID, Name: zd.name, Serial: z.Serial}
		for _, n := range z.Transfer.Notify {
			if ap, err := netip.ParseAddrPort(n); err == nil {
				p.Notify = append(p.Notify, ap)
			}
		}
		for _, k := range keys {
			if k.Transfer && slices.Contains(z.Transfer.Keys, k.ID) {
				p.Keys = append(p.Keys, k)
			}
		}
		var lines []string
		for _, sets := range zd.rrs {
			for t, set := range sets {
				for _, rr := range set {
					if t != dns.TypeSOA {
						lines = append(lines, rr.String())
					}
				}
			}
		}
		slices.Sort(lines)
		h := sha256.New()
		for _, l := range lines {
			fmt.Fprintln(h, l)
		}
		if zd.sec != nil {
			fmt.Fprintln(h, "signed", window)
		}
		p.Digest = hex.EncodeToString(h.Sum(nil))
		out = append(out, p)
	}
	return out
}
