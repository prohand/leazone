package dnsxfr

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnssrv"
)

// errInconsistent: the differences do not fit the copy held.
var errInconsistent = errors.New("différences incohérentes avec la copie")

// rrKey tells two records apart, whatever the case of the owner: it is kept
// in lower case in a copy.
func rrKey(rr dns.RR) string {
	c := dns.Copy(rr)
	c.Header().Name = strings.ToLower(c.Header().Name)
	return c.String()
}

// Update brings a copy (its SOA first) up to date with the differences alone
// (IXFR, RFC 1995). It returns the whole zone, as Fetch does; the server may
// also choose to send it whole. On any error the caller copies the zone with
// Fetch: a server that does not know IXFR answers in many ways, and
// differences that do not fit exactly mean that the copy is not what the
// server believes.
func Update(ctx context.Context, addr netip.AddrPort, zone string, key *dnssrv.TSIGKey, lim Limits, held []dns.RR) (rrs []dns.RR, whole bool, err error) {
	if len(held) == 0 {
		return nil, false, errInconsistent
	}
	mine, ok := held[0].(*dns.SOA)
	if !ok {
		return nil, false, errInconsistent
	}
	ctx, cancel := context.WithTimeout(ctx, lim.Time)
	defer cancel()
	c, done, err := dial(ctx, addr, key)
	if err != nil {
		return nil, false, err
	}
	defer done()
	if err := c.askFrom(zone, dns.TypeIXFR, mine); err != nil {
		return nil, false, err
	}
	var (
		target  *dns.SOA          // serial aimed at
		serial  = mine.Serial     // reached so far
		content map[string]dns.RR // nil: the server sends the whole zone
		all     []dns.RR
		adding  bool
		count   int
	)
	for {
		m, err := c.read(zone, dns.TypeIXFR)
		if err != nil {
			return nil, false, err
		}
		if len(m.Answer) == 0 {
			return nil, false, errors.New("transfert interrompu par une réponse vide")
		}
		for i, rr := range m.Answer {
			last := i == len(m.Answer)-1
			soa, isSOA := rr.(*dns.SOA)
			if isSOA && (!strings.EqualFold(soa.Hdr.Name, zone) || soa.Hdr.Rdlength == 0) {
				return nil, false, errInconsistent
			}
			if count++; count > 2*lim.Records {
				return nil, false, fmt.Errorf("zone trop grande : plus de %d enregistrements", lim.Records)
			}
			switch {
			case count == 1:
				if !isSOA {
					return nil, false, errors.New("le transfert ne commence pas par le SOA de la zone")
				}
				if soa.Serial == serial { // nothing new after all
					return held, false, c.finished()
				}
				if !dnssrv.SerialNewer(soa.Serial, serial) {
					return nil, false, errInconsistent
				}
				target = soa
			case count == 2 && isSOA && soa.Serial == serial:
				content = make(map[string]dns.RR, len(held))
				for _, h := range held[1:] {
					content[rrKey(h)] = h
				}
			case content == nil: // whole
				if count == 2 {
					all = append(all, target)
				}
				if isSOA {
					if !last || soa.Serial != target.Serial {
						return nil, false, errors.New("transfert incohérent : deuxième SOA inattendu")
					}
					return all, true, c.finished()
				}
				if len(all) >= lim.Records {
					return nil, false, fmt.Errorf("zone trop grande : plus de %d enregistrements", lim.Records)
				}
				all = append(all, rr)
			case isSOA && !adding: // end of what goes away
				if !dnssrv.SerialNewer(soa.Serial, serial) || dnssrv.SerialNewer(soa.Serial, target.Serial) {
					return nil, false, errInconsistent
				}
				serial, adding = soa.Serial, true
			case isSOA && serial == target.Serial: // the end
				if !last || soa.Serial != serial {
					return nil, false, errInconsistent
				}
				out := make([]dns.RR, 0, len(content)+1)
				for _, k := range slices.Sorted(maps.Keys(content)) {
					out = append(out, content[k])
				}
				return append([]dns.RR{target}, out...), false, c.finished()
			case isSOA: // next version
				if soa.Serial != serial {
					return nil, false, errInconsistent
				}
				adding = false
			default:
				k := rrKey(rr)
				if _, has := content[k]; has == adding {
					return nil, false, errInconsistent
				}
				if !adding {
					delete(content, k)
				} else if content[k] = rr; len(content) >= lim.Records {
					return nil, false, fmt.Errorf("zone trop grande : plus de %d enregistrements", lim.Records)
				}
			}
		}
		if c.received > lim.Bytes {
			return nil, false, fmt.Errorf("zone trop grande : plus de %d Mo", lim.Bytes>>20)
		}
	}
}
