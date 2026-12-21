package dnssrv

import (
	"context"
	"net/netip"

	"github.com/miekg/dns"
)

// Safe search: the name of a search engine is answered as an alias (CNAME)
// of the host of its provider that always filters, for the clients the
// blocker chooses. The target is resolved and cached under its own name, so
// the cache entry of the search engine is neither read nor written: the
// other clients keep getting the real answer.

// SourceSafeSearch is the source of a rewritten answer.
const SourceSafeSearch = "safesearch"

// rewriteTTL is short: a rule may apply at some hours only.
const rewriteTTL = 60

// rewritable tells the query types that lead to a server: HTTPS and SVCB
// records carry addresses too, and must not give the way around the alias.
// The others (MX, TXT, SOA...) get the real answer.
func rewritable(qtype uint16) bool {
	switch qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY:
		return true
	}
	return false
}

// rewrite answers q as an alias of target (see recurse for the results). The
// answer is ours, not the zone owner's: never marked as validated, whatever
// the target is. When the target cannot be resolved the query fails: the
// unfiltered address is not given instead.
func (e *Engine) rewrite(ctx context.Context, st *state, m *dns.Msg, orig, q dns.Question, target string, clientCD, do bool,
	client, local netip.Addr) (up *dns.Msg, secure bool, src string, ede *dns.EDNS0_EDE, err error) {
	alias := &dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: rewriteTTL}, Target: dns.Fqdn(target)}
	forged := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeForgedAnswer, ExtraText: "recherche sécurisée forcée par Leazone"}
	if q.Qtype == dns.TypeCNAME || q.Qtype == dns.TypeANY {
		up = new(dns.Msg)
		up.Answer = []dns.RR{alias}
		return up, false, SourceSafeSearch, forged, nil
	}
	tq := dns.Question{Name: alias.Target, Qtype: q.Qtype, Qclass: q.Qclass}
	up, _, src, ede, err = e.recurse(ctx, st, m, orig, tq, clientCD, do, client, local, false)
	if err != nil || up == nil {
		return nil, false, src, ede, err // unreachable, blocked or bogus
	}
	up.Answer = append([]dns.RR{alias}, up.Answer...)
	return up, false, SourceSafeSearch, forged, nil
}
