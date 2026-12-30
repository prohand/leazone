package dnssrv

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// DNS64 (RFC 6147): a client that only has IPv6 reaches an IPv4-only server
// through a NAT64 gateway, under an IPv6 address made here from the IPv4 one.
// The cache only holds the real answers: these are made for each query.

type dns64 struct {
	prefix netip.Prefix
	nets   []netip.Prefix // empty = every client
	arpa   string         // reverse domain of the prefix
}

func newDNS64(st dnsconf.Settings) *dns64 {
	p, err := dnsconf.ParseDNS64Prefix(st.DNS64Prefix)
	if !st.DNS64 || err != nil {
		return nil
	}
	d := &dns64{prefix: p}
	for _, n := range st.DNS64Networks {
		if x, err := netip.ParsePrefix(n); err == nil {
			d.nets = append(d.nets, x)
		}
	}
	rev, _ := dns.ReverseAddr(p.Addr().String())
	d.arpa = rev[2*(32-p.Bits()/4):] // two characters for each half byte left out
	return d
}

func (d *dns64) serves(client netip.Addr) bool {
	return d != nil && (len(d.nets) == 0 || slices.ContainsFunc(d.nets, func(n netip.Prefix) bool { return n.Contains(client) }))
}

// embed returns the IPv6 address of an IPv4 one (RFC 6052 §2.2): its bytes
// follow the prefix, and byte 8 stays at zero.
func (d *dns64) embed(v4 [4]byte) netip.Addr {
	b := d.prefix.Addr().As16()
	i := d.prefix.Bits() / 8
	for _, x := range v4 {
		if i == 8 {
			i++
		}
		b[i] = x
		i++
	}
	return netip.AddrFrom16(b)
}

// inner returns the IPv4 address held by an address of the prefix.
func (d *dns64) inner(a netip.Addr) netip.Addr {
	b := a.As16()
	var out [4]byte
	i := d.prefix.Bits() / 8
	for n := range out {
		if i == 8 {
			i++
		}
		out[n] = b[i]
		i++
	}
	return netip.AddrFrom4(out)
}

// extract is the reverse of embed. ok is false for an address that embed
// never gives.
func (d *dns64) extract(a netip.Addr) (v4 netip.Addr, ok bool) {
	v4 = d.inner(a)
	return v4, d.embed(v4.As4()) == a && d.reachable(v4)
}

// ipv4only are the addresses of ipv4only.arpa, by which a client finds the
// prefix of its network (RFC 7050).
var ipv4only = []netip.Addr{netip.MustParseAddr("192.0.0.170"), netip.MustParseAddr("192.0.0.171")}

var wellKnown64 = netip.MustParsePrefix(dnsconf.DNS64WellKnown)

// reachable tells the IPv4 addresses that have an IPv6 one. The well-known
// prefix is only for those of the Internet (RFC 6052 §3.1): a gateway drops
// the others.
func (d *dns64) reachable(a netip.Addr) bool {
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	if d.prefix != wellKnown64 || slices.Contains(ipv4only, a) {
		return true
	}
	return !a.IsPrivate() && !cgnat.Contains(a)
}

// hasIPv6 tells an answer that needs nothing from here. An IPv4 address
// written as an IPv6 one (::ffff:0:0/96) does not count (RFC 6147 §5.1.4).
func hasIPv6(m *dns.Msg) bool {
	return slices.ContainsFunc(m.Answer, func(rr dns.RR) bool {
		v, ok := rr.(*dns.AAAA)
		if !ok {
			return false
		}
		a, _ := netip.AddrFromSlice(v.AAAA)
		return !a.Is4In6()
	})
}

// dns64TTL is the longest life of a made address when the answer without IPv6
// addresses does not say how long it holds (RFC 6147 §5.1.7).
const dns64TTL = 600

// synthesize completes m, the answer to r, with addresses made from the IPv4
// ones of the name when it has no IPv6 address. Only for the clients that this
// server resolves for: another resolver would keep the addresses of our gateway
// for clients that cannot reach it, and could not validate them.
func (e *Engine) synthesize(ctx context.Context, st *state, r, m *dns.Msg, src string, client, local netip.Addr) (*dns.Msg, string) {
	d := st.dns64
	if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeAAAA || !d.serves(client) || !r.RecursionDesired || !e.mayRecurse(st, client) || hasIPv6(m) {
		return m, src
	}
	// Some servers fail for the types they do not know: that is no reason to
	// lose the IPv4 address (RFC 6147 §5.1.2).
	slot, _ := ctx.Value(recursionSlotKey{}).(*recursionSlot)
	failed := m.Rcode != dns.RcodeSuccess
	if failed && (slot == nil || !slot.unanswered) || src == SourceBlocked || src == SourceRefused {
		return m, src
	}
	if validates(r) || !slices.ContainsFunc(m.Ns, isSOA) && slices.ContainsFunc(m.Ns, isNS) {
		return m, src // or a referral
	}
	v4, from := e.subquery(ctx, st, r, r.Question[0].Name, dns.TypeA, client, local)
	switch {
	case v4 == nil || from == SourceBlocked || from == SourceRefused || v4.Rcode == dns.RcodeNameError:
		return m, src
	case v4.Rcode != dns.RcodeSuccess:
		if failed {
			return m, src
		}
		// "No address" would be kept by the client, when it is only not known
		// for now or not valid (RFC 6147 §5.1.6, §5.5).
		m.Rcode, m.Answer, m.Ns, m.Extra = v4.Rcode, nil, nil, v4.Extra
		m.Authoritative, m.AuthenticatedData = false, false
		return m, SourceError
	}
	ttl := uint32(dns64TTL)
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl = min(soa.Hdr.Ttl, soa.Minttl)
		}
	}
	var out []dns.RR
	made := false
	for _, rr := range v4.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			if rr.Header().Rrtype != dns.TypeRRSIG {
				out = append(out, rr) // the aliases that lead to the address
			}
			continue
		}
		ip, _ := netip.AddrFromSlice(a.A)
		if ip = ip.Unmap(); !d.reachable(ip) {
			continue
		}
		b := d.embed(ip.As4()).As16()
		h := a.Hdr
		h.Rrtype, h.Ttl = dns.TypeAAAA, min(h.Ttl, ttl)
		out = append(out, &dns.AAAA{Hdr: h, AAAA: b[:]})
		made = true
	}
	if !made {
		return m, src
	}
	m.Answer, m.Ns = out, nil
	m.Extra = slices.DeleteFunc(m.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype != dns.TypeOPT })
	m.AuthenticatedData = false
	if failed {
		m.Rcode, src = dns.RcodeSuccess, from
	}
	return m, src
}

// validates tells a client that validates by itself: it makes its addresses
// itself, those from here would be forged to it (RFC 6147 §5.5).
func validates(r *dns.Msg) bool {
	o := r.IsEdns0()
	return o != nil && o.Do() && r.CheckingDisabled
}

func isSOA(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA }
func isNS(rr dns.RR) bool  { return rr.Header().Rrtype == dns.TypeNS }

// subquery answers another question for the same client, with the same rights,
// blocking and limits.
func (e *Engine) subquery(ctx context.Context, st *state, r *dns.Msg, name string, qtype uint16, client, local netip.Addr) (*dns.Msg, string) {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.Question[0].Qclass = r.Question[0].Qclass
	q.RecursionDesired, q.CheckingDisabled = r.RecursionDesired, r.CheckingDisabled
	if o := r.IsEdns0(); o != nil {
		q.SetEdns0(ednsSize, o.Do()) // for the reason of a failure
	}
	return e.answer(ctx, st, q, client, local, false)
}

// reverse64 answers a reverse query for a made address: it is an alias of the
// reverse name of the IPv4 one (RFC 6147 §5.3.1). nil: not such a query.
func (e *Engine) reverse64(ctx context.Context, st *state, r *dns.Msg, client, local netip.Addr) (*dns.Msg, string) {
	d := st.dns64
	if d == nil || len(r.Question) != 1 || r.Question[0].Qtype != dns.TypePTR || r.Opcode != dns.OpcodeQuery || validates(r) {
		return nil, ""
	}
	name := strings.ToLower(r.Question[0].Name)
	if !strings.HasSuffix(name, "."+d.arpa) || !d.serves(client) || !r.RecursionDesired || !e.mayRecurse(st, client) ||
		st.zonesFor(client).find(name) != nil || len(st.fwd.pickConditional(name)) > 0 {
		return nil, ""
	}
	a, ok := arpaAddr(name)
	if !ok {
		return nil, ""
	}
	v4, ok := d.extract(a)
	if !ok {
		return nil, ""
	}
	target, _ := dns.ReverseAddr(v4.String())
	q := r.Copy()
	q.Question[0].Name = target
	m, src := e.answer(ctx, st, q, client, local, true)
	if m == nil {
		return nil, ""
	}
	m.Question = slices.Clone(r.Question)
	if m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError {
		alias := &dns.CNAME{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: dns64TTL}, Target: target}
		m.Answer = append([]dns.RR{alias}, m.Answer...)
	}
	m.AuthenticatedData = false
	return m, src
}

// arpaAddr reads a whole reverse name of IPv6 (32 half bytes).
func arpaAddr(name string) (netip.Addr, bool) {
	l := strings.Split(strings.TrimSuffix(name, ".ip6.arpa."), ".")
	if len(l) != 32 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := range b {
		if len(l[31-2*i]) != 1 || len(l[30-2*i]) != 1 {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(l[31-2*i]+l[30-2*i], 16, 8)
		if err != nil {
			return netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	return netip.AddrFrom16(b), true
}
