package dnssrv

import (
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Names that only mean something on the local network: with recursive
// resolution, they are not sent to the root servers and to those behind, which
// would learn the internal addresses and names, and could answer for them.
// Those servers know nothing of them: the answer is the same (it does not
// exist), without the leak. A local zone or a conditional forwarder comes first.
var privateZones = func() map[string]bool {
	out := map[string]bool{}
	for _, z := range []string{
		// Reverse zones of the private and special addresses (RFC 6303, 7793).
		"0.in-addr.arpa.", "10.in-addr.arpa.", "127.in-addr.arpa.", "254.169.in-addr.arpa.", "168.192.in-addr.arpa.",
		"2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.", "113.0.203.in-addr.arpa.", "255.255.255.255.in-addr.arpa.",
		strings.Repeat("0.", 32) + "ip6.arpa.", "1." + strings.Repeat("0.", 31) + "ip6.arpa.", // :: and ::1
		"d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.",
		"8.b.d.0.1.0.0.2.ip6.arpa.",
		// Names kept for local use (RFC 6761, 6762, 7686, 8375).
		"localhost.", "invalid.", "local.", "onion.", "internal.", "home.arpa.",
	} {
		out[z] = true
	}
	for i := 16; i < 32; i++ {
		out[strconv.Itoa(i)+".172.in-addr.arpa."] = true
	}
	for i := 64; i < 128; i++ {
		out[strconv.Itoa(i)+".100.in-addr.arpa."] = true
	}
	return out
}()

// privateZone returns the private zone name is in, "" if none.
func privateZone(name string) string {
	for n := strings.ToLower(dns.Fqdn(name)); n != "."; n = parentName(n) {
		if privateZones[n] {
			return n
		}
	}
	return ""
}

// localOnly returns the zone q is answered from without asking the servers of
// the Internet, "" if they are asked: a private zone or, for a name of a single
// label, the root. Such a name is a host of the local network, looked up
// without its domain: only the records a top-level domain has as a zone are
// resolved.
func localOnly(q dns.Question) string {
	if zone := privateZone(q.Name); zone != "" || dns.CountLabel(q.Name) != 1 {
		return zone
	}
	switch q.Qtype {
	case dns.TypeNS, dns.TypeSOA, dns.TypeDS, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY,
		dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3PARAM, dns.TypeZONEMD:
		return ""
	}
	return "."
}

// emptyZone answers q from a private zone, which has no name.
func emptyZone(q dns.Question, zone string) *dns.Msg {
	m := new(dns.Msg)
	if !strings.EqualFold(dns.Fqdn(q.Name), zone) {
		m.Rcode = dns.RcodeNameError
	}
	m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 900},
		Ns: zone, Mbox: "nobody.invalid.", Serial: 1, Refresh: 3600, Retry: 1200, Expire: 604800, Minttl: 900}}
	return m
}
