package dnssrv

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// A name of the Internet that leads to an address of the local network lets a
// web page reach the devices behind the browser that opened it. With the
// protection on, such addresses are taken out of the answers of the global
// forwarders and of the root servers. The local zones, the conditional
// forwarders and the exceptions of the administrator are not concerned.

// nat64 is the network whose addresses hold an IPv4 one (RFC 6052).
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// insideAddr reports whether a leads to this network or to the device itself,
// maybe through the NAT64 gateway of d (nil = none).
func insideAddr(d *dns64, b []byte) bool {
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return false
	}
	if a = a.Unmap(); nat64.Contains(a) {
		x := a.As16()
		a = netip.AddrFrom4([4]byte(x[12:]))
	} else if d != nil && d.prefix.Contains(a) {
		a = d.inner(a)
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// mayBePrivate reports whether name is in a domain of the exceptions.
func (st *state) mayBePrivate(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return slices.ContainsFunc(st.rebindOK, func(d string) bool { return name == d || strings.HasSuffix(name, "."+d) })
}

// dropPrivate takes out of an answer the records with a private address, and
// returns how many.
func (st *state) dropPrivate(m *dns.Msg) (dropped int) {
	bad := func(rr dns.RR) bool {
		in := false
		switch x := rr.(type) {
		case *dns.A:
			in = insideAddr(st.dns64, x.A)
		case *dns.AAAA:
			in = insideAddr(st.dns64, x.AAAA)
		case *dns.HTTPS:
			in = insideHint(st.dns64, x.Value)
		case *dns.SVCB:
			in = insideHint(st.dns64, x.Value)
		}
		if in = in && !st.mayBePrivate(rr.Header().Name); in {
			dropped++
		}
		return in
	}
	m.Answer = slices.DeleteFunc(m.Answer, bad)
	m.Extra = slices.DeleteFunc(m.Extra, bad)
	return dropped
}

// insideHint is insideAddr for the addresses of an HTTPS or SVCB record.
func insideHint(d *dns64, list []dns.SVCBKeyValue) bool {
	for _, kv := range list {
		switch h := kv.(type) {
		case *dns.SVCBIPv4Hint:
			for _, ip := range h.Hint {
				if insideAddr(d, ip) {
					return true
				}
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range h.Hint {
				if insideAddr(d, ip) {
					return true
				}
			}
		}
	}
	return false
}
