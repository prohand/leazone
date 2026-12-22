package dhcpsrv

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// clientInfo reads what client classes match on.
func clientInfo(m *dhcpv4.DHCPv4) dhcpconf.ClientInfo {
	ci := dhcpconf.ClientInfo{MAC: m.ClientHWAddr.String(), VendorClass: m.ClassIdentifier()}
	// Option 77: RFC 3004 list, or a plain string (iPXE sends "iPXE"). Both
	// readings are kept: a plain string can look like a valid list.
	ci.UserClasses = m.UserClass()
	if raw := m.Options.Get(dhcpv4.OptionUserClassInformation); len(raw) > 0 {
		ci.UserClasses = append(ci.UserClasses, string(raw))
	}
	// Option 93: one or more 16-bit architecture types (RFC 4578).
	raw := m.Options.Get(dhcpv4.OptionClientSystemArchitectureType)
	for i := 0; i+1 < len(raw); i += 2 {
		ci.Arch = append(ci.Arch, binary.BigEndian.Uint16(raw[i:]))
	}
	return ci
}

// mergeBoot applies over on top of base: non-empty fields win, options
// replace those of the same code.
func mergeBoot(base, over dhcpconf.Boot) dhcpconf.Boot {
	out := dhcpconf.Boot{NextServer: base.NextServer, BootFile: base.BootFile}
	if over.NextServer != "" {
		out.NextServer = over.NextServer
	}
	if over.BootFile != "" {
		out.BootFile = over.BootFile
	}
	out.Options = append([]dhcpconf.Option(nil), base.Options...)
	for _, o := range over.Options {
		replaced := false
		for i := range out.Options {
			if out.Options[i].Code == o.Code {
				out.Options[i], replaced = o, true
			}
		}
		if !replaced {
			out.Options = append(out.Options, o)
		}
	}
	return out
}

// bootFor returns the boot settings and custom options of a client: the
// scope's, then those of its first matching class, then those of its
// reservation (the most specific wins).
func (s *scopeRT) bootFor(req *dhcpv4.DHCPv4) dhcpconf.Boot {
	// Clipped: options are added below, not in the scope's own list, which
	// other requests read.
	b := dhcpconf.Boot{NextServer: s.NextServer, BootFile: s.BootFile, Options: slices.Clip(s.Options)}
	if c := s.ClassFor(clientInfo(req)); c != nil {
		b = mergeBoot(b, c.Boot)
	}
	if r := s.reservationFor(req.ClientHWAddr.String(), clientIDOf(req)); r != nil {
		b = mergeBoot(b, r.Boot)
	}
	has := func(code int) bool {
		for _, o := range b.Options {
			if o.Code == code {
				return true
			}
		}
		return false
	}
	// Some firmwares read the boot server and file only from options 66/67:
	// send them too when asked for and not set explicitly.
	if b.NextServer != "" && req.IsOptionRequested(dhcpv4.OptionTFTPServerName) && !has(66) {
		b.Options = append(b.Options, dhcpconf.Option{Code: 66, Type: "string", Value: b.NextServer})
	}
	if b.BootFile != "" && req.IsOptionRequested(dhcpv4.OptionBootfileName) && !has(67) {
		b.Options = append(b.Options, dhcpconf.Option{Code: 67, Type: "string", Value: b.BootFile})
	}
	return b
}

// NextFreeIP proposes an address to reserve in a scope: in the network,
// preferably outside the dynamic range, never the gateway, a DNS/NTP
// server, one of the cluster's addresses, an excluded address, a
// reserved one or one with an active lease. inRange tells that only the
// dynamic range had one left. ok is false when the scope is unknown or full.
func (e *Engine) NextFreeIP(scopeID string) (ip netip.Addr, inRange, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.scopes[scopeID]
	if s == nil || !s.prefix.Addr().Is4() {
		return netip.Addr{}, false, false
	}
	now := e.Now()
	taken := map[netip.Addr]bool{}
	for _, l := range append(append([]string{}, s.DNSServers...), s.NTPServers...) {
		if a, err := netip.ParseAddr(l); err == nil {
			taken[a] = true
		}
	}
	free := func(u uint32) bool {
		a := dhcpconf.FromU32(u)
		if a == s.gateway || e.own[a] || e.fixed[a] || taken[a] || s.reserved[u] != nil || s.excluded(u) {
			return false
		}
		l := e.leaseAt(s.ID, u)
		return l == nil || !l.Active(now)
	}
	first := dhcpconf.U32(s.prefix.Masked().Addr()) + 1
	last := dhcpconf.U32(dhcpconf.Broadcast(s.prefix)) - 1
	for u := first; u <= last && u > 0; u++ {
		if (u < s.start || u > s.end) && free(u) {
			return dhcpconf.FromU32(u), false, true
		}
	}
	for u := s.start; u <= s.end && u > 0; u++ {
		if free(u) {
			return dhcpconf.FromU32(u), true, true
		}
	}
	return netip.Addr{}, false, false
}
