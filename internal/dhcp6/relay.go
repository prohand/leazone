package dhcp6

import (
	"net/netip"
	"time"

	"github.com/prohand/leazone/internal/netif"
)

// Relays. A Relay-Forward tells the network of the client (link-address) and
// its MAC address (option 79): whoever is believed as a relay may take the
// addresses of any scope in the name of any device. A relay is not
// authenticated, so:
//   - when the administrator lists the relays, only those count;
//   - without a list, a sender on a network of this host must be a router (the
//     kernel knows it from its neighbor advertisements), and one inside the
//     network of a scope only speaks for that network. Any other sender is
//     refused, private address or not: it could be any machine routed to us;
//   - of the relays a message came through, the nearest to us that names a
//     network we serve wins: what it carries was written by its client.

// Hop is a relay a message came through.
type Hop struct {
	Src  netip.Addr // who sent this layer: the UDP source, then the peer-address of the layer around
	Link netip.Addr // link-address, invalid when none
	MAC  string     // client link-layer address (option 79), "" when none
}

// SetRelays replaces the list of relays (empty: see above).
func (e *Engine) SetRelays(list []string) {
	m := map[netip.Addr]bool{}
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil {
			m[a] = true
		}
	}
	e.mu.Lock()
	e.relays = m
	e.mu.Unlock()
}

// Trust in a relay.
type trust int

const (
	refused    trust = iota
	onlyItsNet       // believed for the network of the scope it is in
	ifRouter         // believed if the kernel knows it as a router
	believed
)

// relayTrust tells what a sender may do as a relay (e.mu held). direct: it
// sent the packet to us, on the interface ifIndex.
func (e *Engine) relayTrust(a netip.Addr, ifIndex int, direct bool) trust {
	a = a.WithZone("")
	switch {
	case e.relays[a] || direct && (a.IsLoopback() || e.own[a]):
		return believed
	case len(e.relays) > 0 || !a.IsValid() || !a.Is6():
		return refused
	case a.IsLinkLocalUnicast():
		if direct {
			return ifRouter
		}
		return refused // the relay around would name its network: a client
	}
	var scope *scopeRT
	for _, s := range e.ordered {
		if s.Enabled && s.prefix.Contains(a) {
			scope = s
		}
	}
	if scope != nil {
		now := e.Now()
		if l := e.leases[scope.ID][a]; l != nil && l.State == StateBound && l.Active(now) {
			return refused // a client of ours
		}
	}
	if direct {
		if it, ok := e.ifaces[ifIndex]; ok && onLink(it, a) {
			return ifRouter
		}
		for _, it := range e.ifaces {
			if onLink(it, a) {
				return refused // of a network of another interface: forged
			}
		}
	}
	if scope == nil {
		return refused
	}
	if _, lo := split(a); lo >= scope.from && lo <= scope.to && !scope.excluded(lo) {
		return refused
	}
	if direct && e.Paths != nil && e.servesClients(ifIndex) {
		// A client of this interface may have written the address of the relay
		// of another network, unless the way to it is there.
		if p, ok := e.Paths.To(scope.pathKey()); !ok || p.IfIndex != ifIndex {
			return refused
		}
	}
	return onlyItsNet
}

// pathKey is the address that stands for the network of a scope in e.Paths.
func (s *scopeRT) pathKey() netip.Addr { return s.prefix.Masked().Addr().Next() }

// servesClients reports whether an interface is on the network of a scope
// (e.mu held).
func (e *Engine) servesClients(ifIndex int) bool {
	for _, a := range e.ifaces[ifIndex].Addresses {
		for _, s := range e.ordered {
			if s.Enabled && s.prefix.Contains(a.Prefix.Addr().WithZone("")) {
				return true
			}
		}
	}
	return false
}

func onLink(it netif.Interface, a netip.Addr) bool {
	for _, x := range it.Addresses {
		if x.Prefix.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// route returns the scope a relayed message is for and the MAC address its
// relay gives for the client (e.mu held). When a relay on the way is not
// believed, bad is its address.
func (e *Engine) route(r Request) (s *scopeRT, mac string, bad netip.Addr) {
	for i, h := range r.Hops {
		t := e.relayTrust(h.Src, r.IfIndex, i == 0)
		if t == refused {
			return nil, "", h.Src
		}
		if !h.Link.IsValid() {
			continue
		}
		for _, s := range e.ordered {
			if !s.Enabled || !s.prefix.Contains(h.Link) {
				continue
			}
			if t == onlyItsNet && !s.prefix.Contains(h.Src) {
				return nil, "", h.Src
			}
			return s, h.MAC, netip.Addr{}
		}
	}
	return nil, "", netip.Addr{}
}

// relayScope tells whether a relayed message may be handled: the network it
// is for ("" when none), and whether its sender must be a router.
func (e *Engine) relayScope(r Request) (scopeID string, router bool, bad netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, _, bad := e.route(r)
	if s != nil {
		scopeID = s.ID
	}
	return scopeID, len(r.Hops) > 0 && e.relayTrust(r.Hops[0].Src, r.IfIndex, true) == ifRouter, bad
}

// infoRelay reports whether a sender may relay requests for the DNS servers
// only: they say little, so any relay that looks like ours will do.
func (e *Engine) infoRelay(a netip.Addr) bool {
	if a = a.WithZone(""); a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return true
	}
	if !a.Is6() || !a.IsGlobalUnicast() {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.relays[a] {
		return true
	}
	for _, s := range e.ordered {
		if s.prefix.Contains(a) {
			return true
		}
	}
	for _, it := range e.ifaces {
		for _, x := range it.Addresses {
			// A site has a /48 at most.
			if p := x.Prefix; p.Addr().Is6() && p.Addr().IsGlobalUnicast() && netip.PrefixFrom(p.Addr(), min(48, p.Bits())).Masked().Contains(a) {
				return true
			}
		}
	}
	return false
}

// refusedRelay logs a relay that is not believed, once a minute.
func (e *Engine) refusedRelay(a netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now, k := e.Now(), "relay "+a.String()
	if at, ok := e.noted[k]; (ok && now.Sub(at) < time.Minute) || len(e.noted) >= maxNoted {
		return
	}
	e.noted[k] = now
	e.log.Warn("DHCPv6: relay refused", "relay", a)
	e.event("ignored", nil, &Lease{Relay: a.String()}, "", "relais IPv6 "+a.String()+
		" refusé : si c'est bien votre relais, ajoutez cette adresse aux relais DHCPv6")
}
