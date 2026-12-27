package dhcp6

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
)

// Address assignment (RFC 8415): Solicit, Request, Renew, Rebind, Confirm,
// Release and Decline, for IA_NA only. Prefixes (IA_PD) and temporary
// addresses (IA_TA) are not given: these options are left unanswered.

// maxIA bounds the identity associations answered in one message, and
// maxHops the relays a message may come through (RFC 8415 §7.6).
const (
	maxIA   = 4
	maxHops = 8
)

// loadBalanceMax: a client that has been trying for this long is answered
// by both nodes (its own may be down), like in DHCPv4.
const loadBalanceMax = dhcpsrv.LoadBalanceMaxSecs * time.Second

// Request is a received message that asks for an address.
type Request struct {
	Msg     *dhcpv6.Message
	IfIndex int    // receiving interface
	Relay   string // address of the relay, "" when direct
	Hops    []Hop  // the relays it came through, from us to the client
	MAC     string // link-layer address a direct client sent from, "" when unknown
}

// Result is what to answer.
type Result struct {
	Reply *dhcpv6.Message // nil: no answer
	Scope *Scope          // scope used, nil when none serves this network
}

// NewRequest reads a packet. ok is false when it does not ask for an
// address or is malformed. src is the sender.
func NewRequest(pkt dhcpv6.DHCPv6, ifIndex int, src netip.Addr) (Request, bool) {
	r := Request{IfIndex: ifIndex}
	from := src.WithZone("")
	for {
		rel, isRelay := pkt.(*dhcpv6.RelayMessage)
		if !isRelay {
			break
		}
		if len(r.Hops) == maxHops || rel.MessageType != dhcpv6.MessageTypeRelayForward {
			return r, false
		}
		r.Relay = src.WithZone("").String()
		h := Hop{Src: from}
		if a, ok := netip.AddrFromSlice(rel.LinkAddr); ok && a.Is6() && a.IsGlobalUnicast() {
			h.Link = a
		}
		if ht, lla := rel.Options.ClientLinkLayerAddress(); ht == iana.HWTypeEthernet && len(lla) == 6 {
			h.MAC = lla.String()
		}
		r.Hops = append(r.Hops, h)
		from, _ = netip.AddrFromSlice(rel.PeerAddr)
		if pkt = rel.Options.RelayMessage(); pkt == nil {
			return r, false
		}
	}
	msg, ok := pkt.(*dhcpv6.Message)
	if !ok {
		return r, false
	}
	r.Msg = msg
	switch msg.MessageType {
	case dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind,
		dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
	default:
		return r, false
	}
	return r, true
}

// hexColons writes bytes as "00:01:ab".
func hexColons(b []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% x", b), " ", ":")
}

// macInDUID returns the Ethernet address inside a DUID-LLT or DUID-LL written
// as in a lease, "" if none.
func macInDUID(s string) string {
	// DUID-LL: type 3, hardware type 1, address. DUID-LLT: type 1, hardware
	// type 1, time (4 bytes), address.
	if m, ok := strings.CutPrefix(s, "00:03:00:01:"); ok && len(m) == 17 {
		return m
	}
	if m, ok := strings.CutPrefix(s, "00:01:00:01:"); ok && len(m) == 29 {
		return m[12:]
	}
	return ""
}

// link returns the enabled scope of the client's network and its MAC address
// as known here (e.mu held). The scope is the one its relay names (see route),
// or holds an address of the receiving interface (the first by address when
// there are several).
func (e *Engine) link(r Request) (s *scopeRT, mac, iface string, bad netip.Addr) {
	it, direct := e.ifaces[r.IfIndex]
	iface = it.Name
	if r.Relay != "" {
		s, mac, bad = e.route(r)
		return s, mac, iface, bad
	}
	if direct {
		for _, s := range e.ordered {
			if !s.Enabled {
				continue
			}
			for _, a := range it.Addresses {
				if s.prefix.Contains(a.Prefix.Addr().WithZone("")) {
					return s, r.MAC, iface, netip.Addr{}
				}
			}
		}
	}
	return nil, "", iface, netip.Addr{}
}

// ia is the answer to one identity association.
type ia struct {
	id     [4]byte
	addr   netip.Addr    // address given, invalid if none
	left   time.Duration // valid lifetime given
	drop   []netip.Addr  // addresses to stop using now (lifetimes 0)
	status iana.StatusCode
	why    string
}

// change collects what a message does, under the lock, for the work done
// after it (database, other node, DNS).
type change struct {
	stored bool
	// weak: leases extended on an address of the other node's share, which
	// must know the new end before the client does.
	weak  []weakLease
	ended []hookCall
	bound []hookCall
}

type weakLease struct {
	ia   int // index of the answer
	prev Lease
}

// Handle processes a message for the server serverID. info: what the clients
// get when the scope does not say otherwise.
func (e *Engine) Handle(ctx context.Context, r Request, serverID dhcpv6.DUID, info Info) Result {
	m := r.Msg
	cidOpt := m.GetOneOption(dhcpv6.OptionClientID)
	if cidOpt == nil {
		return Result{}
	}
	duid := cidOpt.ToBytes()
	if len(duid) < 3 || len(duid) > maxDUID {
		return Result{}
	}
	mt := m.MessageType
	// RFC 8415 §16: which messages name a server, and only ours.
	sid := m.Options.ServerID()
	switch mt {
	case dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRebind:
		if m.GetOneOption(dhcpv6.OptionServerID) != nil {
			return Result{}
		}
	default:
		if sid == nil || serverID == nil || !sid.Equal(serverID) {
			return Result{}
		}
	}

	who := Lease{DUID: hexColons(duid), Relay: r.Relay}
	if f := m.Options.FQDN(); f != nil && f.DomainName != nil && len(f.DomainName.Labels) > 0 {
		who.Hostname = dhcpconf.Hostname(f.DomainName.Labels[0])
	}
	ias := m.Options.IANA()
	if len(ias) > maxIA {
		ias = ias[:maxIA]
	}

	e.mu.Lock()
	s, mac, iface, bad := e.link(r)
	if bad.IsValid() {
		e.mu.Unlock()
		e.refusedRelay(bad)
		return Result{}
	}
	who.MAC = mac
	if s == nil {
		e.ignored(&who, iface, r)
		e.mu.Unlock()
		return Result{}
	}
	res := Result{Scope: s.Scope}
	mine := e.serves(hashBucket(duid))
	switch mt {
	case dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRebind, dhcpv6.MessageTypeConfirm:
		// Sent to every server: in a cluster, one node answers each client,
		// and both once it has waited (never a passive node).
		if !mine && (m.Options.ElapsedTime() < loadBalanceMax || !servesAny(e.serves)) {
			e.mu.Unlock()
			return res
		}
	}
	if len(ias) == 0 {
		e.mu.Unlock() // only prefixes or temporary addresses asked: for another server
		return res
	}

	now := e.Now()
	var ch change
	var out []ia
	reply := dhcpv6.MessageTypeReply
	rapid := false
	silent := false
	global := iana.StatusSuccess // status of the whole message
	switch mt {
	case dhcpv6.MessageTypeSolicit:
		// Rapid commit: only the node in charge of the client, or both would
		// give it an address.
		rapid = s.RapidCommit && mine && m.GetOneOption(dhcpv6.OptionRapidCommit) != nil
		if !rapid {
			reply = dhcpv6.MessageTypeAdvertise
		}
		out = e.assign(s, who, ias, rapid, now, &ch)
	case dhcpv6.MessageTypeRequest:
		out = e.assign(s, who, ias, true, now, &ch)
	case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
		out = e.extend(s, who, ias, mt == dhcpv6.MessageTypeRebind, now, &ch)
		silent = len(out) == 0 // Rebind of addresses unknown here: another server's
	case dhcpv6.MessageTypeConfirm:
		n := 0
		for _, x := range ias {
			for _, a := range x.Options.Addresses() {
				n++
				if ip, ok := netip.AddrFromSlice(a.IPv6Addr); !ok || !s.prefix.Contains(ip) {
					global = iana.StatusNotOnLink
				}
			}
		}
		silent = n == 0
	case dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		out = e.giveBack(s, who, ias, mt == dhcpv6.MessageTypeDecline, now, &ch)
	}
	e.mu.Unlock()

	if ch.stored {
		e.w.Wait(ctx)
		// The other node must know a lease before the client uses it.
		synced := e.Sync == nil || e.Sync(ctx)
		if !synced {
			e.shorten(ctx, ch.weak, out)
		}
		e.callEnded(ctx, ch.ended)
		for _, h := range ch.bound {
			e.callBound(ctx, h.sc, h.l)
		}
	}
	if ch.stored && mt == dhcpv6.MessageTypeSolicit && len(ch.bound) > 0 {
		// Rapid Commit: the address is given, not only offered.
		mt = dhcpv6.MessageTypeRequest
	}
	e.report(mt, s, who, iface, out, global)
	if silent {
		return res
	}
	res.Reply = s.reply(m, serverID, info, reply, rapid, out, global)
	return res
}

func servesAny(serves func(byte) bool) bool {
	for b := 0; b < 256; b++ {
		if serves(byte(b)) {
			return true
		}
	}
	return false
}

func hintOf(x *dhcpv6.OptIANA) netip.Addr {
	if a := x.Options.OneAddress(); a != nil {
		if ip, ok := netip.AddrFromSlice(a.IPv6Addr); ok {
			return ip
		}
	}
	return netip.Addr{}
}

// assign answers a Solicit (commit false: nothing is stored) or a Request.
func (e *Engine) assign(s *scopeRT, who Lease, ias []*dhcpv6.OptIANA, commit bool, now time.Time, ch *change) []ia {
	var out []ia
	taken := map[netip.Addr]bool{}
	for _, x := range ias {
		a := ia{id: x.IaId}
		c := who
		c.IAID = hexColons(x.IaId[:])
		e.knowMAC(s, &c)
		hint := hintOf(x)
		if commit && hint.IsValid() && !hint.IsUnspecified() && !s.prefix.Contains(hint) {
			a.status, a.why = iana.StatusNotOnLink, "address of another network"
			out = append(out, a)
			continue
		}
		ip, ok := e.pick(s, &c, hint, now, taken)
		if !ok {
			a.status, a.why = iana.StatusNoAddrsAvail, "no address available"
			out = append(out, a)
			continue
		}
		taken[ip] = true
		a.addr, a.left = ip, s.valid()
		out = append(out, a)
		if commit {
			e.bind(s, c, ip, now, len(out)-1, who.otherDevice, ch)
		}
	}
	return out
}

func (s *scopeRT) valid() time.Duration { return time.Duration(s.Valid) * time.Second }

// otherDevice reports whether a message of c, with the MAC address found for it
// ("" when none), comes from another device than the one that has the lease l,
// as far as this node can see: anyone on the network can copy a DUID.
func (c *Lease) otherDevice(l *Lease) bool {
	return l.MAC != "" && l.MAC != c.MAC && (c.MAC != "" || c.Relay == "")
}

// bind gives ip to the client: new lease or longer one (e.mu held).
// other: the message does not come from the device that has the lease (see
// otherDevice).
func (e *Engine) bind(s *scopeRT, c Lease, ip netip.Addr, now time.Time, idx int, other func(cur *Lease) bool, ch *change) {
	l := c
	l.ScopeID, l.IP, l.State, l.Starts, l.Ends = s.ID, ip, StateBound, now, now.Add(s.valid())
	cur := e.leases[s.ID][ip]
	wasBound := false
	if cur != nil {
		if cur.sameClient(&l) {
			if l.Hostname == "" {
				l.Hostname = cur.Hostname
			}
			if l.MAC == "" {
				l.MAC = cur.MAC
			}
			if wasBound = cur.State == StateBound && cur.Active(now); wasBound {
				l.DNSName = cur.DNSName
				if other(cur) {
					l.Hostname, l.MAC, l.Relay = cur.Hostname, cur.MAC, cur.Relay
				}
				if r := s.reserved[ip]; r == nil && !e.ownsAddr(s, ip) {
					ch.weak = append(ch.weak, weakLease{idx, *cur})
				}
			}
		} else {
			// Ended but not swept yet, or the same reserved device with another
			// identity: its DNS records go.
			ch.ended = append(ch.ended, hookCall{s.Scope, *cur})
		}
	}
	// The client moved: its other addresses in this scope end now.
	moved := false
	for _, o := range e.clientLeases(s, &l) {
		if o.IP != ip && o.State == StateBound {
			n := *o
			n.State, n.Ends, n.DNSName = StateReleased, now, ""
			e.store(&n)
			moved = true
		}
	}
	e.store(&l)
	ch.stored = true
	if !wasBound || moved || cur.Hostname != l.Hostname || cur.MAC != l.MAC || l.DNSName == "" {
		ch.bound = append(ch.bound, hookCall{s.Scope, l})
	}
}

// extend answers a Renew or a Rebind.
func (e *Engine) extend(s *scopeRT, who Lease, ias []*dhcpv6.OptIANA, rebind bool, now time.Time, ch *change) []ia {
	var out []ia
	for _, x := range ias {
		a := ia{id: x.IaId}
		c := who
		c.IAID = hexColons(x.IaId[:])
		e.knowMAC(s, &c)
		have := map[netip.Addr]bool{}
		for i, o := range x.Options.Addresses() {
			if i == maxIA {
				break
			}
			if ip, ok := netip.AddrFromSlice(o.IPv6Addr); ok && !have[ip] {
				have[ip] = true
				a.drop = append(a.drop, ip) // unless kept below
			}
		}
		keep := func(ip netip.Addr) {
			a.addr, a.left = ip, s.valid()
			for i, d := range a.drop {
				if d == ip {
					a.drop = append(a.drop[:i], a.drop[i+1:]...)
					break
				}
			}
			e.bind(s, c, ip, now, len(out), who.otherDevice, ch)
		}
		cur := e.lookup(s, &c)
		if cur != nil && cur.State == StateReleased {
			cur = nil // ended by the client, a move, or from the interface
		}
		res := s.reservationFor(&c)
		switch {
		case cur != nil && (cur.Active(now) || e.ownsAddr(s, cur.IP) || (res != nil && res.IP == cur.IP.String())) &&
			e.allocatable(s, cur.IP, &c) && (res == nil || res.IP == cur.IP.String() || !e.reservationFree(s, res, &c, now)):
			// Known, still allowed, and not to be replaced by its reservation.
			// An ended lease goes on only if this node owns the address.
			keep(cur.IP)
		case cur != nil && cur.Active(now):
			// The configuration changed (range, exclusion, reservation): the old
			// address stops now, another one replaces it.
			if ip, ok := e.pick(s, &c, netip.Addr{}, now, map[netip.Addr]bool{cur.IP: true}); ok {
				keep(ip) // ends the old lease too
				break
			}
			n := *cur
			n.State, n.Ends, n.DNSName = StateReleased, now, ""
			ch.ended = append(ch.ended, hookCall{s.Scope, *cur})
			e.store(&n)
			ch.stored = true
		case rebind:
			// Unknown here (lost database, other server): taken over when the
			// address is free and ours to give, refused when another client has
			// it, it was released, or it is of another network, else left to the
			// other servers.
			ip := hintOf(x)
			switch {
			case !ip.IsValid():
				continue
			case !s.prefix.Contains(ip) || !e.free(s, ip, &c, now) || e.released(s, ip, &c):
			case e.allocatable(s, ip, &c) && (e.ownsAddr(s, ip) || s.reserved[ip] != nil) && e.leases[s.ID][ip] == nil:
				keep(ip)
			default:
				continue
			}
		default:
			a.drop = nil
			a.status, a.why = iana.StatusNoBinding, "no lease"
		}
		out = append(out, a)
	}
	return out
}

// released reports whether the client's lease of ip was ended on purpose.
func (e *Engine) released(s *scopeRT, ip netip.Addr, c *Lease) bool {
	l := e.leases[s.ID][ip]
	return l != nil && l.State == StateReleased && l.sameClient(c)
}

// reservationFree reports whether the client can move to its reservation.
func (e *Engine) reservationFree(s *scopeRT, r *Reservation, c *Lease, now time.Time) bool {
	ip, err := netip.ParseAddr(r.IP)
	if err != nil || e.own[ip] || e.fixed[ip] {
		return false
	}
	return e.free(s, ip, c, now)
}

// giveBack ends the leases named by a Release or a Decline.
func (e *Engine) giveBack(s *scopeRT, who Lease, ias []*dhcpv6.OptIANA, decline bool, now time.Time, ch *change) []ia {
	var out []ia
	for _, x := range ias {
		c := who
		c.IAID = hexColons(x.IaId[:])
		a := ia{id: x.IaId}
		found := false
		for i, o := range x.Options.Addresses() {
			ip, ok := netip.AddrFromSlice(o.IPv6Addr)
			if !ok || i == maxIA {
				break
			}
			cur := e.leases[s.ID][ip]
			if cur == nil || cur.State != StateBound || !cur.Active(now) || !cur.sameClient(&c) {
				continue
			}
			if c.otherDevice(cur) {
				e.logSome(slog.LevelInfo, "DHCPv6: lease given back by another device, ignored", "ip", ip, "duid", c.DUID, "mac", c.MAC, "leasedTo", cur.MAC)
				continue
			}
			if decline && now.Sub(cur.Starts) > declineWindow {
				continue // in use for long: not a client that checks its new address
			}
			found = true
			a.addr = ip
			ch.ended = append(ch.ended, hookCall{s.Scope, *cur})
			n := *cur
			n.State, n.Ends, n.DNSName = StateReleased, now, ""
			if decline {
				// Another host answers on this address: kept aside for a while.
				hold := declineHold
				if r := s.reserved[ip]; r != nil && r.matches(&c) {
					hold = reservedHold // it gets another address only until then
				}
				n = Lease{ScopeID: s.ID, IP: ip, State: StateDeclined, Starts: now, Ends: now.Add(hold)}
				e.logSome(slog.LevelWarn, "DHCPv6 DECLINE: address already used on the network", "ip", ip, "duid", c.DUID, "scope", s.Name)
			}
			e.store(&n)
			ch.stored = true
		}
		if !found {
			a.status, a.why = iana.StatusNoBinding, "no lease"
		}
		out = append(out, a)
	}
	return out
}

// shorten undoes the extension of leases on the other node's addresses when
// that node did not confirm it: it would give the address away at the end
// it knows. The client keeps it until then.
func (e *Engine) shorten(ctx context.Context, weak []weakLease, out []ia) {
	if len(weak) == 0 {
		return
	}
	now := e.Now()
	e.mu.Lock()
	for _, w := range weak {
		cur := e.leases[w.prev.ScopeID][w.prev.IP]
		if cur == nil || !cur.sameClient(&w.prev) || cur.State != StateBound {
			continue
		}
		n := *cur
		n.Ends = w.prev.Ends
		e.store(&n)
		out[w.ia].left = max(0, w.prev.Ends.Sub(now))
	}
	e.mu.Unlock()
	e.w.Wait(ctx)
}

// maxNoted bounds the "ignored" events remembered.
const maxNoted = 10000

// ignored logs why a client gets nothing, once a minute (e.mu held).
func (e *Engine) ignored(who *Lease, iface string, r Request) {
	now := e.Now()
	if at, ok := e.noted[who.DUID]; (ok && now.Sub(at) < time.Minute) || len(e.noted) >= maxNoted {
		return
	}
	e.noted[who.DUID] = now
	why := "aucune étendue IPv6 active pour cette interface"
	if r.Relay != "" {
		why = "aucune étendue IPv6 active pour le réseau du relais " + r.Relay
	}
	e.event("ignored", nil, who, iface, why)
}

// report writes the events of a message.
func (e *Engine) report(mt dhcpv6.MessageType, s *scopeRT, who Lease, iface string, out []ia, global iana.StatusCode) {
	kinds := map[dhcpv6.MessageType]string{dhcpv6.MessageTypeSolicit: "offer", dhcpv6.MessageTypeRequest: "ack",
		dhcpv6.MessageTypeRenew: "ack", dhcpv6.MessageTypeRebind: "ack", dhcpv6.MessageTypeRelease: "release",
		dhcpv6.MessageTypeDecline: "decline"}
	if global != iana.StatusSuccess {
		e.event("nak", s, &who, iface, "adresse d'un autre réseau")
	}
	for _, a := range out {
		l := who
		l.IP = a.addr
		switch {
		case a.addr.IsValid():
			detail := ""
			if mt == dhcpv6.MessageTypeDecline {
				detail = "le client a détecté un conflit d'adresse"
			}
			e.event(kinds[mt], s, &l, iface, detail)
		case mt == dhcpv6.MessageTypeRelease || mt == dhcpv6.MessageTypeDecline:
			// Nothing was held: nothing to report.
		case a.status == iana.StatusNoAddrsAvail:
			e.event("ignored", s, &l, iface, "aucune adresse libre dans la plage")
		default:
			if len(a.drop) > 0 {
				l.IP = a.drop[0]
			}
			e.event("nak", s, &l, iface, "adresse refusée, le client recommence")
		}
	}
}

// reply builds the answer.
func (s *scopeRT) reply(m *dhcpv6.Message, serverID dhcpv6.DUID, info Info, mt dhcpv6.MessageType, rapid bool, out []ia,
	global iana.StatusCode) *dhcpv6.Message {
	rep := &dhcpv6.Message{MessageType: mt, TransactionID: m.TransactionID}
	rep.AddOption(m.GetOneOption(dhcpv6.OptionClientID))
	dhcpv6.WithServerID(serverID)(rep)
	if rapid {
		dhcpv6.WithRapidCommit(rep)
	}
	switch m.MessageType {
	case dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		rep.AddOption(&dhcpv6.OptStatusCode{StatusCode: global})
	}
	for _, a := range out {
		o := &dhcpv6.OptIANA{IaId: a.id}
		switch m.MessageType {
		case dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
			if a.status == iana.StatusSuccess {
				continue
			}
		default:
			if a.addr.IsValid() {
				pref := min(time.Duration(s.Preferred)*time.Second, a.left)
				o.T1, o.T2 = pref/2, pref*4/5
				o.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: a.addr.AsSlice(), PreferredLifetime: pref, ValidLifetime: a.left})
			}
			for _, d := range a.drop {
				o.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: d.AsSlice()})
			}
		}
		if a.status != iana.StatusSuccess {
			o.Options.Add(&dhcpv6.OptStatusCode{StatusCode: a.status, StatusMessage: a.why})
		}
		rep.AddOption(o)
	}
	switch m.MessageType {
	case dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		return rep
	}
	if len(s.DNSServers) > 0 {
		info.DNS = nil
		for _, d := range s.DNSServers {
			info.DNS = append(info.DNS, net.ParseIP(d))
		}
	}
	if len(info.DNS) > 0 {
		dhcpv6.WithDNS(info.DNS...)(rep)
	}
	if s.Domain != "" {
		info.Domains = []string{s.Domain}
	}
	if len(info.Domains) > 0 {
		dhcpv6.WithDomainSearchList(info.Domains...)(rep)
	}
	return rep
}
