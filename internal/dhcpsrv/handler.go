package dhcpsrv

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/netif"
)

// Packet is a received request with its arrival context.
type Packet struct {
	Msg     *dhcpv4.DHCPv4
	IfIndex int        // receiving interface
	Dst     netip.Addr // destination address (broadcast or one of ours)
	Src     netip.Addr // UDP source address (invalid when unknown)

	// FrameMAC is the MAC address that sent the packet over the link, "" when
	// unknown. Hidden: it should be known and is not (see ethsrc.Reader).
	FrameMAC string
	Hidden   bool

	renewing bool // unicast renewal or release of a relayed client: scope chosen by ciaddr
}

// Reply is what to send back.
type Reply struct {
	Msg       *dhcpv4.DHCPv4
	To        netip.Addr // destination IP
	ToRelay   bool       // send to the relay (server port) instead of the client port
	Broadcast bool       // 255.255.255.255 on IfIndex
	IfIndex   int
	Src       netip.Addr // our address (server identifier)
}

// Relay agent sub-options (RFC 3046, RFC 3527).
var (
	subCircuitID     = dhcpv4.GenericOptionCode(1)
	subRemoteID      = dhcpv4.GenericOptionCode(2)
	subLinkSelection = dhcpv4.GenericOptionCode(5)
)

func ipOf(b net.IP) netip.Addr {
	a, ok := netip.AddrFromSlice(b.To4())
	if !ok {
		return netip.Addr{}
	}
	return a
}

// printable renders a relay sub-option: text when printable, else hex.
func printable(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	for _, c := range string(b) {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) {
			return hex.EncodeToString(b)
		}
	}
	return string(b)
}

func clientIDOf(m *dhcpv4.DHCPv4) string {
	b := m.Options.Get(dhcpv4.OptionClientIdentifier)
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = hex.EncodeToString([]byte{v})
	}
	return strings.Join(parts, ":")
}

// selectScope finds the scope for a request, or nil (the request is
// ignored). It never falls back to another scope: a client only ever gets
// an address of the network it is attached to. It also returns our address
// to use as server identifier.
func (e *Engine) selectScope(p Packet) (*scopeRT, netip.Addr) {
	m := p.Msg
	gi := ipOf(m.GatewayIPAddr)
	if gi.IsValid() && !gi.IsUnspecified() {
		s, _ := e.relayScope(p, gi)
		if s == nil {
			return nil, netip.Addr{}
		}
		return s, e.localAddr(p, s)
	}
	it, ok := e.ifaces[p.IfIndex]
	if !ok || !e.dhcpOn[it.Name] {
		return nil, netip.Addr{}
	}
	found := e.directScope(it)
	if found == nil || fromElsewhere(p, it, found) {
		return nil, netip.Addr{}
	}
	var src netip.Addr
	for _, a := range it.IPv4() {
		if found.prefix.Contains(a) {
			src = a
			break
		}
	}
	if !src.IsValid() {
		if v4 := it.IPv4(); len(v4) > 0 {
			src = v4[0]
		}
	}
	return found, src
}

// directScope returns the scope that serves the clients of an interface, or
// nil.
func (e *Engine) directScope(it netif.Interface) *scopeRT {
	var found *scopeRT
	for _, s := range e.ordered {
		if !s.Enabled || s.Interface == nil || *s.Interface != it.Name {
			continue
		}
		if found == nil {
			found = s
			continue
		}
		// Several scopes on one interface: the one holding the interface IP.
		for _, a := range it.IPv4() {
			if s.prefix.Contains(a) {
				found = s
			}
		}
	}
	return found
}

// fromElsewhere reports whether a request sent to one of our addresses comes
// from another network than the one it arrives on: its sender is not a client
// of the scope of this interface, however routing brought it here. A renewal
// of an address of that other network is let through: it gets a NAK.
func fromElsewhere(p Packet, it netif.Interface, s *scopeRT) bool {
	if !p.Dst.IsValid() || p.Dst == limitedBroadcast || !p.Src.IsValid() || p.Src.IsUnspecified() || s.prefix.Contains(p.Src) {
		return false
	}
	for _, a := range it.Addresses {
		if a.Prefix.Masked().Contains(p.Src) {
			return false
		}
	}
	req := ipOf(p.Msg.RequestedIPAddress())
	return p.Msg.MessageType() != dhcpv4.MessageTypeRequest || ipOf(p.Msg.ClientIPAddr) != p.Src ||
		req.IsValid() && !req.IsUnspecified() && req != p.Src
}

var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// renewScope returns the relayed scope of a unicast renewal (RFC 2131
// §4.3.2 RENEWING: giaddr 0, ciaddr set, sent to one of our addresses) or
// release (§4.4.6, sent the same way), or nil. Such a client is on a relayed
// network: the receiving interface says nothing about it, its address
// (ciaddr) does. Only relayed scopes: a client of a direct network renews on
// its own interface, and one that moved to another network must get a NAK
// there. To keep a client from claiming an address of another network, the
// packet must come from ciaddr, and request and release only touch a lease
// the client already holds.
func (e *Engine) renewScope(p Packet) *scopeRT {
	m := p.Msg
	mt := m.MessageType()
	if mt != dhcpv4.MessageTypeRequest && mt != dhcpv4.MessageTypeRelease {
		return nil
	}
	if gi := ipOf(m.GatewayIPAddr); gi.IsValid() && !gi.IsUnspecified() {
		return nil
	}
	ci := ipOf(m.ClientIPAddr)
	if !ci.IsValid() || ci.IsUnspecified() || (p.Src.IsValid() && p.Src != ci) {
		return nil
	}
	if sid := ipOf(m.ServerIdentifier()); mt == dhcpv4.MessageTypeRequest && sid.IsValid() && !sid.IsUnspecified() {
		return nil // SELECTING (a release always names its server)
	}
	if req := ipOf(m.RequestedIPAddress()); req.IsValid() && !req.IsUnspecified() && req != ci {
		return nil // INIT-REBOOT
	}
	if !e.isLocal(p.Dst) || e.servedDirectly(ci) {
		return nil
	}
	for _, s := range e.ordered {
		if s.Enabled && s.Relay && s.prefix.Contains(ci) {
			return s
		}
	}
	return nil
}

// isLocalLocked is isLocal for a caller that does not hold e.mu.
func (e *Engine) isLocalLocked(a netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isLocal(a)
}

// isLocal reports whether a is one of our interface addresses.
func (e *Engine) isLocal(a netip.Addr) bool {
	if !a.IsValid() || !a.Is4() {
		return false
	}
	for _, it := range e.ifaces {
		for _, ad := range it.Addresses {
			if ad.Prefix.Addr() == a {
				return true
			}
		}
	}
	return false
}

// relayScope selects the scope of a relayed request (giaddr = gi), or nil:
// why then tells what to change if the relay is a real one ("" when no scope
// is meant for it).
//
// giaddr and the options are written by whoever sent the packet, so:
//   - the relay must be known: gi in the network of an enabled relayed
//     scope, or listed in the relay agents of one;
//   - the packet must come from an address listed in the relay agents of the
//     scope, from gi (UDP source address) or, without such a list, from the
//     router this host sends to for gi: many relays send from their uplink;
//   - unless its address is listed, it must not come in on an interface where
//     clients are served, except when the way to gi is there;
//   - once the router on the way to gi is known by its MAC address, the packet
//     must come from it (see Paths.Sent);
//   - gi must not be the address of a client: one could name its own address
//     to pass for a relay;
//   - link selection (82.5) and subnet selection (118) only count when gi
//     is listed in the relay agents of the scope they designate: without
//     that a client could forge them (and giaddr) to get an address of
//     another network.
func (e *Engine) relayScope(p Packet, gi netip.Addr) (_ *scopeRT, why string) {
	m := p.Msg
	var s *scopeRT
	var sel netip.Addr
	if ri := m.RelayAgentInfo(); ri != nil {
		if b := ri.Get(subLinkSelection); len(b) == 4 {
			sel = netip.AddrFrom4([4]byte(b))
		}
	}
	if b := m.Options.Get(dhcpv4.OptionSubnetSelection); !sel.IsValid() && len(b) == 4 {
		sel = netip.AddrFrom4([4]byte(b))
	}
	if sel.IsValid() {
		for _, c := range e.ordered {
			if c.Enabled && c.Relay && c.prefix.Contains(sel) && c.trustsRelay(gi) {
				s = c
				break
			}
		}
	}
	// The network of the relay wins; the relay agent list is only a
	// fallback when no scope holds that address.
	if s == nil {
		for _, c := range e.ordered {
			if c.Enabled && c.Relay && c.prefix.Contains(gi) {
				s = c
				break
			}
		}
	}
	if s == nil {
		for _, c := range e.ordered {
			if c.Enabled && c.Relay && c.trustsRelay(gi) {
				s = c
				break
			}
		}
	}
	if s == nil {
		return nil, ""
	}
	known := gi == s.gateway || s.trustsRelay(gi)
	if !known && e.leasedTo(s, gi) {
		e.log.Debug("DHCP relayed request ignored: giaddr is leased to a client", "giaddr", gi, "src", p.Src, "scope", s.Name)
		return nil, "relais " + gi.String() + " refusé : cette adresse est louée à un client de l'étendue " + s.Name +
			" (si c'est bien un relais, ajoutez-la aux agents relais supplémentaires)"
	}
	if !p.Src.IsValid() {
		return s, ""
	}
	path, hasPath := e.pathTo(s, gi)
	here := hasPath && path.IfIndex == p.IfIndex
	switch {
	case s.trustsRelay(p.Src) || (p.Src == gi || p.Src == s.gateway) && (here || !e.servesClients(p.IfIndex)):
		return e.fromRouter(p, s, gi)
	case p.Src == gi || p.Src == s.gateway:
		why = "DHCP relayed request ignored: received on an interface where clients are served, not the one of its relay"
	case p.Src.IsUnspecified():
		// A client without an address forging giaddr: a relay has one.
		why = "DHCP relayed request ignored: sent without a source address"
	case e.servedDirectly(p.Src):
		why = "DHCP relayed request ignored: sent from a directly served network"
	case e.relayedClient(p.Src):
		// Only the relay (its gateway) sends from there. Without this, a
		// client of VLAN A could forge the giaddr of VLAN B and drain its
		// pool or squat its DNS names.
		why = "DHCP relayed request ignored: sent by a client of a relayed network"
	case len(s.RelayAgents) > 0 && !s.trustsRelay(gi):
		// The administrator listed where the relays of this scope send from.
		why = "DHCP relayed request ignored: not one of the relay agents of the scope"
	case here && path.Via == p.Src:
		// Relays often send from their interface towards us, not from giaddr.
		return e.fromRouter(p, s, gi)
	default:
		why = "DHCP relayed request ignored: neither the relay nor the router towards it"
	}
	e.log.Debug(why, "giaddr", gi, "src", p.Src, "scope", s.Name)
	if p.Src.IsUnspecified() {
		return nil, "demande relayée sans adresse source : ignorée"
	}
	return nil, "relais " + gi.String() + " refusé : la demande vient de " + p.Src.String() +
		" (si c'est bien votre relais, ajoutez cette adresse aux agents relais supplémentaires de l'étendue " + s.Name + ")"
}

// fromRouter ends relayScope for a request accepted by its addresses: a
// machine next to the router could write them too.
func (e *Engine) fromRouter(p Packet, s *scopeRT, gi netip.Addr) (*scopeRT, string) {
	from := p.Src
	path, ok := e.pathTo(s, from)
	if !ok { // the address of the router on the way to gi
		path, ok = e.pathTo(s, gi)
	}
	if !ok {
		return s, ""
	}
	if yes, sure := e.Paths.Sent(path, p.FrameMAC, p.Hidden); sure && !yes {
		e.log.Debug("DHCP relayed request ignored: not sent by the router of its relay", "giaddr", gi, "src", p.Src, "mac", p.FrameMAC, "scope", s.Name)
		return nil, "demande relayée refusée : elle porte l'adresse de votre relais (" + from.String() + "), mais une autre machine l'a envoyée" +
			frameText(p)
	}
	return s, ""
}

// frameText names the machine that sent a packet, for an event.
func frameText(p Packet) string {
	if p.FrameMAC == "" {
		return ""
	}
	return " (MAC " + p.FrameMAC + ")"
}

// pathKey is the address that stands for the network of a scope in e.Paths.
func (s *scopeRT) pathKey() netip.Addr {
	if s.prefix.Contains(s.gateway) {
		return s.gateway
	}
	return s.prefix.Masked().Addr().Next()
}

// pathKeys lists the addresses whose path is needed.
func pathKeys(scopes []*scopeRT) []netip.Addr {
	var out []netip.Addr
	for _, s := range scopes {
		if !s.Enabled || !s.Relay {
			continue
		}
		out = append(out, s.pathKey())
		for _, r := range s.RelayAgents {
			if a, err := netip.ParseAddr(r); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// pathTo returns how this host reaches a relay of the scope or an address of
// its network.
func (e *Engine) pathTo(s *scopeRT, a netip.Addr) (Path, bool) {
	if p, ok := e.Paths.To(a); ok || !s.prefix.Contains(a) {
		return p, ok
	}
	k := s.pathKey()
	p, ok := e.Paths.To(k)
	if p.Via == k {
		p.Via = a // on the link
	}
	return p, ok
}

// servesClients reports whether clients are served directly on an interface.
func (e *Engine) servesClients(ifIndex int) bool {
	it, ok := e.ifaces[ifIndex]
	return ok && (e.dhcpOn[it.Name] || e.directScope(it) != nil)
}

// leasedTo reports whether a is the address of a client of the scope: leased,
// and not reserved (a router may get its address from us).
func (e *Engine) leasedTo(s *scopeRT, a netip.Addr) bool {
	if !a.Is4() || s.reserved[dhcpconf.U32(a)] != nil {
		return false
	}
	l := e.leaseAt(s.ID, dhcpconf.U32(a))
	return l != nil && l.State == StateBound && l.Active(e.Now())
}

// relayedClient reports whether a is a host of a relayed network other than
// its gateway (the relay).
func (e *Engine) relayedClient(a netip.Addr) bool {
	for _, s := range e.ordered {
		if s.Enabled && s.Relay && s.prefix.Contains(a) && a != s.gateway {
			return true
		}
	}
	return false
}

// origin tells where a request comes from, for the rate limits: link names
// the network (an interface, or a scope behind it), client the client on it.
// giaddr is written by the sender, so only a scope that accepts the request
// counts, never giaddr itself; a request that names a relay without being
// accepted shares the limit of its interface, but not the names of its
// clients.
func (e *Engine) origin(p Packet) (link, client string) {
	link, mark := "if:"+strconv.Itoa(p.IfIndex), ""
	gi := ipOf(p.Msg.GatewayIPAddr)
	e.mu.Lock()
	if gi.IsValid() && !gi.IsUnspecified() {
		if s, _ := e.relayScope(p, gi); s != nil {
			link += "|relay:" + s.ID
		} else {
			mark = "?"
		}
	} else if s := e.renewScope(p); s != nil {
		link += "|renew:" + s.ID
	}
	e.mu.Unlock()
	return link, link + "|" + mark + string(p.Msg.ClientHWAddr)
}

// servedDirectly reports whether a is on a network where DHCP answers
// clients directly: a direct scope, or an interface with DHCP enabled.
func (e *Engine) servedDirectly(a netip.Addr) bool {
	for _, s := range e.ordered {
		if s.Enabled && !s.Relay && s.prefix.Contains(a) {
			return true
		}
	}
	for _, it := range e.ifaces {
		if !e.dhcpOn[it.Name] {
			continue
		}
		for _, ad := range it.Addresses {
			if ad.Prefix.Masked().Contains(a) {
				return true
			}
		}
	}
	return false
}

// trustsRelay reports whether a is listed in the scope's relay agents.
func (s *scopeRT) trustsRelay(a netip.Addr) bool {
	for _, r := range s.RelayAgents {
		if r == a.String() {
			return true
		}
	}
	return false
}

// localAddr returns our address for a relayed request: the unicast
// destination, else an interface address (the relay targets one of them).
func (e *Engine) localAddr(p Packet, s *scopeRT) netip.Addr {
	if p.Dst.IsValid() && p.Dst.Is4() && !p.Dst.IsMulticast() && p.Dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) && !p.Dst.IsUnspecified() {
		return p.Dst
	}
	if it, ok := e.ifaces[p.IfIndex]; ok {
		if v4 := it.IPv4(); len(v4) > 0 {
			return v4[0]
		}
	}
	return netip.Addr{}
}

// logSome logs a message caused by a request (see LogLimit).
func (e *Engine) logSome(level slog.Level, msg string, args ...any) { e.logs.Log(level, msg, args...) }

// Handle processes one request and returns the reply (nil = no answer).
func (e *Engine) Handle(ctx context.Context, p Packet) *Reply {
	r, ignored := e.handle(ctx, p)
	if ignored == later {
		return nil // see whenChecked
	}
	// The lease must be on disk before the client is told about it.
	e.persisted(ctx)
	if e.OnEvent != nil && ignored != nothing {
		e.emit(p, r, ignored)
	}
	return r
}

// maxClientID bounds option 61 (one option; longer ones are split over
// several, which no client does): it is kept with each lease.
const maxClientID = 255

// later: what becomes of the request is not known yet, whoever finds out
// reports it.
const later = "later"

// nothing: the message gave or ended no lease, there is nothing to report.
const nothing = "nothing"

// unknownClient is the reason logged when a scope serves known clients only.
const unknownClient = "client inconnu : l'étendue ne sert que les appareils réservés"

// handle processes a request. ignored tells why a request this node
// should answer got no reply (empty when there is nothing to report).
func (e *Engine) handle(ctx context.Context, p Packet) (_ *Reply, ignored string) {
	m := p.Msg
	if m.OpCode != dhcpv4.OpcodeBootRequest {
		return nil, ""
	}
	mt := m.MessageType()
	mac := m.ClientHWAddr.String()
	cid := clientIDOf(m)
	if len(m.Options.Get(dhcpv4.OptionClientIdentifier)) > maxClientID {
		e.log.Debug("DHCP request ignored: client identifier too long", "type", mt, "mac", mac, "ifindex", p.IfIndex)
		return nil, ""
	}
	if mac == "" && cid == "" {
		// No client identity (hlen 0, no option 61): it could not be told
		// apart from other such clients or from a declined address.
		e.log.Debug("DHCP request ignored: no client identity", "type", mt, "giaddr", m.GatewayIPAddr, "ifindex", p.IfIndex)
		return nil, ""
	}

	e.mu.Lock()
	var s *scopeRT
	var src netip.Addr
	if rs := e.renewScope(p); rs != nil {
		s, src, p.renewing = rs, p.Dst, true
	} else {
		s, src = e.selectScope(p)
		// The client answers an offer made before this node took a virtual
		// IP: it names, and expects, the address of that offer. Behind a
		// relay, that address is outside the network of the client.
		if sid := ipOf(m.ServerIdentifier()); s != nil && src.IsValid() && e.own[sid] && (s.prefix.Contains(sid) || p.relayed()) {
			src = sid
		}
	}
	if s == nil {
		e.mu.Unlock()
		e.log.Debug("DHCP request ignored: no scope for this interface/relay", "type", mt, "mac", mac,
			"giaddr", m.GatewayIPAddr, "ifindex", p.IfIndex)
		return nil, ""
	}
	if !src.IsValid() {
		e.mu.Unlock()
		e.logSome(slog.LevelWarn, "DHCP: no local IPv4 address to answer from", "scope", s.Name)
		return nil, ""
	}
	e.mu.Unlock()

	if !e.answers(p, mt, src) {
		return nil, ""
	}
	// Known clients only: no address for a client without a reservation.
	// Ignored rather than refused (NAK), like "deny unknown-clients": another
	// server may serve it. Its current lease simply runs out.
	if s.KnownOnly && s.reservationFor(mac, cid) == nil &&
		(mt == dhcpv4.MessageTypeDiscover || mt == dhcpv4.MessageTypeRequest) {
		if sid := ipOf(m.ServerIdentifier()); sid.IsValid() && !sid.IsUnspecified() && sid != src {
			return nil, "" // it chose another server: nothing to report
		}
		e.log.Debug("DHCP request ignored: unknown client", "type", mt, "mac", mac, "scope", s.Name)
		return nil, unknownClient
	}
	switch mt {
	case dhcpv4.MessageTypeDiscover:
		return e.discover(ctx, p, s, src, mac, cid)
	case dhcpv4.MessageTypeRequest:
		r, weak := e.request(ctx, p, s, src, mac, cid)
		if r != nil && r.Msg.MessageType() == dhcpv4.MessageTypeAck && e.Sync != nil {
			// The peer must know the lease before the client uses it.
			if !e.Sync(ctx) && weak != nil {
				return e.shorten(ctx, p, s, src, weak), ""
			}
		}
		return r, ""
	case dhcpv4.MessageTypeDecline:
		return nil, e.decline(ctx, p, s, src, mac, cid)
	case dhcpv4.MessageTypeRelease:
		return nil, e.release(ctx, p, s, mac, cid)
	case dhcpv4.MessageTypeInform:
		// The ACK goes to ciaddr by unicast: it must be an address of the
		// client's network, not any host the sender names.
		if ci := ipOf(m.ClientIPAddr); ci.IsValid() && !ci.IsUnspecified() && !s.prefix.Contains(ci) {
			e.log.Debug("DHCP INFORM ignored: client address outside its network", "mac", mac, "ciaddr", ci, "scope", s.Name)
			return nil, ""
		}
		return e.reply(p, s, src, dhcpv4.MessageTypeAck, netip.Addr{}, 0), nothing
	}
	return nil, ""
}

// relayed reports whether a relay sent the message.
func (p Packet) relayed() bool {
	gi := ipOf(p.Msg.GatewayIPAddr)
	return gi.IsValid() && !gi.IsUnspecified()
}

// answers applies the HA rules: in load balancing each client is served
// by the node owning its RFC 3074 bucket. A client that picked us (server
// identifier), or renews or asks for options by unicast to our address, is
// always answered.
func (e *Engine) answers(p Packet, mt dhcpv4.MessageType, src netip.Addr) bool {
	m := p.Msg
	switch mt {
	case dhcpv4.MessageTypeRelease, dhcpv4.MessageTypeDecline:
		return true
	case dhcpv4.MessageTypeRequest:
		if sid := ipOf(m.ServerIdentifier()); sid.IsValid() && !sid.IsUnspecified() {
			return true // SELECTING: handled (ignored if another server was chosen)
		}
		if ci := ipOf(m.ClientIPAddr); ci.IsValid() && !ci.IsUnspecified() && (p.Dst == src || e.isLocalLocked(p.Dst)) {
			return true // RENEWING: unicast to us (src may be the virtual IP, the client uses the address of the node)
		}
	case dhcpv4.MessageTypeInform:
		// Sent to us alone: nobody else will answer. A relay sends to every
		// node: the usual rule.
		if !p.relayed() && (p.Dst == src || e.isLocalLocked(p.Dst)) {
			return true
		}
	}
	e.mu.Lock()
	serves := e.Serves
	e.mu.Unlock()
	if serves(ClientHash(m)) {
		return true
	}
	// The client has been trying for a while (its partner may be restarting):
	// answer anyway, from our own half of the pool (RFC 3074 §6, like ISC
	// dhcpd "load balance max seconds"). Only in load balancing: a passive
	// node (serving no bucket) never answers.
	return (mt == dhcpv4.MessageTypeDiscover || mt == dhcpv4.MessageTypeRequest || mt == dhcpv4.MessageTypeInform) && m.NumSeconds >= LoadBalanceMaxSecs &&
		servesAny(serves)
}

// servesAny reports whether a node serves at least one bucket.
func servesAny(serves func(byte) bool) bool {
	for b := 0; b < 256; b++ {
		if serves(byte(b)) {
			return true
		}
	}
	return false
}

// LoadBalanceMaxSecs: above this "secs" value, both nodes answer a client.
const LoadBalanceMaxSecs = 5

// ownsAny reports whether a node may give new addresses.
func ownsAny(owns func(string, uint32) bool) bool {
	for ip := range uint32(256) {
		if owns("", ip) {
			return true
		}
	}
	return false
}

// OwnsAll reports whether a node may give every address: its peer is stopped, or
// gives none.
func OwnsAll(owns func(string, uint32) bool) bool {
	for ip := range uint32(256) {
		if !owns("", ip) {
			return false
		}
	}
	return true
}

// leaseFields notes what a request says of its client; cur is the lease the
// client has on this address, nil if none.
func (e *Engine) leaseFields(p Packet, l, cur *Lease) {
	m := p.Msg
	if h := dhcpconf.Hostname(m.HostName()); h != "" {
		l.Hostname = h
	}
	if p.renewing && cur != nil {
		// A relayed client renews without its relay, which is the only one to
		// tell where the client is: what it said still holds.
		l.GIAddr, l.CircuitID, l.RemoteID = cur.GIAddr, cur.CircuitID, cur.RemoteID
		return
	}
	if gi := ipOf(m.GatewayIPAddr); gi.IsValid() && !gi.IsUnspecified() {
		l.GIAddr = gi.String()
	} else {
		l.GIAddr = ""
	}
	if ri := m.RelayAgentInfo(); ri != nil {
		l.CircuitID = printable(ri.Get(subCircuitID))
		l.RemoteID = printable(ri.Get(subRemoteID))
	}
}

// usedBy reports whether l is the lease that the client uses now, maybe with
// another client identifier (network boot, then the system): the reservation
// tells that it is the same device.
func (s *scopeRT) usedBy(l *Lease, mac, cid string, now time.Time) bool {
	if l == nil || l.State != StateBound || !l.Active(now) {
		return false
	}
	r := s.reservationFor(mac, cid)
	return l.sameClient(mac, cid) || r != nil && r.IP == l.IP.String() && reservationMatches(r, l.MAC, l.ClientID)
}

func (e *Engine) discover(ctx context.Context, p Packet, s *scopeRT, src netip.Addr, mac, cid string) (_ *Reply, ignored string) {
	requested := ipOf(p.Msg.RequestedIPAddress())
	skip := map[uint32]bool{}
	for attempt := 0; attempt < 4; attempt++ {
		e.mu.Lock()
		now := e.Now()
		if e.crowded(p, s, mac, cid, now) {
			e.mu.Unlock()
			e.logSome(slog.LevelWarn, "DHCP: too many addresses for one machine", "scope", s.Name, "mac", mac, "machine", p.FrameMAC)
			return nil, tooManyAddrs + frameText(p)
		}
		ip, ok := e.pick(s, mac, cid, requested, now, skip)
		if !ok {
			reserved := s.reservationFor(mac, cid) != nil
			e.mu.Unlock()
			if !reserved { // else pick said why the reserved address is unavailable
				e.logSome(slog.LevelWarn, "DHCP pool exhausted", "scope", s.Name, "mac", mac)
			}
			return nil, ""
		}
		u := dhcpconf.U32(ip)
		cur := e.leaseAt(s.ID, u)
		known := s.usedBy(cur, mac, cid, now)
		needPing := s.PingCheck && e.Pinger != nil && !known
		if needPing {
			if e.pending[s.ID] == nil {
				e.pending[s.ID] = map[uint32]bool{}
			}
			e.pending[s.ID][u] = true
		}
		e.mu.Unlock()

		if needPing {
			inUse := e.Pinger.InUse(ctx, ip)
			e.mu.Lock()
			delete(e.pending[s.ID], u)
			if x := e.leaseAt(s.ID, u); inUse && x != nil && x.State == StateBound && x.Active(e.Now()) {
				// Given by the other node during the ping: its device answers.
				if !s.usedBy(x, mac, cid, e.Now()) {
					e.mu.Unlock()
					skip[u] = true
					continue
				}
				inUse = false
			}
			if inUse {
				e.logSome(slog.LevelWarn, "DHCP: address answers to ping, marked as in conflict", "ip", ip, "scope", s.Name)
				prev := e.leaseAt(s.ID, u)
				var was Lease
				if prev != nil {
					was = *prev
				}
				e.store(ctx, &Lease{ScopeID: s.ID, IP: ip, State: StateDeclined, Starts: now, Ends: now.Add(s.conflictHold(u, mac, cid))})
				e.mu.Unlock()
				e.endReplaced(ctx, s, was)
				skip[u] = true
				continue
			}
			e.mu.Unlock()
		}

		e.mu.Lock()
		now = e.Now()
		// Re-check after the ping: another request may have taken it.
		if !e.usable(s, u, mac, cid, now) && s.reservationFor(mac, cid) == nil {
			e.mu.Unlock()
			skip[u] = true
			continue
		}
		cur = e.leaseAt(s.ID, u) // may have changed during the ping
		offer := func() *Reply {
			return e.reply(p, s, src, dhcpv4.MessageTypeOffer, ip, time.Duration(s.LeaseTime)*time.Second)
		}
		if cur != nil && cur.sameClient(mac, cid) && cur.State == StateBound && cur.Active(now) {
			// A bound client re-discovering keeps its lease, as it is: the
			// REQUEST that follows changes it. Stored again here, it would look
			// more recent than the one the other node may be giving now.
			e.mu.Unlock()
			return offer(), ""
		}
		var was Lease
		if cur != nil {
			was = *cur
		}
		l := &Lease{ScopeID: s.ID, IP: ip, MAC: mac, ClientID: cid, State: StateOffered, Starts: now, Ends: now.Add(offerHold)}
		if cur != nil && cur.sameClient(mac, cid) {
			l.Hostname, l.DNSName = cur.Hostname, cur.DNSName
		}
		e.leaseFields(p, l, sameHolder(cur, mac, cid))
		l.seenFrom(p, sameHolder(cur, mac, cid))
		e.store(ctx, l)
		e.mu.Unlock()
		// A bound lease past its end, not swept yet (maybe another client's):
		// its DNS records must not point to the new holder.
		e.endReplaced(ctx, s, was)
		return offer(), ""
	}
	return nil, ""
}

// endReplaced ends the DNS records of a bound lease that was just replaced
// by another lease of its address (call it without e.mu).
func (e *Engine) endReplaced(ctx context.Context, s *scopeRT, was Lease) {
	if was.State == StateBound && e.Hooks != nil {
		e.Hooks.Ended(ctx, s.Scope, was)
	}
}

func (e *Engine) nak(p Packet, s *scopeRT, src netip.Addr) *Reply {
	return e.reply(p, s, src, dhcpv4.MessageTypeNak, netip.Addr{}, 0)
}

// request answers a DHCPREQUEST. weak is set when it extends the client's
// lease (weak: as it was) on an address of the other node's share: that node
// must know the new end before the client does.
func (e *Engine) request(ctx context.Context, p Packet, s *scopeRT, src netip.Addr, mac, cid string) (r *Reply, weak *Lease) {
	m := p.Msg
	sid := ipOf(m.ServerIdentifier())
	ciaddr := ipOf(m.ClientIPAddr)
	want := ipOf(m.RequestedIPAddress())
	if !want.IsValid() || want.IsUnspecified() {
		want = ciaddr // RENEWING / REBINDING
	}
	if sid.IsValid() && !sid.IsUnspecified() && sid != src {
		// SELECTING another server's offer: free ours.
		e.mu.Lock()
		// Only our own offer: the chosen server's offer reached us through
		// lease sync and must stay untouched. Nor when it was for the same
		// address (reservation): that server is giving it now, and our release,
		// sent to it, would end the new lease.
		if l := e.clientLease(s.ID, mac, cid); l != nil && l.IP != want && l.State == StateOffered && (l.Owner == "" || l.Owner == e.NodeID) {
			nl := *l
			nl.State, nl.Ends = StateReleased, e.Now()
			e.store(ctx, &nl)
		}
		e.chose(p, s, sid, want, mac, cid)
		e.mu.Unlock()
		return nil, nil
	}
	if !want.IsValid() || want.IsUnspecified() {
		return e.nak(p, s, src), nil
	}
	// Isolation: an address outside this scope's network is always refused.
	if !s.prefix.Contains(want) {
		e.logSome(slog.LevelInfo, "DHCP NAK: requested address is not in the client's network", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	}
	e.mu.Lock()
	now := e.Now()
	u := dhcpconf.U32(want)
	cur := e.leaseAt(s.ID, u)
	mine := cur != nil && cur.sameClient(mac, cid) && (cur.State == StateOffered || cur.State == StateBound)
	res := s.reservationFor(mac, cid)
	switch {
	case p.renewing && cur != nil && cur.State == StateBound && cur.ClientID != cid:
		// This client is known by its source address only, which can be
		// forged: its identifier must be the one of the lease, not just its
		// MAC address.
		e.mu.Unlock()
		e.logSome(slog.LevelInfo, "DHCP NAK: relayed renewal with another client identifier", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	case res != nil && res.IP != want.String():
		e.mu.Unlock()
		return e.nak(p, s, src), nil // the client must move to its reserved address
	case cur != nil && cur.State == StateReleased && cur.sameClient(mac, cid) && ciaddr.IsValid() && !ciaddr.IsUnspecified():
		// Released from the UI: a renewal gets a NAK, the client starts over.
		e.mu.Unlock()
		e.logSome(slog.LevelInfo, "DHCP NAK: lease was released", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	case res != nil && (e.own[want] || e.fixed[want]):
		e.mu.Unlock()
		e.logSome(slog.LevelWarn, "DHCP NAK: reserved address is one of this server or of the cluster", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	case res != nil:
		// Reserved for this client (maybe no lease yet, e.g. after a restart).
		if cur != nil && cur.Active(now) && !cur.sameClient(mac, cid) && !reservationMatches(res, cur.MAC, cur.ClientID) {
			st := cur.State
			e.mu.Unlock()
			e.logSome(slog.LevelInfo, "DHCP NAK: reserved address unavailable", "mac", mac, "ip", want, "scope", s.Name, "state", st)
			return e.nak(p, s, src), nil
		}
	case mine && !cur.Active(now) && !e.Owns(s.ID, u):
		// Expired lease on an address this node does not hand out now
		// (renew-only while cut from the peer, or the peer's half): the
		// other node may have given it to someone else meanwhile.
		e.mu.Unlock()
		e.logSome(slog.LevelInfo, "DHCP NAK: expired lease on an address not owned by this node", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	case mine:
		// The configuration may have changed since the lease was given
		// (exclusion, new range, reservation for another client).
		// The lease ends now, so the address can go to its new holder.
		if !e.allocatable(s, u, mac, cid) {
			was, nl := *cur, *cur
			nl.State, nl.Ends, nl.DNSName = StateReleased, now, ""
			e.store(ctx, &nl)
			e.mu.Unlock()
			e.logSome(slog.LevelInfo, "DHCP NAK: address no longer available", "mac", mac, "ip", want, "scope", s.Name)
			if was.State == StateBound && e.Hooks != nil {
				e.Hooks.Ended(ctx, s.Scope, was)
			}
			return e.nak(p, s, src), nil
		}
	case cur == nil && !ownsAny(e.Owns) && e.allocatable(s, u, mac, cid):
		// This node gives no new address: it is cut from the other one, or did
		// not get its leases yet. That one may know this lease: refusing it
		// would make the client drop an address that is its own.
		e.mu.Unlock()
		e.log.Debug("DHCP request ignored: unknown lease, maybe one of the other node", "mac", mac, "ip", want, "scope", s.Name)
		return nil, nil
	case p.renewing:
		// Scope chosen by ciaddr, outside the receiving network: only a
		// lease the client already holds is renewed.
		e.mu.Unlock()
		e.logSome(slog.LevelInfo, "DHCP NAK: unknown lease renewed from a relayed network", "mac", mac, "ip", want, "scope", s.Name)
		return e.nak(p, s, src), nil
	default:
		// INIT-REBOOT or renewal of a lease we do not know (lost database,
		// other node...): accept only if the address is free and allocatable.
		if !e.usable(s, u, mac, cid, now) || e.crowded(p, s, mac, cid, now) || ((cur == nil || !cur.Active(now)) && !e.Owns(s.ID, u)) {
			e.mu.Unlock()
			e.logSome(slog.LevelInfo, "DHCP NAK: address not available", "mac", mac, "ip", want, "scope", s.Name)
			return e.nak(p, s, src), nil
		}
	}
	// Anyone on the network can write the MAC address of a device in use: a
	// request for another address must not take it its lease and its name.
	var olds []Lease
	for _, o := range e.clientLeases(s.ID, mac, cid) {
		if o.IP == want || o.State != StateBound || !o.Active(now) {
			continue
		}
		if (direct(p) && !o.fromHolder(p) || otherPort(p, o)) && res == nil && e.allocatable(s, dhcpconf.U32(o.IP), mac, cid) {
			// Not from the machine of the lease, and nothing makes that one move.
			// If it is the device after all (it changed port), it starts over and is
			// offered the address it has.
			ip := o.IP
			e.mu.Unlock()
			e.log.Debug("DHCP NAK: the client has another lease, of another machine", "mac", mac, "ip", want, "lease", ip, "scope", s.Name)
			r := e.nak(p, s, src)
			if r != nil {
				r.Msg.UpdateOption(dhcpv4.OptMessage("demande " + notHolder))
			}
			return r, nil
		}
		olds = append(olds, *o)
	}
	// Its frames can be forged too: the older lease only ends once nobody
	// answers at its address. Until then the client has both.
	check := direct(p) && e.Who != nil || !direct(p) && e.Pinger != nil
	if !check && !p.renewing {
		olds = nil // ended below
	}
	lt := time.Duration(s.LeaseTime) * time.Second
	l := &Lease{ScopeID: s.ID, IP: want, MAC: mac, ClientID: cid, State: StateBound, Starts: now, Ends: now.Add(lt)}
	wasBound := cur != nil && cur.State == StateBound && cur.sameClient(mac, cid) && cur.Active(now)
	if res == nil && mine && l.Ends.After(cur.Ends) && !e.Owns(s.ID, u) {
		prev := *cur
		weak = &prev
	}
	if cur != nil && cur.sameClient(mac, cid) {
		l.Hostname, l.DNSName = cur.Hostname, cur.DNSName
		if cur.State == StateBound && cur.DNSName != "" {
			// Not that of an ended lease: the name may have moved again since.
			l.NameFrom = cur.NameFrom
		}
	}
	e.leaseFields(p, l, sameHolder(cur, mac, cid))
	if cur != nil && (p.renewing || direct(p) && cur.sameClient(mac, cid) && !cur.fromHolder(p)) {
		// Renamed through its relay only, the source may be forged; and by the
		// client itself, not by a neighbor.
		l.Hostname = cur.Hostname
	}
	l.seenFrom(p, sameHolder(cur, mac, cid))
	nameChanged := cur == nil || cur.Hostname != l.Hostname
	// The client moved: its other leases of the scope end now. Stored before
	// the new lease so the peer applies them in this order, and not reported
	// to Hooks.Ended (that would drop the DNS records of the new address):
	// Hooks.Bound below replaces the client's records.
	// The DNS owner is the lease key: when the client identifier appears or
	// disappears (same MAC), the records of the old key are ended too.
	var ended []Lease
	moved := false
	for _, o := range e.clientLeases(s.ID, mac, cid) {
		if o.IP != want && (o.State == StateOffered || o.State == StateBound) &&
			!slices.ContainsFunc(olds, func(x Lease) bool { return x.IP == o.IP }) {
			ol := *o
			ol.State, ol.Ends, ol.DNSName = StateReleased, now, ""
			e.store(ctx, &ol)
			moved = moved || o.State == StateBound
			if o.Key() != l.Key() {
				ended = append(ended, *o)
			}
		}
	}
	// A bound lease of another client, past its end but not swept yet: its
	// DNS records must not point to the new holder.
	keyChanged := false
	if cur != nil && (!cur.sameClient(mac, cid) || cur.Key() != l.Key()) {
		ended = append(ended, *cur)
		keyChanged = cur.sameClient(mac, cid) && cur.State == StateBound
	}
	e.store(ctx, l)
	nameWaits := e.nameWaits(l)
	e.mu.Unlock()

	if check {
		for _, o := range olds {
			e.whenChecked(&e.olds, maxOld, p, o, "fin du bail "+o.IP.String()+" ", func(ctx context.Context) bool { return e.endOld(ctx, s, o) })
		}
	}
	for _, o := range ended {
		e.endReplaced(ctx, s, o)
	}
	if e.Hooks != nil && !nameWaits && (!wasBound || nameChanged || moved || keyChanged || l.DNSName == "") {
		name := e.Hooks.Bound(ctx, s.Scope, *l)
		if _, _, bound := e.boundNow(*l); !bound {
			e.Hooks.Ended(ctx, s.Scope, *l) // ended meanwhile
		} else if name != l.DNSName {
			e.mu.Lock()
			if cur := e.leaseAt(s.ID, u); cur != nil && cur.sameClient(mac, cid) {
				c := *cur
				c.DNSName = name
				if name == "" {
					c.NameFrom = ""
				}
				e.store(ctx, &c)
			}
			e.mu.Unlock()
		}
	}
	return e.reply(p, s, src, dhcpv4.MessageTypeAck, want, lt), weak
}

// endOld ends a lease of a client that took another address of the scope, as
// the lease was then: not if it was renewed since. The name goes to the other
// lease (see setLease).
func (e *Engine) endOld(ctx context.Context, s *scopeRT, was Lease) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.leaseAt(was.ScopeID, dhcpconf.U32(was.IP))
	if cur == nil || cur.State != StateBound || cur.HLC != was.HLC {
		return false
	}
	e.queueEnded(s.Scope, *cur)
	nl := *cur
	nl.State, nl.Ends, nl.DNSName = StateReleased, e.Now(), ""
	e.store(ctx, &nl)
	return true
}

// shorten undoes the extension of a lease on an address of the other node's
// share when that node did not confirm it: it would give the address to
// another client at the end it knows. The client keeps it until then.
func (e *Engine) shorten(ctx context.Context, p Packet, s *scopeRT, src netip.Addr, prev *Lease) *Reply {
	e.mu.Lock()
	cur := e.leaseAt(s.ID, dhcpconf.U32(prev.IP))
	if cur != nil && cur.State == StateBound && cur.sameClient(prev.MAC, prev.ClientID) && cur.Ends.After(prev.Ends) {
		nl := *cur
		nl.Ends = prev.Ends
		e.store(ctx, &nl)
	}
	left := prev.Ends.Sub(e.Now())
	e.mu.Unlock()
	if left < time.Second {
		return nil // over: the client starts again
	}
	return e.reply(p, s, src, dhcpv4.MessageTypeAck, prev.IP, left)
}

// direct reports whether a request comes from a client of a network served
// directly, not through a relay.
func direct(p Packet) bool {
	gi := ipOf(p.Msg.GatewayIPAddr)
	return !p.renewing && (!gi.IsValid() || gi.IsUnspecified())
}

// sameHolder returns cur when it is a lease of the client, else nil.
func sameHolder(cur *Lease, mac, cid string) *Lease {
	if cur == nil || !cur.sameClient(mac, cid) {
		return nil
	}
	return cur
}

// otherPort reports whether a relayed request comes from another port of the
// network than the lease, as told by its relay (option 82).
func otherPort(p Packet, l *Lease) bool {
	ri := p.Msg.RelayAgentInfo()
	if ri == nil {
		return false
	}
	c, r := printable(ri.Get(subCircuitID)), printable(ri.Get(subRemoteID))
	return c != "" && l.CircuitID != "" && c != l.CircuitID || r != "" && l.RemoteID != "" && r != l.RemoteID
}

const (
	// minCrowd: a machine may always have this many addresses in a scope.
	minCrowd     = 16
	tooManyAddrs = "la même machine a déjà la moitié des adresses de l'étendue"
)

// crowded reports whether the machine that sent the request has half of the
// range already, under other MAC addresses, and asks for one more address. A
// host of virtual machines or a Wi-Fi repeater has many, but one machine must
// not take them all. A reserved client is always served (e.mu held).
func (e *Engine) crowded(p Packet, s *scopeRT, mac, cid string, now time.Time) bool {
	if !direct(p) || p.FrameMAC == "" || p.FrameMAC == mac || s.end < s.start || s.reservationFor(mac, cid) != nil {
		return false
	}
	if l := e.clientLease(s.ID, mac, cid); l != nil && l.Active(now) {
		return false
	}
	n, most := 0, max(minCrowd, int(s.end-s.start+1)/2)
	for _, l := range e.leases[s.ID] {
		if l.via == p.FrameMAC && l.MAC != p.FrameMAC && l.Active(now) {
			if n++; n >= most {
				return true
			}
		}
	}
	return false
}

const (
	notHolder = "ignorée : envoyée par une autre machine que celle du bail"
	stillUsed = "ignorée : l'appareil du bail répond encore à cette adresse"
	tooMany   = "ignorée : trop de vérifications en cours"
)

func (e *Engine) decline(ctx context.Context, p Packet, s *scopeRT, src netip.Addr, mac, cid string) (ignored string) {
	ip := ipOf(p.Msg.RequestedIPAddress())
	if !ip.IsValid() || !s.prefix.Contains(ip) {
		return nothing
	}
	if sid := ipOf(p.Msg.ServerIdentifier()); sid.IsValid() && !sid.IsUnspecified() && sid != src {
		return nothing // an address given by another server
	}
	// Only the client we offered or gave the address to may decline it, just
	// after it got it: it checks the address before using it. Anyone on the
	// network can write its MAC address: a lease in use is left alone.
	lease := func(now time.Time) *Lease {
		cur := e.leaseAt(s.ID, dhcpconf.U32(ip))
		if cur == nil || !cur.sameClient(mac, cid) || cur.ClientID != "" && cur.ClientID != cid || !cur.Active(now) ||
			cur.State != StateOffered && (cur.State != StateBound || now.Sub(cur.Starts) > declineWindow) {
			return nil
		}
		return cur
	}
	end := func(ctx context.Context) bool {
		e.mu.Lock()
		now := e.Now()
		cur := lease(now)
		if cur == nil {
			e.mu.Unlock()
			return false
		}
		hold := s.conflictHold(dhcpconf.U32(ip), mac, cid)
		was := *cur
		e.logSome(slog.LevelWarn, "DHCP DECLINE: address already used on the network", "ip", ip, "mac", mac, "scope", s.Name)
		e.store(ctx, &Lease{ScopeID: s.ID, IP: ip, State: StateDeclined, Starts: now, Ends: now.Add(hold)})
		e.mu.Unlock()
		if was.State == StateBound && e.Hooks != nil {
			e.Hooks.Ended(ctx, s.Scope, was)
		}
		return true
	}
	e.mu.Lock()
	cur := lease(e.Now())
	if cur == nil {
		e.mu.Unlock()
		return nothing
	}
	was := *cur
	e.mu.Unlock()
	if direct(p) && !was.fromHolder(p) || otherPort(p, &was) {
		return "refus d'adresse (DECLINE) " + notHolder + frameText(p)
	}
	// Behind a relay, the machine in conflict answers a ping as well as the
	// client would: nothing to check.
	if !direct(p) || e.Who == nil {
		end(ctx)
		return ""
	}
	return e.whenChecked(&e.checks, maxChecks, p, was, "refus d'adresse (DECLINE) ", end)
}

func (e *Engine) release(ctx context.Context, p Packet, s *scopeRT, mac, cid string) (ignored string) {
	ip := ipOf(p.Msg.ClientIPAddr)
	if !ip.Is4() {
		return nothing
	}
	// A client releases its address from that address (RFC 2131 §4.4.6). A
	// neighbor that knows its MAC address does not get further.
	if gi := ipOf(p.Msg.GatewayIPAddr); (!gi.IsValid() || gi.IsUnspecified()) && p.Src.IsValid() && p.Src != ip {
		e.log.Debug("DHCP RELEASE ignored: not sent from the released address", "mac", mac, "ip", ip, "src", p.Src, "scope", s.Name)
		return "libération ignorée : envoyée depuis une autre adresse que celle du bail"
	}
	e.mu.Lock()
	cur := e.leaseAt(s.ID, dhcpconf.U32(ip))
	if cur == nil || !cur.sameClient(mac, cid) || cur.ClientID != "" && cur.ClientID != cid || cur.State != StateBound {
		e.mu.Unlock()
		return nothing
	}
	was := *cur
	e.mu.Unlock()
	if direct(p) && !was.fromHolder(p) || otherPort(p, &was) || p.renewing && !e.onItsWay(p, s, ip) {
		return "libération " + notHolder + frameText(p)
	}
	end := func(ctx context.Context) bool {
		e.mu.Lock()
		cur := e.leaseAt(s.ID, dhcpconf.U32(ip))
		if cur == nil || cur.State != StateBound || cur.HLC != was.HLC {
			e.mu.Unlock() // renewed meanwhile
			return false
		}
		nl := *cur
		nl.State, nl.Ends, nl.DNSName = StateReleased, e.Now(), ""
		e.store(ctx, &nl)
		e.mu.Unlock()
		if e.Hooks != nil {
			e.Hooks.Ended(ctx, s.Scope, was)
		}
		return true
	}
	if direct(p) && e.Who == nil || !direct(p) && e.Pinger == nil {
		end(ctx)
		return ""
	}
	return e.whenChecked(&e.checks, maxChecks, p, was, "libération ", end)
}

// onItsWay reports whether a unicast release of a relayed client comes the way
// that leads to its network: by that interface, or at least from that router.
func (e *Engine) onItsWay(p Packet, s *scopeRT, ip netip.Addr) bool {
	if e.Paths == nil {
		return true
	}
	path, ok := e.pathTo(s, ip)
	if !ok {
		return false
	}
	yes, sure := e.Paths.Sent(path, p.FrameMAC, p.Hidden)
	return yes || !sure && p.IfIndex == path.IfIndex
}

// reply builds an OFFER/ACK/NAK with the scope options and its destination.
func (e *Engine) reply(p Packet, s *scopeRT, src netip.Addr, mt dhcpv4.MessageType, yiaddr netip.Addr, lease time.Duration) *Reply {
	req := p.Msg
	mods := []dhcpv4.Modifier{dhcpv4.WithMessageType(mt), dhcpv4.WithServerIP(net.IP(src.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(src.AsSlice())))}
	if mt != dhcpv4.MessageTypeNak {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptSubnetMask(dhcpconf.Mask(s.prefix))),
			dhcpv4.WithOption(dhcpv4.OptBroadcastAddress(net.IP(dhcpconf.Broadcast(s.prefix).AsSlice()))))
		if yiaddr.IsValid() {
			mods = append(mods, dhcpv4.WithYourIP(net.IP(yiaddr.AsSlice())),
				dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(lease)),
				dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(lease/2)),
				dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(lease*7/8)))
		}
		if s.gateway.IsValid() {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptRouter(net.IP(s.gateway.AsSlice()))))
		}
		if ips := toIPs(s.DNSServers); len(ips) > 0 {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDNS(ips...)))
		}
		if ips := toIPs(s.NTPServers); len(ips) > 0 {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptNTPServers(ips...)))
		}
		if s.Domain != "" {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDomainName(s.Domain)))
		}
		boot := s.bootFor(req)
		if boot.NextServer != "" {
			if a, err := netip.ParseAddr(boot.NextServer); err == nil {
				mods = append(mods, dhcpv4.WithServerIP(net.IP(a.AsSlice())))
			}
		}
		if boot.BootFile != "" {
			mods = append(mods, func(d *dhcpv4.DHCPv4) { d.BootFileName = boot.BootFile })
		}
		for _, o := range boot.Options {
			if b, err := o.Encode(); err == nil {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(o.Code), b)))
			}
		}
	}
	// RFC 3046: echo the relay agent information.
	if raw := req.Options.Get(dhcpv4.OptionRelayAgentInformation); len(raw) > 0 {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionRelayAgentInformation, raw)))
	}
	msg, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		e.log.Error("DHCP reply build failed", "err", err)
		return nil
	}
	r := &Reply{Msg: msg, Src: src, IfIndex: p.IfIndex}
	gi := ipOf(req.GatewayIPAddr)
	ci := ipOf(req.ClientIPAddr)
	switch {
	case gi.IsValid() && !gi.IsUnspecified():
		r.To, r.ToRelay, r.IfIndex = gi, true, 0
		if mt == dhcpv4.MessageTypeNak {
			msg.SetBroadcast() // the relay must broadcast a NAK
		}
	case p.renewing:
		// A relayed client renewing by unicast: a broadcast would reach
		// another network.
		r.To, r.IfIndex = ci, 0
	case mt == dhcpv4.MessageTypeNak:
		r.Broadcast = true
	case ci.IsValid() && !ci.IsUnspecified() && (ci == yiaddr || (mt == dhcpv4.MessageTypeAck && !yiaddr.IsValid())):
		// Unicast to ciaddr only when it is the client's address: renewal
		// (RENEWING / REBINDING) or INFORM (checked by the caller), never
		// any host the sender names.
		r.To = ci
	default:
		// No IP yet: broadcast on the receiving interface (works with every
		// client without writing the host ARP table).
		r.Broadcast = true
	}
	return r
}

func toIPs(list []string) []net.IP {
	var out []net.IP
	for _, s := range list {
		if ip := net.ParseIP(s).To4(); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}
