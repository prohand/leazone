package dhcp6

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"

	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/ratelimit"
)

// DefaultPort is the DHCPv6 server port.
const DefaultPort = 547

// allServers is All_DHCP_Relay_Agents_and_Servers (link scope).
var allServers = net.ParseIP("ff02::1:2")

// Status is the state of the server on this node.
type Status struct {
	Enabled    bool          `json:"enabled"`
	Listening  bool          `json:"listening"`
	Port       int           `json:"port"`
	Error      string        `json:"error,omitempty"`
	Interfaces []IfaceStatus `json:"interfaces"`
	Answered   uint64        `json:"answered"`
	// Stateful: Solicit/Request... left unanswered (no IPv6 scope for the
	// network, client of the other node).
	Stateful uint64 `json:"stateful"`
	// Assigned: answers to the clients asking for an address.
	Assigned    uint64     `json:"assigned"`
	Ignored     uint64     `json:"ignored"`
	LastRequest *time.Time `json:"lastRequest"`
}

// IfaceStatus is one configured interface on this node.
type IfaceStatus struct {
	Name   string `json:"name"`
	Joined bool   `json:"joined"`
	Error  string `json:"error,omitempty"`
}

// Server answers on UDP port 547 of the configured interfaces.
type Server struct {
	Port int
	Log  *slog.Logger
	// Engine assigns the addresses (nil: stateless only).
	Engine *Engine
	// Neighbor returns the MAC address of a neighbor known by the kernel, ""
	// if none (nil: not asked).
	Neighbor func(ifIndex int, ip netip.Addr) string
	// Router reports whether the kernel knows a neighbor as a router (nil:
	// not checked).
	Router func(ifIndex int, ip netip.Addr) bool

	mu       sync.Mutex
	cfg      Config
	pc       *ipv6.PacketConn
	conn     net.PacketConn
	listenEr string
	joined   map[string]int // name -> index (multicast group joined)
	present  map[int]bool   // indexes of the configured interfaces on this node
	ifErr    map[string]string
	duid     dhcpv6.DUID

	answered, stateful, ignored, assigned atomic.Uint64
	last                                  atomic.Int64
	limit                                 *linkLimits             // per client
	relayLimit                            *linkLimits             // per relay agent (many clients behind one address)
	ifaceLimit                            *ratelimit.Limiter[int] // requests per interface (source addresses are easily forged)
	relayIfaceLimit                       *ratelimit.Limiter[int] // relayed requests per interface
	workers                               *dhcpsrv.Workers        // address requests handled at once
	routers                               routerCache
}

// Address requests handled at once: beyond, they are dropped and the clients
// ask again. One network, or one interface, never takes them all.
const (
	maxWorkers   = 64
	ifaceWorkers = 48
	linkWorkers  = 32
)

// linkLimits is a rate limit per sender with a table for each interface:
// source addresses are easily forged, and a full table refuses the senders
// it does not know. Only the read loop uses it.
type linkLimits struct {
	rate, burst float64
	keys        int
	m           map[int]*ratelimit.Limiter[string]
}

func newLinkLimits(rate, burst float64, keys int) *linkLimits {
	return &linkLimits{rate: rate, burst: burst, keys: keys, m: map[int]*ratelimit.Limiter[string]{}}
}

func (l *linkLimits) Allow(ifIndex int, from string) bool {
	if l.m[ifIndex] == nil {
		l.m[ifIndex] = ratelimit.New[string](l.rate, l.burst, l.keys)
	}
	return l.m[ifIndex].Allow(from)
}

// New returns a stopped server.
func New(port int, log *slog.Logger) *Server {
	if port == 0 {
		port = DefaultPort
	}
	return &Server{Port: port, Log: log, cfg: Default(), joined: map[string]int{}, ifErr: map[string]string{},
		limit: newLinkLimits(2, 20, 10000), relayLimit: newLinkLimits(100, 200, 5000),
		ifaceLimit: ratelimit.New[int](200, 500, 1000), relayIfaceLimit: ratelimit.New[int](500, 1000, 1000),
		workers: dhcpsrv.NewWorkers(maxWorkers, ifaceWorkers, linkWorkers)}
}

// NodeDUID is the stable identity of a node (DUID-UUID, RFC 6355): it does
// not depend on the network cards, and two nodes never share it.
func NodeDUID(nodeID string) dhcpv6.DUID {
	h := sha256.Sum256([]byte("leazone-dhcp6-duid:" + nodeID))
	d := &dhcpv6.DUIDUUID{}
	copy(d.UUID[:], h[:])
	d.UUID[6], d.UUID[8] = d.UUID[6]&0x0f|0x80, d.UUID[8]&0x3f|0x80 // version 8, RFC 9562
	return d
}

// SetDUID sets the server identity (before the first Apply).
func (s *Server) SetDUID(d dhcpv6.DUID) {
	s.mu.Lock()
	s.duid = d
	s.mu.Unlock()
}

// Apply puts a setup in effect: opens or closes the socket, joins the
// multicast group on the configured interfaces present on this node.
func (s *Server) Apply(cfg Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
	if s.Engine != nil {
		s.Engine.SetRelays(cfg.Relays)
	}
	if !cfg.Enabled {
		s.closeLocked()
		return
	}
	if s.pc == nil {
		conn, err := net.ListenPacket("udp6", net.JoinHostPort("::", strconv.Itoa(s.Port)))
		if err != nil {
			s.listenEr = err.Error()
			return
		}
		pc := ipv6.NewPacketConn(conn)
		if err := pc.SetControlMessage(ipv6.FlagInterface|ipv6.FlagDst, true); err != nil {
			conn.Close()
			s.listenEr = err.Error()
			return
		}
		s.conn, s.pc, s.listenEr = conn, pc, ""
		s.joined, s.ifErr = map[string]int{}, map[string]string{}
		go s.serve(pc)
		if s.Log != nil {
			s.Log.Info("DHCPv6 server listening", "port", s.Port)
		}
	}
	// Join the group on the interfaces added (or created) since, leave the removed ones.
	for name, idx := range s.joined {
		if !slices.Contains(cfg.Interfaces, name) {
			if ifi, err := net.InterfaceByIndex(idx); err == nil {
				_ = s.pc.LeaveGroup(ifi, &net.UDPAddr{IP: allServers})
			}
			delete(s.joined, name)
		}
	}
	s.ifErr, s.present = map[string]string{}, map[int]bool{}
	for _, name := range cfg.Interfaces {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			s.ifErr[name] = "interface absente sur ce nœud"
			delete(s.joined, name)
			continue
		}
		s.present[ifi.Index] = true
		if idx, ok := s.joined[name]; ok && idx == ifi.Index {
			continue
		}
		if err := s.pc.JoinGroup(ifi, &net.UDPAddr{IP: allServers}); err != nil {
			s.ifErr[name] = err.Error()
			continue
		}
		s.joined[name] = ifi.Index
		if s.duid == nil && len(ifi.HardwareAddr) == 6 {
			s.duid = &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: ifi.HardwareAddr}
		}
	}
	if s.duid == nil {
		s.duid = anyDUID()
	}
}

// anyDUID: DUID-LL of the first interface with an Ethernet address.
func anyDUID() dhcpv6.DUID {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if len(i.HardwareAddr) == 6 && i.Flags&net.FlagLoopback == 0 {
			return &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: i.HardwareAddr}
		}
	}
	return &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
}

func (s *Server) closeLocked() {
	if s.conn != nil {
		s.conn.Close()
		if s.Log != nil {
			s.Log.Info("DHCPv6 server stopped")
		}
	}
	s.conn, s.pc, s.listenEr = nil, nil, ""
	s.joined, s.ifErr, s.present = map[string]int{}, map[string]string{}, map[int]bool{}
}

// Close stops the server.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

// Run reads the setup every 15 s (changes from the other node, interfaces
// created later) until ctx is done.
func (s *Server) Run(ctx context.Context, load func(context.Context) (Config, error)) {
	apply := func() {
		if c, err := load(ctx); err == nil {
			s.Apply(c)
		}
	}
	apply()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Close()
			return
		case <-t.C:
			apply()
		}
	}
}

// Status returns the state of the server.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Enabled: s.cfg.Enabled, Listening: s.pc != nil, Port: s.Port, Error: s.listenEr, Interfaces: []IfaceStatus{},
		Answered: s.answered.Load(), Stateful: s.stateful.Load(), Ignored: s.ignored.Load(), Assigned: s.assigned.Load()}
	for _, n := range s.cfg.Interfaces {
		_, ok := s.joined[n]
		st.Interfaces = append(st.Interfaces, IfaceStatus{Name: n, Joined: ok, Error: s.ifErr[n]})
	}
	if ms := s.last.Load(); ms > 0 {
		t := time.UnixMilli(ms).UTC()
		st.LastRequest = &t
	}
	return st
}

func (s *Server) serve(pc *ipv6.PacketConn) {
	buf := make([]byte, 8192)
	for {
		n, cm, src, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.handle(pc, append([]byte(nil), buf[:n]...), cm, src)
	}
}

// info returns what to give to a client that asked on the interface ifIndex.
func (s *Server) info(ifIndex int) (Info, dhcpv6.DUID) {
	s.mu.Lock()
	cfg, duid := s.cfg, s.duid
	s.mu.Unlock()
	inf := Info{Domains: cfg.Domains, Refresh: time.Duration(cfg.RefreshHours) * time.Hour}
	for _, d := range cfg.DNSServers {
		inf.DNS = append(inf.DNS, net.ParseIP(d))
	}
	if len(inf.DNS) == 0 {
		inf.DNS = ownAddresses(ifIndex)
	}
	return inf, duid
}

// serves reports whether the clients of an interface are answered.
func (s *Server) serves(ifIndex int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.present[ifIndex]
}

// ownAddresses: global or ULA IPv6 addresses of this node on an interface.
func ownAddresses(ifIndex int) []net.IP {
	ifi, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return nil
	}
	addrs, _ := ifi.Addrs()
	var out []net.IP
	for _, a := range addrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := pfx.Addr()
		if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() {
			out = append(out, net.IP(ip.AsSlice()))
		}
	}
	return out
}

func (s *Server) handle(pc *ipv6.PacketConn, data []byte, cm *ipv6.ControlMessage, src net.Addr) {
	ua, ok := src.(*net.UDPAddr)
	if !ok || cm == nil {
		return
	}
	// A client's packet must arrive on a served interface, by multicast from
	// a link-local address (RFC 8415 §18.4, §18.2.6): a packet sent to our
	// address may come from anywhere. A relay may reach this node on any
	// interface.
	from, sender := addrOf(ua), addrOf(ua).String()
	relayed := len(data) > 0 && dhcpv6.MessageType(data[0]) == dhcpv6.MessageTypeRelayForward
	limit, all := s.limit, s.ifaceLimit
	switch {
	case relayed:
		limit, all = s.relayLimit, s.relayIfaceLimit
		if s.Engine != nil && !s.Engine.infoRelay(from) {
			sender = "" // one share for all: forged ones do not take the place of our relays
		}
	case !s.serves(cm.IfIndex) || !fromLink(cm, ua):
		s.ignored.Add(1)
		return
	}
	if !limit.Allow(cm.IfIndex, sender) || !all.Allow(cm.IfIndex) {
		s.ignored.Add(1)
		return
	}
	inf, duid := s.info(cm.IfIndex)
	s.last.Store(time.Now().UnixMilli())
	pkt, err := dhcpv6.FromBytes(data)
	if err != nil {
		s.ignored.Add(1)
		return
	}
	if s.Engine.Enabled() {
		if req, ok := NewRequest(pkt, cm.IfIndex, from); ok {
			release, ok := s.admit(pc, req, cm, ua)
			if !ok {
				s.stateful.Add(1)
				return
			}
			go func() {
				defer release()
				s.assign(pc, pkt, req, cm, ua, duid, inf)
			}()
			return
		}
	}
	if relayed && s.Engine != nil && !s.Engine.infoRelay(from) {
		s.Engine.refusedRelay(from)
		s.ignored.Add(1)
		return
	}
	out, why := answerInfo(pkt, duid, inf)
	if out == nil {
		if why == IgnoredStateful {
			s.stateful.Add(1)
		} else {
			s.ignored.Add(1)
		}
		return
	}
	s.send(pc, out, cm.IfIndex, s.replyTo(ua, relayed))
}

// fromLink reports whether a client's packet comes from the link: by
// multicast from a link-local address, or from this host itself.
func fromLink(cm *ipv6.ControlMessage, ua *net.UDPAddr) bool {
	return ua.IP.IsLoopback() || cm.Dst.IsMulticast() && ua.IP.IsLinkLocalUnicast()
}

// replyTo is where to send a reply: the relay, or the client port.
func (s *Server) replyTo(ua *net.UDPAddr, relayed bool) *net.UDPAddr {
	if relayed || ua.IP.IsLoopback() {
		return ua
	}
	return &net.UDPAddr{IP: ua.IP, Zone: ua.Zone, Port: s.Port - 1} // clients listen on 546
}

// KernelNeighbor looks in the neighbor table (NDP) of the host.
func KernelNeighbor(ifIndex int, ip netip.Addr) string {
	list, err := netlink.NeighList(ifIndex, netlink.FAMILY_V6)
	if err != nil {
		return ""
	}
	return neighborMAC(list, ip)
}

// KernelRouter tells whether the host knows a neighbor as a router (RFC 4861
// §7.3.1: the R flag of its neighbor advertisements, or its RAs).
func KernelRouter(ifIndex int, ip netip.Addr) bool {
	list, err := netlink.NeighList(ifIndex, netlink.FAMILY_V6)
	return err == nil && neighborRouter(list, ip)
}

func neighborRouter(list []netlink.Neigh, ip netip.Addr) bool {
	for _, n := range list {
		if a, ok := netip.AddrFromSlice(n.IP); ok && a == ip && n.Flags&netlink.NTF_ROUTER != 0 {
			return neighborMAC(list, ip) != ""
		}
	}
	return false
}

// routerCache remembers which neighbors are routers: relays send many
// packets, and the kernel is asked aside.
type routerCache struct {
	mu       sync.Mutex
	m        map[string]routerState
	checking map[string]bool
	busy     int
}

type routerState struct {
	yes   bool
	until time.Time
}

// isRouter reports whether a sender is a router. When this is not known yet,
// it is looked up in the background and the packet is dropped: the client
// asks again after a second.
func (s *Server) isRouter(pc *ipv6.PacketConn, ifIndex int, a netip.Addr) (yes, known bool) {
	if s.Router == nil {
		return true, true
	}
	c, k, now := &s.routers, strconv.Itoa(ifIndex)+"|"+a.String(), time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.m[k]; ok && now.Before(st.until) {
		return st.yes, true
	}
	// A router stays one while it is checked again.
	was := c.m[k].yes
	if c.busy >= 8 || c.checking[k] {
		return was, was
	}
	c.busy++
	if c.checking == nil {
		c.checking = map[string]bool{}
	}
	c.checking[k] = true
	go func() {
		yes := s.Router(ifIndex, a)
		// The kernel does not know the R flag of a neighbor that only asked
		// for our address: it checks it some seconds after we send to it.
		for i := time.Duration(0); !yes && i < routerWait; i += neighborWait {
			if i%time.Second == 0 {
				s.solicit(pc, ifIndex, a)
			}
			time.Sleep(neighborWait)
			yes = s.Router(ifIndex, a)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.busy--
		delete(c.checking, k)
		now := time.Now()
		if len(c.m) >= 1000 { // forged senders
			maps.DeleteFunc(c.m, func(_ string, st routerState) bool { return !st.yes || now.After(st.until) })
		}
		if c.m == nil {
			c.m = map[string]routerState{}
		}
		st := routerState{yes, now.Add(20 * time.Second)}
		if yes {
			st.until = now.Add(10 * time.Minute)
		}
		c.m[k] = st
	}()
	return was, was
}

// How long a neighbor has to answer the kernel.
const (
	neighborTries = 5
	neighborWait  = 50 * time.Millisecond
)

// routerWait: the kernel checks a neighbor 5 seconds after it is used.
var routerWait = 8 * time.Second

// solicit makes the kernel look for the MAC address of a neighbor, with an
// empty packet to the discard port.
func (s *Server) solicit(pc *ipv6.PacketConn, ifIndex int, a netip.Addr) {
	if pc != nil {
		_, _ = pc.WriteTo(nil, &ipv6.ControlMessage{IfIndex: ifIndex}, &net.UDPAddr{IP: a.AsSlice(), Port: 9})
	}
}

// clientMAC returns the MAC address of a client on the link. The kernel may
// have to ask for it first.
func (s *Server) clientMAC(pc *ipv6.PacketConn, ifIndex int, a netip.Addr) string {
	if s.Neighbor == nil {
		return ""
	}
	mac := s.Neighbor(ifIndex, a)
	for i := 0; mac == "" && i < neighborTries; i++ {
		s.solicit(pc, ifIndex, a)
		time.Sleep(neighborWait)
		mac = s.Neighbor(ifIndex, a)
	}
	return mac
}

func neighborMAC(list []netlink.Neigh, ip netip.Addr) string {
	for _, n := range list {
		if a, ok := netip.AddrFromSlice(n.IP); ok && a == ip && len(n.HardwareAddr) == 6 &&
			n.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) == 0 {
			return n.HardwareAddr.String()
		}
	}
	return ""
}

func addrOf(ua *net.UDPAddr) netip.Addr {
	a, _ := netip.AddrFromSlice(ua.IP)
	return a.Unmap()
}

// admit checks that a request for an address comes from the local network
// or from a relay of ours, and takes a worker for it: release gives it back.
func (s *Server) admit(pc *ipv6.PacketConn, req Request, cm *ipv6.ControlMessage, ua *net.UDPAddr) (release func(), ok bool) {
	link := "if:" + strconv.Itoa(cm.IfIndex)
	if req.Relay == "" {
		if !fromLink(cm, ua) {
			return nil, false
		}
	} else {
		id, router, bad := s.Engine.relayScope(req)
		if router && !bad.IsValid() {
			yes, known := s.isRouter(pc, cm.IfIndex, addrOf(ua))
			if !known {
				return nil, false
			}
			if !yes {
				bad = addrOf(ua)
			}
		}
		if bad.IsValid() {
			s.Engine.refusedRelay(bad)
			return nil, false
		}
		link += "|relay:" + id
	}
	return s.workers.Acquire(cm.IfIndex, link)
}

func (s *Server) assign(pc *ipv6.PacketConn, pkt dhcpv6.DHCPv6, req Request, cm *ipv6.ControlMessage, ua *net.UDPAddr,
	duid dhcpv6.DUID, inf Info) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if req.Relay == "" {
		// Many systems (Linux) have a DUID without the MAC address, and a
		// client writes what it wants there.
		req.MAC = s.clientMAC(pc, cm.IfIndex, addrOf(ua))
	}
	res := s.Engine.Handle(ctx, req, duid, inf)
	if res.Reply == nil {
		s.stateful.Add(1)
		return
	}
	out, _ := wrap(pkt, res.Reply)
	if out == nil {
		s.ignored.Add(1)
		return
	}
	s.assigned.Add(1)
	s.send(pc, out, cm.IfIndex, s.replyTo(ua, req.Relay != ""))
}

func (s *Server) send(pc *ipv6.PacketConn, out dhcpv6.DHCPv6, ifIndex int, ua *net.UDPAddr) {
	var wcm *ipv6.ControlMessage
	if ua.IP.IsLinkLocalUnicast() {
		wcm = &ipv6.ControlMessage{IfIndex: ifIndex}
	}
	if _, err := pc.WriteTo(out.ToBytes(), wcm, ua); err != nil {
		if s.Log != nil {
			s.Log.Debug("DHCPv6: reply not sent", "to", ua.String(), "err", err)
		}
		return
	}
	s.answered.Add(1)
}
