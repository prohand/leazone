package dhcp6

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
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
	limit                                 *ratelimit.Limiter[string] // per client
	relayLimit                            *ratelimit.Limiter[string] // per relay agent (many clients behind one address)
	linkLimit                             *ratelimit.Limiter[int]    // address requests per interface (source addresses are easily forged)
	workers                               chan struct{}              // address requests handled at once
}

// maxWorkers bounds the address requests handled at once: beyond, they are
// dropped and the clients ask again.
const maxWorkers = 64

// New returns a stopped server.
func New(port int, log *slog.Logger) *Server {
	if port == 0 {
		port = DefaultPort
	}
	return &Server{Port: port, Log: log, cfg: Default(), joined: map[string]int{}, ifErr: map[string]string{},
		limit: ratelimit.New[string](2, 20, 10000), relayLimit: ratelimit.New[string](100, 200, 1000),
		linkLimit: ratelimit.New[int](200, 500, 1000), workers: make(chan struct{}, maxWorkers)}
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
	// A client's packet must arrive on a served interface; a relay may
	// reach this node on any of them.
	relayed := len(data) > 0 && dhcpv6.MessageType(data[0]) == dhcpv6.MessageTypeRelayForward
	limit, from := s.limit, ua.IP.String()
	if relayed {
		limit = s.relayLimit
		if s.Engine != nil && !s.Engine.relayAllowed(addrOf(ua)) {
			from = "" // one share for all: forged ones do not take the place of our relays
		}
	} else if !s.serves(cm.IfIndex) {
		s.ignored.Add(1)
		return
	}
	if !limit.Allow(from) {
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
		if req, ok := NewRequest(pkt, cm.IfIndex, addrOf(ua)); ok {
			if !s.admit(req, cm, ua) {
				s.stateful.Add(1)
				return
			}
			go func() {
				defer func() { <-s.workers }()
				s.assign(pc, pkt, req, cm, ua, duid, inf)
			}()
			return
		}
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
	s.send(pc, out, cm.IfIndex, ua)
}

// KernelNeighbor looks in the neighbor table (NDP) of the host.
func KernelNeighbor(ifIndex int, ip netip.Addr) string {
	list, err := netlink.NeighList(ifIndex, netlink.FAMILY_V6)
	if err != nil {
		return ""
	}
	return neighborMAC(list, ip)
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
// or from a relay of ours, within the limits, and takes a worker for it.
func (s *Server) admit(req Request, cm *ipv6.ControlMessage, ua *net.UDPAddr) bool {
	if req.Relay == "" {
		// A client asks from its link-local address by multicast (RFC 8415
		// §18.4): a packet sent to our address may come from anywhere.
		if !cm.Dst.IsMulticast() || !ua.IP.IsLinkLocalUnicast() {
			return false
		}
		if !s.linkLimit.Allow(cm.IfIndex) {
			return false
		}
	} else if !s.Engine.relayAllowed(addrOf(ua)) {
		return false
	}
	select {
	case s.workers <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) assign(pc *ipv6.PacketConn, pkt dhcpv6.DHCPv6, req Request, cm *ipv6.ControlMessage, ua *net.UDPAddr,
	duid dhcpv6.DUID, inf Info) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if req.Relay == "" && s.Neighbor != nil && duidMAC(req.Msg.Options.ClientID()) == "" {
		// Many systems (Linux) have a DUID without the MAC address. The kernel
		// knows it from our Advertise on.
		req.MAC = s.Neighbor(cm.IfIndex, addrOf(ua))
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
	if req.Relay == "" {
		ua = &net.UDPAddr{IP: ua.IP, Zone: ua.Zone, Port: s.Port - 1} // clients listen on 546
	}
	s.assigned.Add(1)
	s.send(pc, out, cm.IfIndex, ua)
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
