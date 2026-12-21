package dhcpsrv

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/prohand/leazone/internal/ratelimit"
)

// Server owns the UDP socket. One socket on 0.0.0.0:67 receives the
// broadcasts of every interface; IP_PKTINFO tells which interface a packet
// came from, so VLANs added at runtime need no new socket.
type Server struct {
	Engine *Engine
	Port   int // 67 in production; the client port is Port+1
	log    *slog.Logger

	mu      sync.Mutex
	pc      *ipv4.PacketConn
	conn    net.PacketConn
	lastErr string

	// Flood protection: requests handled at once (beyond, packets are
	// dropped, the clients retry), and request rates per client MAC and per
	// receiving interface or relay.
	workers  chan struct{}
	perMAC   *ratelimit.Limiter[string]
	perLink  *ratelimit.Limiter[string]
	muteMu   sync.Mutex
	muted    map[string]time.Time // MACs over their rate -> end of the silence
	now      func() time.Time
	dropped  atomic.Uint64
	lastWarn atomic.Int64
}

// Flood protection limits. A client needs a few packets per minute; a
// relay or a VLAN of a few hundred clients after a power cut stays below
// the per-link rate (the clients retry what is dropped).
const (
	maxWorkers   = 64
	macRate      = 1   // requests per second per client MAC
	macBurst     = 10  //
	linkRate     = 200 // requests per second per interface or relay
	linkBurst    = 500
	limiterKeys  = 20000
	mutedMax     = 1000 // past this size, ended silences are purged
	dropWarnSecs = 60
)

// NewServer returns a server bound to nothing yet.
func NewServer(e *Engine, port int, log *slog.Logger) *Server {
	return &Server{Engine: e, Port: port, log: log, workers: make(chan struct{}, maxWorkers),
		muted: map[string]time.Time{}, now: time.Now,
		perMAC: ratelimit.New[string](macRate, macBurst, limiterKeys), perLink: ratelimit.New[string](linkRate, linkBurst, 4096)}
}

// admit applies the rate limits to a received request.
//
// giaddr is written by the sender: it only gets its own bucket when it names
// a configured relay, and the receiving interface is always part of the
// key. Otherwise random giaddr values would fill the key table (new keys
// are then refused everywhere), escape the interface limit, or drain the
// bucket of a real relay from another network.
func (s *Server) admit(p Packet) bool {
	link := "if:" + strconv.Itoa(p.IfIndex)
	if gi := ipOf(p.Msg.GatewayIPAddr); gi.IsValid() && !gi.IsUnspecified() && s.Engine.knownRelay(gi) {
		link += "|gi:" + gi.String()
	}
	mac := strconv.Itoa(p.IfIndex) + "|" + string(p.Msg.ClientHWAddr)
	// A client over its rate is dropped before the link is counted: one
	// looping device must not use up the rate of its whole network. The link
	// still comes before perMAC, whose table it protects from random MACs.
	if s.isMuted(mac) || !s.perLink.Allow(link) {
		return false
	}
	if !s.perMAC.Allow(mac) {
		s.mute(mac)
		return false
	}
	return true
}

func (s *Server) isMuted(mac string) bool {
	s.muteMu.Lock()
	defer s.muteMu.Unlock()
	return s.now().Before(s.muted[mac])
}

// mute drops the packets of a client until it has a token again.
func (s *Server) mute(mac string) {
	s.muteMu.Lock()
	defer s.muteMu.Unlock()
	now := s.now()
	if len(s.muted) >= mutedMax {
		for k, end := range s.muted {
			if !now.Before(end) {
				delete(s.muted, k)
			}
		}
	}
	s.muted[mac] = now.Add(time.Second / macRate)
}

// drop counts a request dropped by the flood protection and warns at most
// once a minute.
func (s *Server) drop(why string) {
	n := s.dropped.Add(1)
	now := time.Now().Unix()
	if last := s.lastWarn.Load(); now-last >= dropWarnSecs && s.lastWarn.CompareAndSwap(last, now) {
		s.log.Warn("DHCP: requests dropped (flood protection)", "reason", why, "total", n)
	}
}

// Status describes the socket.
func (s *Server) Status() (listening bool, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pc != nil, s.lastErr
}

// Ensure opens or closes the socket depending on whether a scope is active.
func (s *Server) Ensure(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := s.Engine.HasActiveScopes()
	switch {
	case want && s.pc == nil:
		if err := s.open(ctx); err != nil {
			s.lastErr = bindError(err, s.Port)
			s.log.Error("DHCP listen failed", "port", s.Port, "err", s.lastErr)
			return
		}
		s.lastErr = ""
		s.log.Info("DHCP listening", "port", s.Port)
	case !want && s.pc != nil:
		s.conn.Close()
		s.pc, s.conn = nil, nil
		s.log.Info("DHCP stopped (no active scope)")
	}
}

func (s *Server) open(ctx context.Context) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	conn, err := lc.ListenPacket(ctx, "udp4", ":"+strconv.Itoa(s.Port))
	if err != nil {
		return err
	}
	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetControlMessage(ipv4.FlagInterface|ipv4.FlagDst, true); err != nil {
		conn.Close()
		return err
	}
	s.pc, s.conn = pc, conn
	go s.loop(pc)
	return nil
}

func (s *Server) loop(pc *ipv4.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, cm, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("DHCP read", "err", err)
			continue
		}
		msg, err := dhcpv4.FromBytes(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		p := Packet{Msg: msg}
		if u, ok := from.(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(u.IP.To4()); ok {
				p.Src = a
			}
		}
		if cm != nil {
			p.IfIndex = cm.IfIndex
			if d, ok := netip.AddrFromSlice(cm.Dst.To4()); ok {
				p.Dst = d
			}
		}
		if !s.admit(p) {
			s.drop("débit trop élevé")
			continue
		}
		select {
		case s.workers <- struct{}{}:
			go func() {
				defer func() { <-s.workers }()
				s.answer(pc, p)
			}()
		default:
			s.drop("trop de requêtes en cours")
		}
	}
}

func (s *Server) answer(pc *ipv4.PacketConn, p Packet) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := s.Engine.Handle(ctx, p)
	if r == nil {
		return
	}
	port := s.Port + 1
	dst := r.To
	if r.ToRelay {
		port = s.Port
	}
	if r.Broadcast {
		dst = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	cm := &ipv4.ControlMessage{IfIndex: r.IfIndex}
	if r.Src.IsValid() && !r.Broadcast {
		cm.Src = net.IP(r.Src.AsSlice())
	}
	if _, err := pc.WriteTo(r.Msg.ToBytes(), cm, &net.UDPAddr{IP: net.IP(dst.AsSlice()), Port: port}); err != nil {
		s.log.Warn("DHCP send failed", "to", dst, "err", err)
	}
}

// Close stops the socket.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		s.conn.Close()
		s.pc, s.conn = nil, nil
	}
}

func bindError(err error, port int) string {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Sprintf("le port %d/udp est déjà utilisé : un autre serveur DHCP tourne sur l'hôte (dnsmasq, isc-dhcp-server, "+
			"kea...). Arrêtez-le, vérifiez avec : ss -lunp | grep ':%d '", port, port)
	case errors.Is(err, syscall.EACCES):
		return fmt.Sprintf("permission refusée pour le port %d : ajoutez la capability NET_BIND_SERVICE au conteneur", port)
	}
	return err.Error()
}

// ICMPPinger sends one echo request and waits for a reply.
type ICMPPinger struct {
	Timeout time.Duration
	log     *slog.Logger
	sem     chan struct{} // bounds the pings (one ICMP socket each) at once
}

// maxPings bounds the ping checks running at once.
const maxPings = 16

// NewPinger returns a pinger, or nil when ICMP sockets are not available
// (no NET_RAW and unprivileged ping disabled).
func NewPinger(log *slog.Logger) *ICMPPinger {
	p := &ICMPPinger{Timeout: 400 * time.Millisecond, log: log, sem: make(chan struct{}, maxPings)}
	if c, err := p.listen(); err == nil {
		c.Close()
		return p
	}
	log.Warn("ping before lease unavailable: add the NET_RAW capability")
	return nil
}

func (p *ICMPPinger) listen() (*icmp.PacketConn, error) {
	if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		return c, nil
	}
	return icmp.ListenPacket("udp4", "0.0.0.0") // unprivileged ICMP
}

// InUse reports whether ip answers an ICMP echo.
func (p *ICMPPinger) InUse(ctx context.Context, ip netip.Addr) bool {
	if p.sem != nil {
		// Wait for a slot at most one ping time: past that the address is
		// offered unchecked rather than holding the request longer.
		t := time.NewTimer(p.Timeout)
		select {
		case p.sem <- struct{}{}:
			t.Stop()
			defer func() { <-p.sem }()
		case <-t.C:
			return false
		case <-ctx.Done():
			t.Stop()
			return false
		}
	}
	c, err := p.listen()
	if err != nil {
		return false
	}
	defer c.Close()
	id := int(time.Now().UnixNano() & 0xffff)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("leazone")}}
	b, _ := msg.Marshal(nil)
	var dst net.Addr = &net.IPAddr{IP: net.IP(ip.AsSlice())}
	if c.LocalAddr().Network() == "udp" {
		dst = &net.UDPAddr{IP: net.IP(ip.AsSlice())}
	}
	if _, err := c.WriteTo(b, dst); err != nil {
		return false
	}
	deadline := time.Now().Add(p.Timeout)
	_ = c.SetReadDeadline(deadline)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return false
		}
		rm, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		var fromIP net.IP
		switch a := from.(type) {
		case *net.IPAddr:
			fromIP = a.IP
		case *net.UDPAddr:
			fromIP = a.IP
		}
		if fromIP.Equal(net.IP(ip.AsSlice())) {
			return true
		}
	}
	return false
}
