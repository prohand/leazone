package dhcpsrv

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/prohand/leazone/internal/ethsrc"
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
	frames  *ethsrc.Reader // nil: the MAC addresses of the senders are unknown
	lastErr string

	// Flood protection: requests handled at once (beyond, packets are
	// dropped, the clients retry), and request rates per client MAC, per
	// receiving interface or relayed network behind it, and per interface in
	// all.
	workers  *Workers
	perMAC   *ratelimit.Limiter[string]
	perLink  *ratelimit.Limiter[string]
	perIface *ratelimit.Limiter[int]
	muteMu   sync.Mutex
	muted    map[string]time.Time // MACs over their rate -> end of the silence
	purged   time.Time            // last purge of muted
	now      func() time.Time
	dropped  atomic.Uint64
	lastWarn atomic.Int64
}

// Flood protection limits. A client needs a few packets per minute; a
// relay or a VLAN of a few hundred clients after a power cut stays below
// the per-link rate (the clients retry what is dropped).
const (
	maxWorkers   = 64
	ifaceWorkers = 48   // of which for one interface
	linkWorkers  = 32   // and for one network: the others always find a place
	macRate      = 1    // requests per second per client MAC
	macBurst     = 10   //
	linkRate     = 200  // requests per second per interface or relayed network
	linkBurst    = 500  //
	ifaceRate    = 1000 // requests per second per interface, all networks together
	ifaceBurst   = 2000
	limiterKeys  = 50000 // several interfaces at ifaceRate with random MACs
	mutedMax     = 1000  // past this size, ended silences are purged
	dropWarnSecs = 60
)

// NewServer returns a server bound to nothing yet.
func NewServer(e *Engine, port int, log *slog.Logger) *Server {
	return &Server{Engine: e, Port: port, log: log, workers: NewWorkers(maxWorkers, ifaceWorkers, linkWorkers),
		muted: map[string]time.Time{}, now: time.Now,
		perMAC: ratelimit.New[string](macRate, macBurst, limiterKeys), perLink: ratelimit.New[string](linkRate, linkBurst, 4096),
		perIface: ratelimit.New[int](ifaceRate, ifaceBurst, 4096)}
}

// admit applies the rate limits to a received request (see Engine.origin).
//
// giaddr is written by the sender: it only counts when a scope accepts the
// request, and the receiving interface is always part of the key. Otherwise
// random giaddr values would fill the key table (new keys are then refused
// everywhere), escape the interface limit, or drain the bucket of a real
// relay from another network.
func (s *Server) admit(p Packet) bool {
	link, client := s.Engine.origin(p)
	return s.admitFrom(p, link, client)
}

func (s *Server) admitFrom(p Packet, link, client string) bool {
	// A client over its rate is dropped before the link is counted: one
	// looping device must not use up the rate of its whole network. The link
	// still comes before perMAC, whose table it protects from random MACs.
	if s.isMuted(client) || !s.perLink.Allow(link) || !s.perIface.Allow(p.IfIndex) {
		return false
	}
	if !s.perMAC.Allow(client) {
		s.mute(client)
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
	if len(s.muted) >= mutedMax && now.Sub(s.purged) >= time.Second {
		s.purged = now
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
		s.closeLocked()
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
	frames, frErr := ethsrc.Open(s.Port, false) // before the UDP socket
	conn, err := lc.ListenPacket(ctx, "udp4", ":"+strconv.Itoa(s.Port))
	if err != nil {
		frames.Close()
		return err
	}
	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetControlMessage(ipv4.FlagInterface|ipv4.FlagDst, true); err != nil {
		conn.Close()
		frames.Close()
		return err
	}
	if frErr != nil {
		s.log.Warn("DHCP: machines that send the requests unknown, forged releases and refusals less well filtered: add the NET_RAW capability", "err", frErr)
	}
	s.pc, s.conn, s.frames = pc, conn, frames
	go s.loop(pc, frames)
	return nil
}

// parse reads a packet. Some clients forget the option that ends the others:
// the end of the packet does as well, if the last option is whole.
func parse(b []byte) (*dhcpv4.DHCPv4, error) {
	m, err := dhcpv4.FromBytes(slices.Clone(b))
	if err != nil {
		if x, e := dhcpv4.FromBytes(append(slices.Clone(b), dhcpv4.OptionEnd.Code())); e == nil {
			return x, nil
		}
	}
	return m, err
}

func (s *Server) loop(pc *ipv4.PacketConn, frames *ethsrc.Reader) {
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
		msg, badMsg := parse(buf[:n])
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
		p.FrameMAC, p.Hidden = frames.Take(p.IfIndex, p.Src, buf[:n])
		if badMsg != nil {
			continue
		}
		link, client := s.Engine.origin(p)
		if !s.admitFrom(p, link, client) {
			s.drop("débit trop élevé")
			continue
		}
		release, ok := s.workers.Acquire(p.IfIndex, link)
		if !ok {
			s.drop("trop de requêtes en cours")
			continue
		}
		go func() {
			defer release()
			s.answer(pc, p)
		}()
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
	s.closeLocked()
}

func (s *Server) closeLocked() {
	if s.conn != nil {
		s.conn.Close()
		s.frames.Close()
		s.pc, s.conn, s.frames = nil, nil, nil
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
	// Random: only a host that got the request can answer it, not one that
	// sends replies in the name of others.
	data := make([]byte, 16)
	rand.Read(data) // never fails
	echo := &icmp.Echo{ID: int(binary.BigEndian.Uint16(data)), Seq: int(binary.BigEndian.Uint16(data[2:])), Data: data}
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: echo}
	b, _ := msg.Marshal(nil)
	var dst net.Addr = &net.IPAddr{IP: net.IP(ip.AsSlice())}
	raw := c.LocalAddr().Network() != "udp"
	if !raw {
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
		if fromIP.Equal(net.IP(ip.AsSlice())) && answers(rm, echo, raw) {
			return true
		}
	}
	return false
}

// answers reports whether an ICMP echo reply answers the request sent. The
// kernel changes the identifier on an unprivileged socket (raw false).
func answers(m *icmp.Message, sent *icmp.Echo, raw bool) bool {
	got, ok := m.Body.(*icmp.Echo)
	return ok && got.Seq == sent.Seq && (!raw || got.ID == sent.ID) && bytes.Equal(got.Data, sent.Data)
}
