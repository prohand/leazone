package dhcp6

import (
	"encoding/binary"
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// senders tells which MAC address a UDP packet came from. The source IPv6
// address does not prove it: any machine of the link can write the one of
// another. The kernel does not give the MAC address with a UDP packet, so a
// packet socket sees the same packets, before the UDP socket gets them.
type senders struct {
	mu     sync.Mutex
	fd     int // -1: closed
	buf    []byte
	seed   maphash.Seed
	frames map[frameKey]frame
}

// frameKey is what a frame and its UDP packet have in common.
type frameKey struct {
	ifIndex int
	src     netip.Addr
	sum     uint64 // of the UDP data
}

type frame struct {
	mac   string
	n     int  // frames not matched yet
	mixed bool // the same packet came from several MAC addresses
	at    time.Time
}

const (
	maxFrames   = 4096
	frameLife   = 5 * time.Second // frames whose packet never came (refused by the kernel)
	drainFrames = 2048            // read at once
)

// IPv6 header, then the UDP one.
const (
	ip6Len  = 40
	udpLen  = 8
	udpHead = ip6Len + udpLen
)

func newSenders(fd int) *senders {
	return &senders{fd: fd, buf: make([]byte, 65536), seed: maphash.MakeSeed(), frames: map[frameKey]frame{}}
}

// openSenders needs NET_RAW.
func openSenders(port int) (*senders, error) {
	filter, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 6, Size: 1}, // next header
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 3},
		bpf.LoadAbsolute{Off: ip6Len + 2, Size: 2}, // destination port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		return nil, err
	}
	// No protocol yet: nothing comes in before the filter is there.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	prog := make([]unix.SockFilter, len(filter))
	for i, f := range filter {
		prog[i] = unix.SockFilter{Code: f.Op, Jt: f.Jt, Jf: f.Jf, K: f.K}
	}
	if err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err == nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{unix.ETH_P_IPV6 >> 8, unix.ETH_P_IPV6 & 0xff})})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return newSenders(fd), nil
}

func (s *senders) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd >= 0 {
		unix.Close(s.fd)
		s.fd = -1
	}
}

// take returns the MAC address that sent a UDP packet just received, "" when
// it is not known for sure.
func (s *senders) take(ifIndex int, src netip.Addr, data []byte) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drain()
	k := s.key(ifIndex, src, data)
	f, ok := s.frames[k]
	if !ok {
		return ""
	}
	if f.n--; f.n <= 0 {
		delete(s.frames, k)
	} else {
		s.frames[k] = f
	}
	if f.mixed {
		return ""
	}
	return f.mac
}

func (s *senders) key(ifIndex int, src netip.Addr, data []byte) frameKey {
	return frameKey{ifIndex, src.WithZone(""), maphash.Bytes(s.seed, data)}
}

// drain reads the frames that came since the last time.
func (s *senders) drain() {
	for i := 0; i < drainFrames && s.fd >= 0; i++ {
		n, from, err := unix.Recvfrom(s.fd, s.buf, unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok {
			mac := ""
			if a := net.HardwareAddr(ll.Addr[:6]); ll.Halen == 6 && ll.Hatype == unix.ARPHRD_ETHER {
				mac = a.String()
			}
			s.add(ll.Ifindex, mac, s.buf[:n], time.Now())
		}
	}
}

// add notes a frame: p starts at the IPv6 header, and may end with padding.
func (s *senders) add(ifIndex int, mac string, p []byte, now time.Time) {
	if len(p) < udpHead {
		return
	}
	end := ip6Len + int(binary.BigEndian.Uint16(p[ip6Len+4:]))
	if end < udpHead || end > len(p) {
		return
	}
	src, _ := netip.AddrFromSlice(p[8:24])
	k := s.key(ifIndex, src, p[udpHead:end])
	f, ok := s.frames[k]
	switch {
	case !ok || now.Sub(f.at) > frameLife:
		if !ok && len(s.frames) >= maxFrames {
			for o, x := range s.frames {
				if now.Sub(x.at) > frameLife {
					delete(s.frames, o)
				}
			}
			if len(s.frames) >= maxFrames {
				clear(s.frames)
			}
		}
		f = frame{mac: mac}
	case f.mac != mac:
		f.mixed = true
	}
	f.n, f.at = f.n+1, now
	s.frames[k] = f
}
