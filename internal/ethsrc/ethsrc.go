// Package ethsrc tells which MAC address a UDP packet came from, and which
// ones answer for an IPv4 address. The address in the packet does not prove
// who sent it: any machine of the link can write the one of another. The
// kernel does not give the MAC address with a UDP packet, so a packet socket
// sees the same packets, before the UDP socket gets them.
package ethsrc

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

// Reader sees the frames of the packets sent to a UDP port. A nil one knows
// nothing.
type Reader struct {
	v6     bool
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

// Lengths of the IPv6 and UDP headers.
const (
	ip6Len = 40
	udpLen = 8
)

func htons(v uint16) uint16 { return binary.NativeEndian.Uint16([]byte{byte(v >> 8), byte(v)}) }

func newReader(fd int, v6 bool) *Reader {
	return &Reader{v6: v6, fd: fd, buf: make([]byte, 65536), seed: maphash.MakeSeed(), frames: map[frameKey]frame{}}
}

// Open starts to read the frames sent to a UDP port, over IPv6 or IPv4. It
// needs NET_RAW. Open it before the UDP socket: it must see every packet that
// one gets.
func Open(port int, v6 bool) (*Reader, error) {
	prog4 := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 9, Size: 1}, // protocol
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 6},
		bpf.LoadAbsolute{Off: 6, Size: 2}, // a fragment: no DHCP client sends any
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipTrue: 4},
		bpf.LoadMemShift{Off: 0}, // header length
		bpf.LoadIndirect{Off: 2, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	}
	prog6 := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 6, Size: 1}, // next header
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 3},
		bpf.LoadAbsolute{Off: ip6Len + 2, Size: 2}, // destination port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	}
	raw, proto := prog4, uint16(unix.ETH_P_IP)
	if v6 {
		raw, proto = prog6, unix.ETH_P_IPV6
	}
	filter, err := bpf.Assemble(raw)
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
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(proto)})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return newReader(fd, v6), nil
}

// Close stops reading: every sender is then unknown.
func (s *Reader) Close() {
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

// Take returns the MAC address that sent a UDP packet just received, "" when
// it is not known for sure. hidden then tells that it should be: the sender
// did something to its packet that no normal client does (fragments, a copy of
// the packet of another), or too many frames came at once.
func (s *Reader) Take(ifIndex int, src netip.Addr, data []byte) (mac string, hidden bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drain()
	k := s.key(ifIndex, src, data)
	f, ok := s.frames[k]
	if !ok {
		return "", s.fd >= 0
	}
	if f.n--; f.n <= 0 {
		delete(s.frames, k)
	} else {
		s.frames[k] = f
	}
	if f.mixed {
		return "", true
	}
	return f.mac, false
}

func (s *Reader) key(ifIndex int, src netip.Addr, data []byte) frameKey {
	return frameKey{ifIndex, src.WithZone(""), maphash.Bytes(s.seed, data)}
}

// drain reads the frames that came since the last time.
func (s *Reader) drain() {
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

// add notes a frame: p starts at the IP header, and may end with padding. A
// link without Ethernet addresses has mac "".
func (s *Reader) add(ifIndex int, mac string, p []byte, now time.Time) {
	var src netip.Addr
	head := ip6Len
	switch {
	case s.v6 && len(p) >= ip6Len:
		src, _ = netip.AddrFromSlice(p[8:24])
	case !s.v6 && len(p) >= 20:
		src, _ = netip.AddrFromSlice(p[12:16])
		head = int(p[0]&15) * 4
	default:
		return
	}
	if len(p) < head+udpLen {
		return
	}
	end := head + int(binary.BigEndian.Uint16(p[head+4:]))
	if end < head+udpLen || end > len(p) {
		return
	}
	k := s.key(ifIndex, src, p[head+udpLen:end])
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
