// Package ethtest writes Ethernet frames for the tests.
package ethtest

import (
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Frame is an Ethernet frame with a UDP packet, sent to the whole link and
// padded to the shortest length of Ethernet.
func Frame(from net.HardwareAddr, src, dst netip.AddrPort, data []byte) []byte {
	u := binary.BigEndian.AppendUint16(nil, src.Port())
	u = binary.BigEndian.AppendUint16(u, dst.Port())
	u = binary.BigEndian.AppendUint16(u, uint16(8+len(data)))
	u = append(append(u, 0, 0), data...)
	ips := append(src.Addr().AsSlice(), dst.Addr().AsSlice()...)
	c := sum(ips, []byte{0, unix.IPPROTO_UDP}, binary.BigEndian.AppendUint16(nil, uint16(len(u))), u)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)

	var b []byte
	if src.Addr().Is4() {
		h := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, unix.IPPROTO_UDP, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(u)))
		h = append(h, ips...)
		binary.BigEndian.PutUint16(h[10:], sum(h))
		b = append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, from...)
		b = append(append(b, 8, 0), h...)
	} else {
		b = append([]byte{0x33, 0x33, 0, 1, 0, 2}, from...)
		b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(u)))
		b = append(append(b, unix.IPPROTO_UDP, 1), ips...)
	}
	b = append(b, u...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

// sum is the Internet checksum of parts, each of an even length but the last.
func sum(parts ...[]byte) uint16 {
	s := uint32(0)
	for _, p := range parts {
		for i, x := range p {
			s += uint32(x) << (8 * (1 - i%2))
		}
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// Send sends a frame on an interface (needs NET_RAW).
func Send(ifIndex int, frame []byte) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: ifIndex, Halen: 6})
}
