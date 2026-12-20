// Package wol sends Wake-on-LAN "magic packets".
//
// A magic packet is 6 bytes 0xFF then the target MAC 16 times, sent in a UDP
// broadcast (port 9). It is sent to the broadcast address of the client's
// network: the kernel puts it on the wire as a link broadcast when the network
// is directly attached; for a relayed network the router must forward
// directed broadcasts (often off by default).
package wol

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Port is the usual Wake-on-LAN port ("discard").
const Port = 9

// ErrBadMAC is returned for anything but a 6-byte Ethernet address.
var ErrBadMAC = errors.New("adresse MAC invalide")

// Packet builds the 102-byte magic packet for mac.
func Packet(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, ErrBadMAC
	}
	p := bytes.Repeat([]byte{0xff}, 6)
	for range 16 {
		p = append(p, hw...)
	}
	return p, nil
}

// Broadcast is the last address of an IPv4 network (192.168.20.0/24 -> 192.168.20.255).
// An invalid or non-IPv4 prefix gives the limited broadcast 255.255.255.255.
func Broadcast(p netip.Prefix) netip.Addr {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	a := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Send sends the magic packet for mac to dst:9 (three times, a few ms apart:
// one lost datagram must not leave the machine asleep).
func Send(ctx context.Context, mac string, dst netip.Addr) error {
	pkt, err := Packet(mac)
	if err != nil {
		return err
	}
	// Not a connected socket: an ICMP "port unreachable" (nothing listens on
	// port 9, the usual case) must not make the next copies fail.
	lc := net.ListenConfig{Control: setBroadcast}
	conn, err := lc.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, Port))
	for i := range 3 {
		if i > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := conn.WriteTo(pkt, to); err != nil {
			return err
		}
	}
	return nil
}
