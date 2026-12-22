package ethsrc

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// whoWait: a machine of the link answers an ARP request within milliseconds.
const whoWait = 400 * time.Millisecond

// Who asks the link of an interface which machines have an IPv4 address (ARP)
// and returns their MAC addresses: none when nobody answers, or when it cannot
// ask (no NET_RAW, no address of ours in that network).
func Who(ctx context.Context, ifIndex int, ip netip.Addr) []string {
	ifi, err := net.InterfaceByIndex(ifIndex)
	if err != nil || len(ifi.HardwareAddr) != 6 || !ip.Is4() {
		return nil
	}
	// Our own address as the sender: a request without one means that its
	// sender wants to take the address (RFC 5227).
	var us netip.Addr
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Contains(ip) {
			us = p.Addr()
		}
	}
	if !us.IsValid() || us == ip {
		return nil
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	ll := unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifIndex}
	if err := unix.Bind(fd, &ll); err != nil {
		return nil
	}
	tv := unix.NsecToTimeval((20 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil
	}
	// Ethernet and IPv4, request; sender, target.
	req := append([]byte{0, 1, 8, 0, 6, 4, 0, 1}, ifi.HardwareAddr...)
	req = append(append(req, us.AsSlice()...), 0, 0, 0, 0, 0, 0)
	req = append(req, ip.AsSlice()...)
	ll.Halen = 6
	copy(ll.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})

	var out []string
	buf := make([]byte, 1500)
	start := time.Now()
	for sent := 0; time.Since(start) < whoWait && ctx.Err() == nil; {
		if time.Since(start) >= time.Duration(sent)*whoWait/2 {
			sent++
			_ = unix.Sendto(fd, req, 0, &ll)
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil || n < 28 || binary.BigEndian.Uint16(buf[6:]) != 2 {
			continue
		}
		if from, _ := netip.AddrFromSlice(buf[14:18]); from == ip {
			if mac := net.HardwareAddr(buf[8:14]).String(); !slices.Contains(out, mac) {
				out = append(out, mac)
			}
		}
	}
	return out
}
