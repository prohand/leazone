package ethsrc

import (
	"context"
	"encoding/binary"
	"errors"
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
// ask (see CanAsk).
func Who(ctx context.Context, ifIndex int, ip netip.Addr) []string {
	ifi, us, fd, err := asker(ifIndex, ip)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	ll := unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifIndex}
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

// CanAsk reports whether Who can ask for an address: NET_RAW, the link is up,
// and we have an address in that network. Without it, no answer means nothing.
func CanAsk(ifIndex int, ip netip.Addr) bool {
	ifi, _, fd, err := asker(ifIndex, ip)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagRunning != 0
}

var errCannotAsk = errors.New("no Ethernet link or no address of ours in this network")

// asker opens the socket that asks for an address, and finds the address to
// ask from.
func asker(ifIndex int, ip netip.Addr) (ifi *net.Interface, us netip.Addr, fd int, err error) {
	if ifi, err = net.InterfaceByIndex(ifIndex); err != nil {
		return nil, us, -1, err
	}
	if len(ifi.HardwareAddr) != 6 || !ip.Is4() {
		return nil, us, -1, errCannotAsk
	}
	// Our own address as the sender: a request without one means that its
	// sender wants to take the address (RFC 5227).
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Contains(ip) {
			us = p.Addr()
		}
	}
	if !us.IsValid() || us == ip {
		return nil, us, -1, errCannotAsk
	}
	if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err != nil {
		return nil, us, -1, err
	}
	tv := unix.NsecToTimeval((20 * time.Millisecond).Nanoseconds())
	err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ARP), Ifindex: ifIndex})
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	}
	if err != nil {
		unix.Close(fd)
		return nil, us, -1, err
	}
	return ifi, us, fd, nil
}
