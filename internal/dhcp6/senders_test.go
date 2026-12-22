//go:build linux

package dhcp6

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// ethFrame is an Ethernet frame with an IPv6 UDP packet, padded to the
// shortest length of Ethernet.
func ethFrame(from net.HardwareAddr, src, dst netip.Addr, port int, data []byte) []byte {
	b := append([]byte{0x33, 0x33, 0, 1, 0, 2}, from...)
	b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(udpLen+len(data)))
	b = append(append(append(b, unix.IPPROTO_UDP, 1), src.AsSlice()...), dst.AsSlice()...)
	u := binary.BigEndian.AppendUint16(nil, 546)
	u = binary.BigEndian.AppendUint16(u, uint16(port))
	u = binary.BigEndian.AppendUint16(u, uint16(udpLen+len(data)))
	u = append(append(u, 0, 0), data...)
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, 0, 0, 0, 0, 0, 0, unix.IPPROTO_UDP)
	binary.BigEndian.PutUint16(pseudo[34:], uint16(len(u)))
	sum := uint32(0)
	for _, p := range [][]byte{pseudo, u} {
		for i, x := range p {
			sum += uint32(x) << (8 * (1 - i%2))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	b = append(b, u...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

func sendFrame(t *testing.T, ifIndex int, b []byte) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrLinklayer{Ifindex: ifIndex, Halen: 6}); err != nil {
		t.Fatal(err)
	}
}

// The MAC address comes from the frame, whatever address its packet gives.
func TestSenders(t *testing.T) {
	victim, other := "02:00:00:00:00:01", "02:00:00:00:00:66"
	src := netip.MustParseAddr("fe80::1")
	s := newSenders(-1)
	now := time.Now()
	add := func(mac, data string, at time.Time) {
		hw, _ := net.ParseMAC(mac)
		s.add(2, mac, ethFrame(hw, src, netip.MustParseAddr("ff02::1:2"), 547, []byte(data))[14:], at)
	}
	take := func(data string) string { return s.take(2, src, []byte(data)) }

	add(victim, "a", now)
	add(other, "b", now)
	if a, b := take("a"), take("b"); a != victim || b != other {
		t.Fatalf("got %q, %q", a, b)
	}
	if m := take("a"); m != "" {
		t.Fatalf("frame used twice: %q", m)
	}
	// The same packet sent again by its client, then by another machine.
	add(victim, "c", now)
	add(victim, "c", now)
	if a, b := take("c"), take("c"); a != victim || b != victim {
		t.Fatalf("got %q, %q", a, b)
	}
	add(victim, "d", now)
	add(other, "d", now)
	if a, b := take("d"), take("d"); a != "" || b != "" {
		t.Fatalf("copied packet: %q, %q", a, b)
	}
	// Another interface, no frame seen, no NET_RAW.
	add(victim, "e", now)
	if s.take(3, src, []byte("e")) != "" || take("f") != "" || (*senders)(nil).take(2, src, nil) != "" {
		t.Fatal("MAC address out of nowhere")
	}
	// Frames whose packet never came do not stay.
	add(other, "g", now.Add(-2*frameLife))
	add(victim, "g", now)
	if m := take("g"); m != victim {
		t.Fatalf("old frame counted: %q", m)
	}
	for i := range 3 * maxFrames {
		add(victim, string(binary.BigEndian.AppendUint32(nil, uint32(i))), now)
	}
	if len(s.frames) > maxFrames {
		t.Fatalf("%d frames kept", len(s.frames))
	}
	add(victim, "h", now)
	if take("h") != victim {
		t.Fatal("full table")
	}
	s.add(2, victim, make([]byte, udpHead), now) // UDP length 0
	s.add(2, victim, []byte{0x60}, now)
}

// The packet socket on a real link (it does not need IPv6 on this host).
func TestSendersOnLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	runtime.LockOSThread() // never unlocked: the thread ends with the test
	home, err := netns.Get()
	if err != nil {
		t.Skip(err)
	}
	defer home.Close()
	defer netns.Set(home)
	ns, err := netns.New()
	if err != nil {
		t.Skip(err)
	}
	defer ns.Close()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lz0"}, PeerName: "lz1"}); err != nil {
		t.Skip(err)
	}
	var idx []int
	for _, n := range []string{"lz0", "lz1"} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		idx = append(idx, l.Attrs().Index)
	}
	s, err := openSenders(547)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	src, dst := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("ff02::1:2")
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	sendFrame(t, idx[1], ethFrame(mac, src, dst, 548, []byte("x"))) // another port
	sendFrame(t, idx[1], ethFrame(mac, src, dst, 547, []byte("y")))
	got := ""
	for range 100 {
		if got = s.take(idx[0], src, []byte("y")); got != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got != mac.String() || len(s.frames) != 0 {
		t.Fatalf("MAC %q, %d frames left", got, len(s.frames))
	}
	s.close()
	if s.take(idx[0], src, []byte("y")) != "" {
		t.Fatal("closed")
	}
}
