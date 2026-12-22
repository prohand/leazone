//go:build linux

package ethsrc

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/prohand/leazone/internal/ethsrc/ethtest"
)

// packet is the frame of an IPv6 or IPv4 packet sent from src to port.
func packet(mac net.HardwareAddr, src netip.Addr, port uint16, data string) []byte {
	dst := netip.MustParseAddr("ff02::1:2")
	if src.Is4() {
		dst = netip.MustParseAddr("255.255.255.255")
	}
	return ethtest.Frame(mac, netip.AddrPortFrom(src, 68), netip.AddrPortFrom(dst, port), []byte(data))
}

// The MAC address comes from the frame, whatever address its packet gives.
func TestSenders(t *testing.T) {
	for _, a := range []string{"fe80::1", "10.0.0.1"} {
		t.Run(a, func(t *testing.T) { testSenders(t, netip.MustParseAddr(a)) })
	}
}

func testSenders(t *testing.T, src netip.Addr) {
	victim, other := "02:00:00:00:00:01", "02:00:00:00:00:66"
	s := newReader(-1, src.Is6())
	now := time.Now()
	add := func(mac, data string, at time.Time) {
		hw, _ := net.ParseMAC(mac)
		s.add(2, mac, packet(hw, src, 547, data)[14:], at)
	}
	take := func(data string) string {
		mac, _ := s.Take(2, src, []byte(data))
		return mac
	}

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
	if mac, _ := s.Take(3, src, []byte("e")); mac != "" || take("f") != "" {
		t.Fatal("MAC address out of nowhere")
	}
	if mac, hidden := (*Reader)(nil).Take(2, src, nil); mac != "" || hidden {
		t.Fatalf("no reader: %q %v", mac, hidden)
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
	for _, b := range [][]byte{make([]byte, 60), {0x60}, {0x4f, 19: 0}, {0x45, 27: 0}} { // cut, UDP length 0
		s.add(2, victim, b, now)
	}
	if src.Is4() { // header with options
		b := packet(net.HardwareAddr{2, 0, 0, 0, 0, 1}, src, 547, "i")[14:]
		b = append(append(append([]byte{0x46}, b[1:20]...), 1, 1, 1, 1), b[20:]...)
		if s.add(2, victim, b, now); take("i") != victim {
			t.Fatal("IPv4 options")
		}
	}
}

// The packet socket on a real link (it does not need IPv6 on this host), and
// who answers for an address.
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
	far, err := netns.New()
	if err != nil {
		t.Skip(err)
	}
	defer far.Close()
	ns, err := netns.New()
	if err != nil {
		t.Skip(err)
	}
	defer ns.Close()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lz0"}, PeerName: "lz1", PeerNamespace: netlink.NsFd(far)}); err != nil {
		t.Skip(err)
	}
	up := func(name, addr string) *netlink.LinkAttrs {
		t.Helper()
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := netlink.ParseAddr(addr)
		if err := netlink.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		return l.Attrs()
	}
	here := up("lz0", "10.77.0.1/24")
	if err := netns.Set(far); err != nil {
		t.Fatal(err)
	}
	there := up("lz1", "10.77.0.2/24")
	if err := netns.Set(ns); err != nil {
		t.Fatal(err)
	}
	send := func(frame []byte) {
		t.Helper()
		if err := netns.Set(far); err != nil {
			t.Fatal(err)
		}
		err := ethtest.Send(there.Index, frame)
		if e := netns.Set(ns); e != nil || err != nil {
			t.Fatal(e, err)
		}
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	for _, a := range []string{"fe80::1", "10.77.0.9"} {
		src := netip.MustParseAddr(a)
		s, err := Open(547, src.Is6())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		send(packet(mac, src, 548, "x")) // another port
		if src.Is4() {
			b := packet(mac, src, 547, "fragment")
			b[14+6] |= 0x20 // more fragments
			send(b)
		}
		send(packet(mac, src, 547, "y"))
		got := ""
		for range 100 {
			if got, _ = s.Take(here.Index, src, []byte("y")); got != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got != mac.String() || len(s.frames) != 0 {
			t.Fatalf("%s: MAC %q, %d frames left", a, got, len(s.frames))
		}
		if m, hidden := s.Take(here.Index, src, []byte("fragment")); m != "" || !hidden {
			t.Fatalf("%s: packet without its frame: %q %v", a, m, hidden)
		}
		s.Close()
		if m, hidden := s.Take(here.Index, src, []byte("y")); m != "" || hidden {
			t.Fatal("closed")
		}
	}

	ctx := context.Background()
	if got := Who(ctx, here.Index, netip.MustParseAddr("10.77.0.2")); len(got) != 1 || got[0] != there.HardwareAddr.String() {
		t.Fatalf("10.77.0.2 is at %v, not %s", got, there.HardwareAddr)
	}
	for _, a := range []string{"10.77.0.3", "10.77.0.1", "10.99.0.2", "fe80::1"} {
		if got := Who(ctx, here.Index, netip.MustParseAddr(a)); len(got) != 0 {
			t.Fatalf("%s: %v", a, got)
		}
	}
}
