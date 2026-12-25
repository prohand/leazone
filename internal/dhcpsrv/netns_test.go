//go:build linux

package dhcpsrv

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/prohand/leazone/internal/ethsrc"
	"github.com/prohand/leazone/internal/ethsrc/ethtest"
	"github.com/prohand/leazone/internal/netif"
)

// The server on a real link (veth pair between two network namespaces): the
// machine behind each frame, who answers at an address, the route to a relayed
// network and its router.
func TestServerOnLink(t *testing.T) {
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
	far, err := netns.New() // the clients are here
	if err != nil {
		t.Skip(err)
	}
	defer far.Close()
	ns, err := netns.New() // the server is here
	if err != nil {
		t.Skip(err)
	}
	defer ns.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	in := func(n netns.NsHandle, f func()) {
		t.Helper()
		must(netns.Set(n))
		f()
		must(netns.Set(ns))
	}
	up := func(name, cidr string) *netlink.LinkAttrs {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		if cidr != "" {
			a, _ := netlink.ParseAddr(cidr)
			must(netlink.AddrAdd(l, a))
		}
		must(netlink.LinkSetUp(l))
		return l.Attrs()
	}
	pair := func(a, b string) error {
		return netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b, PeerNamespace: netlink.NsFd(far)})
	}
	if err := pair("lan", "lan1"); err != nil {
		t.Skip(err)
	}
	must(pair("up", "up1"))
	lan, uplink := up("lan", "10.0.10.2/24"), up("up", "192.168.1.2/24")
	var lan1, up1 *netlink.LinkAttrs
	in(far, func() { lan1, up1 = up("lan1", ""), up("up1", "192.168.1.254/24") })
	must(netlink.RouteAdd(&netlink.Route{Dst: &net.IPNet{IP: net.IP{10, 0, 40, 0}, Mask: net.CIDRMask(24, 32)}, Gw: net.IP{192, 168, 1, 254}}))

	e, _, _ := newEngine(t)
	e.Now, e.checks.wait = time.Now, 100*time.Millisecond
	// The checks below run in goroutines, on other threads: they enter the
	// namespace of the server too.
	inside := func(f func()) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread() // never unlocked
			if err := netns.Set(ns); err == nil {
				f()
			}
		}()
		<-done
	}
	who := func(ctx context.Context, i int, ip netip.Addr) (out []string) {
		inside(func() { out = ethsrc.Who(ctx, i, ip) })
		return out
	}
	e.Who, e.Paths = who, &Paths{Route: func(a netip.Addr) (p Path, ok bool) {
		inside(func() { p, ok = KernelRoute(a) })
		return p, ok
	}, Who: who}
	scopes := scopesOf(e)
	for _, s := range scopes {
		if s.Interface != nil && *s.Interface == "eth0.10" {
			s.Interface = ptr("lan")
		}
	}
	defer waitPaths(e)
	setConfig(e, scopes)
	e.SetInterfaces([]netif.Interface{iface(lan.Index, "lan", "10.0.10.2/24"), iface(uplink.Index, "up", "192.168.1.2/24")}, map[string]bool{"lan": true})
	waitPaths(e)
	if p, ok := e.Paths.To(addr("10.0.40.1")); !ok || p != (Path{IfIndex: uplink.Index, Via: addr("192.168.1.254")}) {
		t.Fatalf("way to the relayed network: %+v %v", p, ok)
	}
	s := NewServer(e, 67, quiet)
	s.Ensure(context.Background())
	defer s.Close()
	if ok, msg := s.Status(); !ok || s.frames == nil {
		t.Fatalf("server: %v %s", ok, msg)
	}

	canAsk := func(i int, ip string) (ok bool) {
		inside(func() { ok = ethsrc.CanAsk(i, addr(ip)) })
		return ok
	}
	if !canAsk(lan.Index, "10.0.10.120") || canAsk(uplink.Index, "10.0.10.120") || canAsk(lan.Index, "10.0.10.2") {
		t.Fatal("addresses that can be asked for")
	}

	own, evil := lan1.HardwareAddr, net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	server := netip.AddrPortFrom(addr("10.0.10.2"), 67)
	all := netip.AddrPortFrom(bcast, 67)
	none := netip.AddrPortFrom(netip.IPv4Unspecified(), 68)
	send := func(ifIndex int, hw net.HardwareAddr, src, dst netip.AddrPort, m *dhcpv4.DHCPv4) {
		t.Helper()
		in(far, func() { must(ethtest.Send(ifIndex, ethtest.Frame(hw, src, dst, m.ToBytes()))) })
	}
	want := func(why string, ok func() bool) {
		t.Helper()
		for i := 0; !ok(); i++ {
			if i > 200 {
				t.Fatalf("%s: %+v", why, e.Leases())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	ip := addr("10.0.10.120")
	state := func(ip netip.Addr, st string) func() bool {
		return func() bool { l := leaseOf(e, ip); return l != nil && l.State == st }
	}
	stays := func(why string) {
		t.Helper()
		time.Sleep(200 * time.Millisecond)
		waitChecks(e)
		if !state(ip, StateBound)() {
			t.Fatalf("%s: %+v", why, leaseOf(e, ip))
		}
	}
	send(lan1.Index, own, none, all, request(own, ip, netip.Addr{}))
	want("no lease", state(ip, StateBound))
	if l := leaseOf(e, ip); l.via != own.String() {
		t.Fatalf("lease from %q", l.via)
	}
	from := netip.AddrPortFrom(ip, 68)
	send(lan1.Index, evil, none, all, decline(own, ip))
	send(lan1.Index, evil, from, server, release(own, ip))
	stays("ended by another machine")
	// The device uses its address: its MAC address on the frame is not enough.
	in(far, func() {
		l, err := netlink.LinkByName("lan1")
		must(err)
		a, _ := netlink.ParseAddr(ip.String() + "/24")
		must(netlink.AddrAdd(l, a))
	})
	send(lan1.Index, own, none, all, decline(own, ip))
	stays("declined while in use")
	in(far, func() {
		l, err := netlink.LinkByName("lan1")
		must(err)
		a, _ := netlink.ParseAddr(ip.String() + "/24")
		must(netlink.AddrDel(l, a))
	})
	send(lan1.Index, own, from, server, release(own, ip))
	want("own release ignored", state(ip, StateReleased))

	// Relay on the uplink: its router, then another machine with its address.
	giaddr, us := netip.AddrPortFrom(addr("10.0.40.1"), 67), netip.AddrPortFrom(addr("192.168.1.2"), 67)
	rip, rip2 := addr("10.0.40.120"), addr("10.0.40.121")
	send(up1.Index, up1.HardwareAddr, giaddr, us, request(mac(1), rip, netip.Addr{}, gi40))
	want("relayed client ignored", state(rip, StateBound))
	send(up1.Index, evil, giaddr, us, request(mac(2), rip2, netip.Addr{}, gi40))
	send(up1.Index, evil, netip.AddrPortFrom(addr("192.168.1.50"), 67), us, request(mac(2), rip2, netip.Addr{}, gi40))
	time.Sleep(200 * time.Millisecond)
	if l := leaseOf(e, rip2); l != nil {
		t.Fatalf("given to a machine passing for the relay: %+v", l)
	}

	// The link is cut: nobody can be said to be gone.
	in(far, func() {
		l, err := netlink.LinkByName("lan1")
		must(err)
		must(netlink.LinkSetDown(l))
	})
	want("cut link", func() bool { return !canAsk(lan.Index, "10.0.10.120") })
}
