//go:build linux

package dhcp6

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/prohand/leazone/internal/netif"
)

// A real client on a real link (veth pair between two network namespaces):
// multicast requests from a link-local address, replies on port 546, MAC
// address found in the neighbor table.
func TestRealLink(t *testing.T) {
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
	link := func(name, addr string) (netlink.Link, error) {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return nil, err
		}
		if addr != "" {
			a, _ := netlink.ParseAddr(addr)
			a.Flags = 2 // IFA_F_NODAD
			if err := netlink.AddrAdd(l, a); err != nil {
				return nil, err
			}
		}
		return l, netlink.LinkSetUp(l)
	}
	cns, err := netns.New()
	if err != nil {
		t.Skip(err)
	}
	defer cns.Close()
	sns, err := netns.New() // the server is here
	if err != nil {
		t.Skip(err)
	}
	defer sns.Close()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lz0"}, PeerName: "lz1", PeerNamespace: netlink.NsFd(cns)}); err != nil {
		t.Skip(err)
	}
	sl, err := link("lz0", "fd00:77::1/64")
	if err != nil {
		t.Skip(err)
	}
	h, err := netlink.NewHandleAt(sns)
	if err != nil {
		t.Skip(err)
	}
	defer h.Close()

	e := newEnv(t, ScopeInput{Name: "lan", Network: "fd00:77::/64", RangeStart: "fd00:77::1000", RangeEnd: "fd00:77::1fff", DDNSDomain: "lan"}).e
	e.SetInterfaces([]netif.Interface{{Name: "lz0", Index: sl.Attrs().Index, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("fd00:77::1/64")}}}})
	s := New(DefaultPort, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.SetDUID(NodeDUID("srv"))
	s.Engine = e
	s.Neighbor = func(i int, ip netip.Addr) string {
		list, _ := h.NeighList(i, netlink.FAMILY_V6)
		return neighborMAC(list, ip)
	}
	s.Apply(Config{Enabled: true, Interfaces: []string{"lz0"}, RefreshHours: 24, DNSServers: []string{"fd00:77::1"}})
	defer s.Close()
	if st := s.Status(); !st.Listening || !st.Interfaces[0].Joined {
		t.Fatalf("server: %+v", st)
	}

	if err := netns.Set(cns); err != nil {
		t.Fatal(err)
	}
	cl, err := link("lz1", "")
	if err != nil {
		t.Fatal(err)
	}
	var conn net.PacketConn
	for range 50 { // the link-local address is usable after about 2 s
		if conn, err = nclient6.NewIPv6UDPConn("lz1", dhcpv6.DefaultClientPort); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Skip("no link-local address:", err)
	}
	time.Sleep(2 * time.Second)
	c, err := nclient6.NewWithConn(conn, cl.Attrs().HardwareAddr, nclient6.WithTimeout(time.Second), nclient6.WithRetry(5))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	duid := dhcpv6.WithClientID(&dhcpv6.DUIDEN{EnterpriseNumber: 43793, EnterpriseIdentifier: []byte{1, 2, 3, 4, 5, 6, 7, 8}}) // systemd-networkd
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	adv, err := c.Solicit(ctx, duid)
	if err != nil {
		t.Fatalf("no advertise: %v %+v", err, s.Status())
	}
	time.Sleep(300 * time.Millisecond) // neighbor discovery of the Advertise
	rep, err := c.Request(ctx, adv)
	if err != nil {
		t.Fatalf("no reply: %v %+v", err, s.Status())
	}
	a := rep.Options.OneIANA().Options.OneAddress()
	if a == nil || !netip.MustParsePrefix("fd00:77::1000/116").Contains(netip.MustParseAddr(a.IPv6Addr.String())) {
		t.Fatalf("reply: %s", rep.Summary())
	}
	if l := e.Leases(); len(l) != 1 || l[0].MAC != cl.Attrs().HardwareAddr.String() {
		t.Fatalf("leases (MAC %s): %+v", cl.Attrs().HardwareAddr, l)
	}
}
