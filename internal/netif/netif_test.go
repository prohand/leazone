//go:build linux

package netif

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestHotAdd creates a veth pair, then (if the kernel supports 802.1Q) a VLAN
// on it, and checks the watcher reports type, VLAN ID, parent, address, and
// removal. Needs root (CAP_NET_ADMIN): skipped otherwise.
func TestHotAdd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create test interfaces")
	}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lzt0"}, PeerName: "lzt1"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot create veth: %v", err)
	}
	defer netlink.LinkDel(veth)

	w := NewWatcher(slog.New(slog.NewTextHandler(io.Discard, nil)))
	changes := make(chan []Interface, 64)
	w.Subscribe(func(l []Interface) { changes <- l })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	<-changes // initial snapshot

	p, _ := netlink.LinkByName("lzt0")
	target := netlink.Link(p)
	name, wantType := "lzt0", TypeVirtual
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "lzt0.20", ParentIndex: p.Attrs().Index}, VlanId: 20}
	if err := netlink.LinkAdd(vlan); err == nil {
		defer netlink.LinkDel(vlan)
		target, name, wantType = vlan, "lzt0.20", TypeVLAN
	} else {
		t.Logf("802.1Q not supported by this kernel (%v): testing hot add on the veth only", err)
	}
	_ = netlink.LinkSetUp(target)
	addr, _ := netlink.ParseAddr("10.99.20.1/24")
	if err := netlink.AddrAdd(target, addr); err != nil {
		t.Fatal(err)
	}

	wait := func(cond func([]Interface) bool) []Interface {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case l := <-changes:
				if cond(l) {
					return l
				}
			case <-deadline:
				t.Fatalf("timeout waiting for %s", name)
			}
		}
	}
	l := wait(func(l []Interface) bool { it, ok := find(l, name); return ok && len(it.IPv4()) == 1 })
	it, _ := find(l, name)
	if it.Type != wantType || it.IPv4()[0].String() != "10.99.20.1" {
		t.Fatalf("got %+v", it)
	}
	if wantType == TypeVLAN && (it.VLANID != 20 || it.Parent != "lzt0") {
		t.Fatalf("vlan = %+v", it)
	}
	if err := netlink.LinkDel(target); err != nil {
		t.Fatal(err)
	}
	wait(func(l []Interface) bool { _, ok := find(l, name); return !ok })
}

func find(l []Interface, name string) (Interface, bool) {
	for _, it := range l {
		if it.Name == name {
			return it, true
		}
	}
	return Interface{}, false
}

// TestClosedEventChannel: netlink closes an event channel when its socket
// fails. The watcher must not spin on it and must subscribe again.
func TestClosedEventChannel(t *testing.T) {
	w := NewWatcher(slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.pollEvery = 20 * time.Millisecond
	resub := make(chan struct{}, 16)
	calls := 0
	w.subLinks = func(ch chan netlink.LinkUpdate, _ <-chan struct{}, _ func(error)) error {
		if calls++; calls == 1 {
			close(ch) // Receive failed
		} else {
			resub <- struct{}{}
		}
		return nil
	}
	w.subAddrs = func(chan netlink.AddrUpdate, <-chan struct{}, func(error)) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	select {
	case <-resub:
	case <-time.After(5 * time.Second):
		t.Fatal("link events not subscribed again after the channel was closed")
	}
}

// Each interface has its own addresses, those the standard library sees.
func TestListAddresses(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Skipf("netlink unavailable: %v", err)
	}
	for _, it := range list {
		ifi, err := net.InterfaceByIndex(it.Index)
		if err != nil {
			continue // gone meanwhile
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{}
		for _, a := range addrs {
			want[a.String()] = true
		}
		for _, a := range it.Addresses {
			if !want[a.Prefix.String()] {
				t.Errorf("%s: address %v is not on this interface", it.Name, a.Prefix)
			}
			delete(want, a.Prefix.String())
		}
		if len(want) != 0 {
			t.Errorf("%s: missing %v", it.Name, want)
		}
	}
}

// The lifetime of the virtual IP is renewed all the time: an event about an
// IPv4 address already known does not reload everything.
func TestRenewedAddressIsNotAChange(t *testing.T) {
	w := NewWatcher(slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.list = []Interface{{Name: "eno1", Index: 2, Addresses: []Address{
		{Prefix: netip.MustParsePrefix("192.168.1.10/24")}, {Prefix: netip.MustParsePrefix("fd00::10/64")}}}}
	up := func(cidr string, index int, added bool) netlink.AddrUpdate {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return netlink.AddrUpdate{LinkAddress: net.IPNet{IP: ip, Mask: n.Mask}, LinkIndex: index, NewAddr: added}
	}
	if !w.knownIPv4(up("192.168.1.10/24", 2, true)) {
		t.Error("renewed address taken for a change")
	}
	for name, u := range map[string]netlink.AddrUpdate{
		"removed":         up("192.168.1.10/24", 2, false),
		"new":             up("192.168.1.11/24", 2, true),
		"other mask":      up("192.168.1.10/32", 2, true),
		"other interface": up("192.168.1.10/24", 3, true),
		"IPv6":            up("fd00::10/64", 2, true),
		"empty":           {NewAddr: true},
	} {
		if w.knownIPv4(u) {
			t.Errorf("%s: change ignored", name)
		}
	}
}
