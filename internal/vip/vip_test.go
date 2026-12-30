//go:build linux

package vip

import (
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestUpDown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lzvip0"}, PeerName: "lzvip1"}
	if err := netlink.LinkAdd(l); err != nil {
		t.Skip(err)
	}
	defer netlink.LinkDel(l)
	netlink.LinkSetUp(l)
	m, _ := New("10.77.0.10/24", "lzvip0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	has := func() bool {
		link, _ := netlink.LinkByName("lzvip0")
		addrs, _ := netlink.AddrList(link, netlink.FAMILY_V4)
		for _, a := range addrs {
			if a.IP.Equal(net.ParseIP("10.77.0.10")) {
				return true
			}
		}
		return false
	}
	if err := m.Up(); err != nil || !has() {
		t.Fatalf("up: %v", err)
	}
	if err := m.Up(); err != nil { // idempotent
		t.Fatal(err)
	}
	if err := m.Down(); err != nil || has() {
		t.Fatalf("down: %v", err)
	}
	if err := m.Down(); err != nil { // idempotent
		t.Fatal(err)
	}
	// Left by a crashed run: a fresh manager (never Up) still removes it.
	if err := m.Up(); err != nil || !has() {
		t.Fatalf("up: %v", err)
	}
	m2, _ := New("10.77.0.10/24", "lzvip0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m2.Down(); err != nil || has() {
		t.Fatalf("stale VIP not removed: %v", err)
	}
}

// A long interface name ("<if>:lz" over 15 characters) and a /32 VIP (a
// primary address): the VIP is still recognized as ours after a crash.
func TestLongInterfaceNameLabel(t *testing.T) {
	m, _ := New("10.77.0.10/32", "enp0s31f6.100", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if l := m.label(); len(l) > 15 || l == m.Interface {
		t.Fatalf("label %q", l)
	}
	if !m.leazoneAddr(&netlink.Addr{Label: m.label()}) {
		t.Fatal("our VIP not recognized")
	}
	if m.leazoneAddr(&netlink.Addr{Label: m.Interface}) {
		t.Fatal("host primary address taken for the VIP")
	}
	short, _ := New("10.77.0.10/32", "eno1", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if short.label() != "eno1:lz" || !short.leazoneAddr(&netlink.Addr{Label: "eno1:lz"}) {
		t.Fatalf("short label %q", short.label())
	}
	if os.Geteuid() != 0 {
		return
	}
	l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lzvipveth0.100"}, PeerName: "lzvip3"}
	if err := netlink.LinkAdd(l); err != nil {
		t.Skip(err)
	}
	defer netlink.LinkDel(l)
	netlink.LinkSetUp(l)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, _ = New("10.77.0.11/32", "lzvipveth0.100", log)
	if err := m.Up(); err != nil {
		t.Fatal(err)
	}
	m2, _ := New("10.77.0.11/32", "lzvipveth0.100", log) // after a crash
	if err := m2.Down(); err != nil {
		t.Fatalf("stale VIP not removed: %v", err)
	}
	if err := m2.Up(); err != nil {
		t.Fatalf("up: %v", err)
	}
}

// Ensure puts back a VIP removed from outside, retries when the interface
// was not there for Up, and does nothing after Down.
func TestEnsure(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	m, _ := New("10.77.1.10/24", "lzvip4", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(); err == nil {
		t.Fatal("up without interface")
	}
	l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lzvip4"}, PeerName: "lzvip5"}
	if err := netlink.LinkAdd(l); err != nil {
		t.Skip(err)
	}
	defer netlink.LinkDel(l)
	netlink.LinkSetUp(l)
	link, _ := netlink.LinkByName("lzvip4")
	check := func(when string, want bool) {
		t.Helper()
		cur, _ := m.existing(link)
		if held, msg := m.Status(); (cur != nil) != want || held != want || msg != "" {
			t.Fatalf("%s: address %v, held %v, error %q", when, cur, held, msg)
		}
	}
	if err := m.Ensure(); err != nil {
		t.Fatal(err)
	}
	check("interface created", true)
	cur, _ := m.existing(link)
	if err := netlink.AddrDel(link, cur); err != nil {
		t.Fatal(err)
	}
	if err := m.Ensure(); err != nil {
		t.Fatal(err)
	}
	check("address removed", true)
	if err := m.Down(); err != nil {
		t.Fatal(err)
	}
	if err := m.Ensure(); err != nil {
		t.Fatal(err)
	}
	check("after Down", false)
	// The kernel refused to remove it: tried again.
	if err := m.Up(); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.want = false
	m.mu.Unlock()
	if err := m.Ensure(); err != nil {
		t.Fatal(err)
	}
	check("not removed by Down", false)
}

// The gratuitous ARP stop as soon as the VIP is released: the next ones
// would send the clients back to a node that no longer holds it.
func TestAnnounceStopsWhenReleased(t *testing.T) {
	m, _ := New("10.77.2.10/24", "lznone", slog.New(slog.NewTextHandler(io.Discard, nil)))
	sent := make(chan struct{}, 3)
	send := func() error { sent <- struct{}{}; return nil }
	m.up = true
	if m.announce(send, 0); len(sent) != 3 {
		t.Fatalf("%d announces while the VIP is held", len(sent))
	}
	for range 3 {
		<-sent
	}
	done := make(chan struct{})
	go func() {
		m.announce(send, 100*time.Millisecond)
		close(done)
	}()
	<-sent
	if err := m.Down(); err != nil { // no such interface: only the state changes
		t.Fatal(err)
	}
	<-done
	if len(sent) != 0 {
		t.Fatal("announced after Down")
	}
}

// Nobody calls Ensure any more (crashed or frozen process): the kernel removes
// the VIP by itself. As long as it is called, the VIP stays.
func TestExpiresWithoutEnsure(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lzvip6"}, PeerName: "lzvip7"}
	if err := netlink.LinkAdd(l); err != nil {
		t.Skip(err)
	}
	defer netlink.LinkDel(l)
	netlink.LinkSetUp(l)
	link, _ := netlink.LinkByName("lzvip6")
	m, _ := New("10.77.3.10/24", "lzvip6", slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Life = func() time.Duration { return time.Second } // raised to minLife
	has := func() bool { cur, _ := m.existing(link); return cur != nil }
	if err := m.Up(); err != nil || !has() {
		t.Fatalf("up: %v", err)
	}
	for end := time.Now().Add(minLife + 1500*time.Millisecond); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if err := m.Ensure(); err != nil {
			t.Fatal(err)
		}
		if !has() {
			t.Fatal("VIP lost although renewed")
		}
	}
	end := time.Now().Add(minLife + 3*time.Second)
	for has() {
		if time.Now().After(end) {
			t.Fatal("VIP still there without its process")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The process was only frozen, and is still primary: put back.
	if err := m.Ensure(); err != nil || !has() {
		t.Fatalf("not put back: %v", err)
	}
	if err := m.Down(); err != nil || has() {
		t.Fatalf("down: %v", err)
	}
}
