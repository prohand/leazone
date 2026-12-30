package ddns

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

// node is what a node does with its leases and its DNS records.
type node struct {
	t   *testing.T
	db  *store.DB
	u   *Updater
	sc4 *dhcpconf.Scope
	sc6 *dhcp6.Scope
	e4  *dhcpsrv.Engine
	e6  *dhcp6.Engine
	r   *Restorer
	hlc int64
}

// newNode: an IPv4 and an IPv6 scope registering in "lan".
func newNode(t *testing.T) *node {
	t.Helper()
	ctx := context.Background()
	u, sc4, _, db := setupDB(t)
	u.DHCP6 = &dhcp6.ConfStore{DB: db}
	on := true
	sc6, err := u.DHCP6.SaveScope(ctx, "", dhcp6.ScopeInput{Name: "s6", Enabled: &on, Network: "fd00:10::/64",
		RangeStart: "fd00:10::1000", RangeEnd: "fd00:10::1fff", DDNSEnabled: &on, DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	n := &node{t: t, db: db, u: u, sc4: sc4, sc6: sc6}
	n.reverseZones()
	if n.e4, err = dhcpsrv.NewEngine(ctx, db, u.Log); err != nil {
		t.Fatal(err)
	}
	if n.e6, err = dhcp6.NewEngine(ctx, db, u.Log); err != nil {
		t.Fatal(err)
	}
	u.Active, u.Shares = EngineHolders(n.e4, n.e6)
	n.e4.Hooks, n.e6.Hooks = u, V6{u}
	n.r = &Restorer{Updater: u, V4: n.e4, V6: n.e6}
	n.conf()
	return n
}

func (n *node) reverseZones() {
	n.t.Helper()
	for _, p := range []netip.Prefix{n.sc4.Prefix(), n.sc6.Prefix()} {
		if _, err := n.u.DNS.EnsureReverseZones(context.Background(), p); err != nil {
			n.t.Fatal(err)
		}
	}
}

// conf loads the DHCP configuration again.
func (n *node) conf() {
	n.t.Helper()
	ctx := context.Background()
	res4, err := n.u.DHCP.Reservations(ctx, "")
	if err != nil {
		n.t.Fatal(err)
	}
	res6, err := n.u.DHCP6.Reservations(ctx, "")
	if err != nil {
		n.t.Fatal(err)
	}
	n.e4.SetConfig([]*dhcpconf.Scope{n.sc4}, res4)
	n.e6.SetConfig(ctx, []*dhcp6.Scope{n.sc6}, res6)
	n.wait()
}

// wait returns once the DNS registrations are done.
func (n *node) wait() {
	n.e4.WaitHooks(context.Background())
	n.e6.WaitHooks(context.Background())
}

// check runs a check as a reload of the DNS does, until it is over.
func (n *node) check() {
	n.r.Check()
	for busy := true; busy; time.Sleep(time.Millisecond) {
		n.r.mu.Lock()
		busy = n.r.running
		n.r.mu.Unlock()
	}
}

func (n *node) bind4(ip, mac, host string) {
	n.hlc++
	l := lease(ip, mac, host)
	l.ScopeID, l.Owner, l.HLC, l.Ends = n.sc4.ID, "n2", n.hlc, time.Now().Add(time.Hour)
	n.e4.ApplyRemote(context.Background(), []dhcpsrv.Lease{l})
}

func (n *node) bind6(ip, duid, mac, host string) {
	n.hlc++
	n.e6.ApplyRemote(context.Background(), []dhcp6.Lease{{ScopeID: n.sc6.ID, IP: netip.MustParseAddr(ip), DUID: duid, IAID: "00:00:00:01",
		MAC: mac, Hostname: host, State: dhcp6.StateBound, Ends: time.Now().Add(time.Hour), Owner: "n2", HLC: n.hlc}})
}

// records counts the DHCP records of a zone, by type.
func (n *node) records(zone string) string {
	n.t.Helper()
	count := map[string]int{}
	z, err := n.u.DNS.ZoneByName(context.Background(), zone)
	if err != nil {
		return err.Error()
	}
	recs, err := n.u.DNS.Records(context.Background(), z.ID)
	if err != nil {
		n.t.Fatal(err)
	}
	for _, r := range recs {
		if r.Source == "dhcp" {
			count[r.Type]++
		}
	}
	return fmt.Sprint(count)
}

func (n *node) deleteZone(name string) {
	n.t.Helper()
	z, err := n.u.DNS.ZoneByName(context.Background(), name)
	if err != nil {
		n.t.Fatal(err)
	}
	if err := n.u.DNS.DeleteZone(context.Background(), z.ID); err != nil {
		n.t.Fatal(err)
	}
}

const (
	rev4 = "10.0.10.in-addr.arpa"
	rev6 = "0.0.0.0.0.0.0.0.0.1.0.0.0.0.d.f.ip6.arpa"
)

// The records of the leases go with their zone; they come back with it, from
// the leases themselves: the clients only renew, and say nothing new.
func TestNamesBackWithTheirZone(t *testing.T) {
	ctx := context.Background()
	n := newNode(t)
	const count = 40
	for i := range count {
		n.bind4(fmt.Sprintf("10.0.10.%d", 100+i), fmt.Sprintf("02:00:00:00:00:%02x", i), fmt.Sprintf("pc%d", i))
	}
	n.bind6("fd00:10::1001", "00:04:01", "02:00:00:00:00:01", "pc1") // the same device as pc1
	n.bind6("fd00:10::1002", "00:04:02", "02:00:00:00:01:02", "tv")
	all := map[string]string{"lan": "map[A:40 AAAA:2]", rev4: "map[PTR:40]", rev6: "map[PTR:2]"}
	same := func(what string) {
		t.Helper()
		for z, want := range all {
			if got := n.records(z); got != want {
				t.Fatalf("%s: %s has %s, want %s", what, z, got, want)
			}
		}
	}
	same("bound")
	reloads := n.u.Reload.(*countReload)
	before := reloads.n.Load()
	n.check()
	if got := reloads.n.Load(); got != before {
		t.Fatalf("nothing lost: %d reloads", got-before)
	}

	n.deleteZone("lan")
	n.check()
	n.deleteZone(rev4)
	n.deleteZone(rev6)
	n.check()
	// Another device with the name of a device of the zone.
	n.bind4("10.0.10.10", "02:00:00:00:09:09", "tv")
	if _, err := n.u.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: "lan"}); err != nil {
		t.Fatal(err)
	}
	n.check()
	if got := n.records("lan"); got != all["lan"] {
		t.Fatalf("zone created again: %s", got)
	}
	n.reverseZones()
	n.check()
	same("reverse zones created again")

	// A zone closer to the addresses hides the one that had the PTR records.
	n.deleteZone(rev4)
	if _, err := n.u.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: "0.10.in-addr.arpa"}); err != nil {
		t.Fatal(err)
	}
	n.check()
	if got := n.records("0.10.in-addr.arpa"); got != all[rev4] {
		t.Fatalf("wider zone: %s", got)
	}
	if _, err := n.u.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: rev4}); err != nil {
		t.Fatal(err)
	}
	n.check()
	same("closer zone")
	if got := n.records("0.10.in-addr.arpa"); got != "map[]" {
		t.Fatalf("left in the wider zone: %s", got)
	}
}

// Reloads that come during a check do not add up, and none is forgotten.
func TestChecksMerged(t *testing.T) {
	n := newNode(t)
	n.bind4("10.0.10.100", "02:00:00:00:00:01", "pc")
	n.deleteZone("lan")
	if _, err := n.u.DNS.EnsureZone(context.Background(), "lan"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { n.r.Check() })
	}
	wg.Wait()
	n.check()
	if got := n.records("lan"); got != "map[A:1]" {
		t.Fatalf("records %s", got)
	}
	if got := n.u.Reload.(*countReload).n.Load(); got != 2 { // bound, then registered again
		t.Fatalf("%d reloads", got)
	}
}

// A client whose name went to a reservation has it again once no reservation
// has this name.
func TestNameBackFromReservation(t *testing.T) {
	ctx := context.Background()
	n := newNode(t)
	n.bind4("10.0.10.100", "02:00:00:00:00:01", "nas")
	n.bind6("fd00:10::1001", "00:04:01", "02:00:00:00:00:02", "tv")
	r4, err := n.u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: n.sc4.ID, MAC: "02:00:00:00:00:08", IP: "10.0.10.8", Hostname: "nas"})
	if err != nil {
		t.Fatal(err)
	}
	r6, err := n.u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: n.sc6.ID, DUID: "00:04:08", IP: "fd00:10::8", Hostname: "tv"})
	if err != nil {
		t.Fatal(err)
	}
	n.conf()
	n.bind4("10.0.10.8", "02:00:00:00:00:08", "x")
	n.bind6("fd00:10::8", "00:04:08", "02:00:00:00:00:09", "y")
	n.check()
	names := func() string {
		out := map[string]string{}
		for _, l := range n.e4.Leases() {
			out[l.IP.String()] = l.DNSName
		}
		for _, l := range n.e6.Leases() {
			out[l.IP.String()] = l.DNSName
		}
		return fmt.Sprint(out)
	}
	if got := names(); got != "map[10.0.10.100: 10.0.10.8:nas.lan. fd00:10::1001: fd00:10::8:tv.lan.]" {
		t.Fatalf("names of the reservations: %s", got)
	}
	if err := n.u.DHCP.DeleteReservation(ctx, r4.ID); err != nil {
		t.Fatal(err)
	}
	if err := n.u.DHCP6.DeleteReservation(ctx, r6.ID); err != nil {
		t.Fatal(err)
	}
	n.conf()
	n.conf()
	if got := names(); got != "map[10.0.10.100:nas.lan. 10.0.10.8:x.lan. fd00:10::1001:tv.lan. fd00:10::8:y.lan.]" {
		t.Fatalf("reservations deleted: %s", got)
	}
}

// Two reservations with one name (the wired and the Wi-Fi card of a laptop):
// the last one bound has it. The checks must not give it back and forth, each
// time with a reload that asks for another check.
func TestSharedReservedNameStays(t *testing.T) {
	ctx := context.Background()
	n := newNode(t)
	for i, mac := range []string{"02:00:00:00:00:01", "02:00:00:00:00:02"} {
		if _, err := n.u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: n.sc4.ID, MAC: mac,
			IP: fmt.Sprintf("10.0.10.%d", 11+i), Hostname: "pc"}); err != nil {
			t.Fatal(err)
		}
		if _, err := n.u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: n.sc6.ID, DUID: fmt.Sprintf("00:04:0%d", i+1),
			IP: fmt.Sprintf("fd00:10::1%d", i+1), Hostname: "box"}); err != nil {
			t.Fatal(err)
		}
	}
	n.conf()
	n.bind4("10.0.10.11", "02:00:00:00:00:01", "")
	n.bind4("10.0.10.12", "02:00:00:00:00:02", "")
	n.bind6("fd00:10::11", "00:04:01", "02:00:00:00:00:03", "")
	n.bind6("fd00:10::12", "00:04:02", "02:00:00:00:00:04", "")
	n.wait()
	reloads := n.u.Reload.(*countReload)
	before := reloads.n.Load()
	for range 5 {
		n.check()
	}
	if got := reloads.n.Load() - before; got != 0 {
		t.Fatalf("%d reloads", got)
	}
	// The holder leaves: the name goes to the other one.
	n.e4.Release(ctx, n.sc4.ID, netip.MustParseAddr("10.0.10.12"))
	n.check()
	recs, err := n.u.DNS.AllDHCPNames(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for owner, r := range recs {
		if r.Name == "pc" && r.IP == "10.0.10.11" {
			return
		}
		t.Log(owner, r)
	}
	t.Fatal("name not given to the other reservation")
}

// Leases taken while their zone was not there have no name. They get one with
// the zone, after the leases that had theirs before.
func TestNamesGivenWithNewZone(t *testing.T) {
	ctx := context.Background()
	n := newNode(t)
	n.bind4("10.0.10.140", "02:00:00:00:00:01", "tv")
	n.check()
	n.deleteZone("lan")
	n.check()
	n.bind4("10.0.10.100", "02:00:00:00:00:02", "tv") // before the other one in every order
	n.bind4("10.0.10.101", "02:00:00:00:00:03", "pc")
	n.bind6("fd00:10::1001", "00:04:03", "02:00:00:00:00:04", "nas")
	n.check()
	if _, err := n.u.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: "lan"}); err != nil {
		t.Fatal(err)
	}
	n.check()
	if got := n.records("lan"); got != "map[A:2 AAAA:1]" {
		t.Fatalf("records %s", got)
	}
	if got := n.at("tv"); got != "10.0.10.140" {
		t.Fatalf("tv taken by %s", got)
	}
	reloads := n.u.Reload.(*countReload)
	before := reloads.n.Load()
	n.check()
	if got := reloads.n.Load(); got != before {
		t.Fatalf("nothing new: %d reloads", got-before)
	}
}

// at returns the address of a name of "lan", "" if there is none. IPv4 first.
func (n *node) at(name string) string {
	n.t.Helper()
	recs, err := n.u.DNS.AllDHCPNames(context.Background())
	if err != nil {
		n.t.Fatal(err)
	}
	out := ""
	for _, r := range recs {
		if r.Name == name && (out == "" || netip.MustParseAddr(r.IP).Is4()) {
			out = r.IP
		}
	}
	return out
}

// The reservation that had a name goes away. Among the devices that want the
// name, both nodes choose the same one.
func TestFreedNameSameDevice(t *testing.T) {
	ctx := context.Background()
	n := newNode(t)
	r4, err := n.u.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: n.sc4.ID, MAC: "02:00:00:00:00:99", IP: "10.0.10.50", Hostname: "pc"})
	if err != nil {
		t.Fatal(err)
	}
	r6, err := n.u.DHCP6.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: n.sc6.ID, DUID: "00:04:99", IP: "fd00:10::50", Hostname: "box"})
	if err != nil {
		t.Fatal(err)
	}
	n.conf()
	for i := 11; i >= 0; i-- {
		n.bind4(fmt.Sprintf("10.0.10.%d", 110+i), fmt.Sprintf("02:00:00:00:00:%02x", i), "pc")
		n.bind6(fmt.Sprintf("fd00:10::11%02x", i), fmt.Sprintf("00:04:%02x", i), fmt.Sprintf("02:00:00:00:01:%02x", i), "box")
	}
	if err := n.u.DHCP.DeleteReservation(ctx, r4.ID); err != nil {
		t.Fatal(err)
	}
	if err := n.u.DHCP6.DeleteReservation(ctx, r6.ID); err != nil {
		t.Fatal(err)
	}
	n.conf()
	if x, y := n.at("pc"), n.at("box"); x != "10.0.10.110" || y != "fd00:10::1100" {
		t.Fatalf("pc at %s, box at %s", x, y)
	}
}

// haNodes is two nodes; exchange sends the changes both ways, as the cluster
// does, until there are none.
func haNodes(t *testing.T) (nodes [2]*node, exchange func()) {
	t.Helper()
	for i := range nodes {
		n := newNode(t)
		n.e4.NodeID, n.e6.NodeID = fmt.Sprint("n", i+1), fmt.Sprint("n", i+1)
		n.u.Settle = EngineSettle(n.e4, n.e6)
		nodes[i] = n
	}
	named := func(name string) *bool { b := name != ""; return &b }
	return nodes, func() {
		t.Helper()
		ctx := context.Background()
		for range 20 {
			some := false
			for i, n := range nodes {
				n.wait()
				n.wait() // what the first ones asked for
				to := nodes[1-i]
				l4, l6 := n.e4.TakeOutbox(), n.e6.TakeOutbox()
				for i := range l4 {
					l4[i].Named, l4[i].DNSName, l4[i].ScopeID = named(l4[i].DNSName), "", to.sc4.ID
				}
				for i := range l6 {
					l6[i].Named, l6[i].DNSName, l6[i].ScopeID = named(l6[i].DNSName), "", to.sc6.ID
				}
				some = some || len(l4)+len(l6) > 0
				to.e4.ApplyRemote(ctx, l4)
				to.e6.ApplyRemote(ctx, l6)
			}
			if !some {
				return
			}
		}
		t.Fatal("the nodes send changes for ever")
	}
}

// give is a new lease given by this node.
func (n *node) give(ip, id, host string) {
	n.t.Helper()
	ctx, a, now := context.Background(), netip.MustParseAddr(ip), time.Now()
	n.hlc++
	if a.Is4() {
		n.e4.ApplyRemote(ctx, []dhcpsrv.Lease{{ScopeID: n.sc4.ID, IP: a, MAC: "02:00:00:00:00:" + id, Hostname: host,
			State: dhcpsrv.StateBound, Starts: now, Ends: now.Add(time.Hour), Owner: n.e4.NodeID, HLC: n.hlc}})
		for _, l := range n.e4.Leases() {
			if l.IP == a {
				n.e4.Requeue([]dhcpsrv.Lease{l})
			}
		}
		return
	}
	n.e6.ApplyRemote(ctx, []dhcp6.Lease{{ScopeID: n.sc6.ID, IP: a, DUID: "00:04:" + id, IAID: "00:00:00:01",
		MAC: "02:00:00:00:01:" + id, Hostname: host, State: dhcp6.StateBound, Starts: now, Ends: now.Add(time.Hour), Owner: n.e6.NodeID, HLC: n.hlc}})
	for _, l := range n.e6.Leases() {
		if l.IP == a {
			n.e6.Requeue([]dhcp6.Lease{l})
		}
	}
}

// Cut from each other, each node gave one name to another device. Back
// together, they answer the same for it: IPv4 first, then either one.
func TestContestedNameAfterCut(t *testing.T) {
	for _, c := range []struct{ what, one, two, want string }{
		{"IPv4", "10.0.10.120", "10.0.10.110", ""},
		{"IPv6", "fd00:10::1120", "fd00:10::1110", ""},
		{"IPv4 on n1", "10.0.10.120", "fd00:10::1110", "10.0.10.120"},
		{"IPv4 on n2", "fd00:10::1120", "10.0.10.110", "10.0.10.110"},
	} {
		n, exchange := haNodes(t)
		n[0].give(c.one, "01", "pc")
		n[1].give(c.two, "02", "pc")
		if x, y := n[0].at("pc"), n[1].at("pc"); x != c.one || y != c.two {
			t.Fatalf("%s: before, %s and %s", c.what, x, y)
		}
		exchange()
		x, y := n[0].at("pc"), n[1].at("pc")
		if x == "" || x != y || c.want != "" && x != c.want {
			t.Fatalf("%s: pc at %s on n1, %s on n2", c.what, x, y)
		}
		for i := range n {
			if got := n[i].records("lan"); got != "map[A:1]" && got != "map[AAAA:1]" {
				t.Fatalf("%s: n%d has %s", c.what, i+1, got)
			}
		}
		// A newcomer does not take it, on either node, whatever its address.
		for i := range n {
			n[i].hlc += 10
			n[i].give("10.0.10.10"+fmt.Sprint(i), "0"+fmt.Sprint(5+i), "pc")
			exchange()
		}
		if a, b := n[0].at("pc"), n[1].at("pc"); netip.MustParseAddr(x).Is4() && (a != x || b != x) || a != b {
			t.Fatalf("%s: pc was at %s, now %s on n1 and %s on n2", c.what, x, a, b)
		}
	}
}

// A node that was off reads the leases of the other one in any order: the name
// stays with the device that had it first.
func TestNameKeptAfterFullExchange(t *testing.T) {
	n, exchange := haNodes(t)
	n[0].give("10.0.10.120", "02", "pc")
	n[0].give("10.0.10.110", "01", "pc")
	list := n[0].e4.TakeOutbox()
	slices.SortFunc(list, func(a, b dhcpsrv.Lease) int { return a.IP.Compare(b.IP) })
	for _, l := range list {
		yes := l.DNSName != ""
		l.ScopeID, l.DNSName, l.Named = n[1].sc4.ID, "", &yes
		n[1].e4.ApplyRemote(context.Background(), []dhcpsrv.Lease{l})
	}
	// Said by n2 before it knew the device of n1.
	yes := true
	list[0].ScopeID, list[0].DNSName, list[0].Named = n[0].sc4.ID, "", &yes
	n[0].e4.ApplyRemote(context.Background(), list[:1])
	exchange()
	if x, y := n[0].at("pc"), n[1].at("pc"); x != "10.0.10.120" || y != x {
		t.Fatalf("pc at %s on n1, %s on n2", x, y)
	}
}
