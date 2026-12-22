package dhcp6

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/insomniacslk/dhcp/rfc1035label"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/store"
)

var (
	quiet = slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx   = context.Background()
)

// env is an engine with one scope (fd00:20::/64) on interface 2, and
// interface 3 without any.
type env struct {
	t    *testing.T
	db   *store.DB
	conf *ConfStore
	e    *Engine
	sc   *Scope
	now  time.Time
	hook *hooks
}

type hooks struct{ names map[string]string }

func (h *hooks) Bound(_ context.Context, sc *Scope, l Lease) string {
	if l.Hostname == "" {
		return ""
	}
	h.names[l.IP.String()] = l.Hostname
	return l.Hostname + "." + sc.DDNSDomain + "."
}

func (h *hooks) Ended(_ context.Context, _ *Scope, l Lease) { delete(h.names, l.IP.String()) }

func newEnv(t *testing.T, in ScopeInput) *env {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, t.TempDir(), quiet); err != nil {
		t.Fatal(err)
	}
	v := &env{t: t, db: db, conf: &ConfStore{DB: db}, now: time.Unix(1_800_000_000, 0), hook: &hooks{names: map[string]string{}}}
	if in.Name == "" {
		in.Name = "lan"
	}
	if in.Network == "" {
		in.Network, in.RangeStart, in.RangeEnd = "fd00:20::/64", "fd00:20::1000", "fd00:20::10ff"
	}
	in.Domain = "maison.lan"
	if v.sc, err = v.conf.SaveScope(ctx, "", in); err != nil {
		t.Fatal(err)
	}
	v.start("n1")
	return v
}

func (v *env) start(node string) {
	v.t.Helper()
	e, err := NewEngine(ctx, v.db, quiet)
	if err != nil {
		v.t.Fatal(err)
	}
	e.NodeID, e.Hooks, e.Now = node, v.hook, func() time.Time { return v.now }
	addr := func(s string) []netif.Address { return []netif.Address{{Prefix: netip.MustParsePrefix(s)}} }
	e.SetInterfaces([]netif.Interface{{Name: "eth0.20", Index: 2, Addresses: addr("fd00:20::1/64")},
		{Name: "eth0.30", Index: 3, Addresses: addr("fd00:30::1/64")}})
	v.e = e
	v.reload()
}

func (v *env) reload() {
	v.t.Helper()
	scopes, err := v.conf.Scopes(ctx)
	if err != nil {
		v.t.Fatal(err)
	}
	res, err := v.conf.Reservations(ctx, "")
	if err != nil {
		v.t.Fatal(err)
	}
	v.e.SetConfig(ctx, scopes, res)
}

type cli struct {
	duid dhcpv6.DUID
	iaid [4]byte
	name string
}

func client(n int) cli {
	return cli{duid: &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0, 0x11, 0x22, 0, byte(n >> 8), byte(n)}},
		iaid: [4]byte{1, 2, 3, 4}}
}

func (c cli) msg(mt dhcpv6.MessageType, server dhcpv6.DUID, ip string, mods ...dhcpv6.Modifier) *dhcpv6.Message {
	m, _ := dhcpv6.NewMessage()
	m.MessageType = mt
	m.AddOption(dhcpv6.OptClientID(c.duid))
	if server != nil {
		m.AddOption(dhcpv6.OptServerID(server))
	}
	o := &dhcpv6.OptIANA{IaId: c.iaid}
	if ip != "" {
		o.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: net.ParseIP(ip)})
	}
	m.AddOption(o)
	if c.name != "" {
		m.AddOption(&dhcpv6.OptFQDN{DomainName: &rfc1035label.Labels{Labels: []string{c.name}}})
	}
	for _, f := range mods {
		f(m)
	}
	return m
}

// send handles a message received on interface 2, as read from the wire.
func (v *env) send(m *dhcpv6.Message) *dhcpv6.Message { return v.sendOn(v.e, 2, m) }

func (v *env) sendOn(e *Engine, ifIndex int, m dhcpv6.DHCPv6) *dhcpv6.Message {
	v.t.Helper()
	pkt, err := dhcpv6.FromBytes(m.ToBytes())
	if err != nil {
		v.t.Fatal(err)
	}
	r, ok := NewRequest(pkt, ifIndex, netip.MustParseAddr("fe80::1"))
	if !ok {
		v.t.Fatalf("not a request: %s", m)
	}
	if r.Relay == "" { // the kernel sees the address of the card
		r.MAC = macInDUID(hexColons(r.Msg.GetOneOption(dhcpv6.OptionClientID).ToBytes()))
	}
	return e.Handle(ctx, r, serverID, info).Reply
}

// given returns the address of the first IA, "" and the status if none.
func given(m *dhcpv6.Message) (string, iana.StatusCode) {
	if m == nil {
		return "", 0xffff
	}
	o := m.Options.OneIANA()
	if o == nil {
		if st := m.Options.Status(); st != nil {
			return "", st.StatusCode
		}
		return "", 0xfffe
	}
	if st := o.Options.Status(); st != nil {
		return "", st.StatusCode
	}
	for _, a := range o.Options.Addresses() {
		if a.ValidLifetime > 0 {
			return a.IPv6Addr.String(), 0
		}
	}
	return "", 0
}

func dropped(m *dhcpv6.Message) (out []string) {
	for _, a := range m.Options.OneIANA().Options.Addresses() {
		if a.ValidLifetime == 0 && a.PreferredLifetime == 0 {
			out = append(out, a.IPv6Addr.String())
		}
	}
	return out
}

func (v *env) lease(ip string) *Lease {
	for _, l := range v.e.Leases() {
		if l.IP.String() == ip {
			return &l
		}
	}
	return nil
}

func (v *env) request(c cli) string {
	v.t.Helper()
	ip, st := given(v.send(c.msg(dhcpv6.MessageTypeRequest, serverID, "")))
	if ip == "" {
		v.t.Fatalf("no address: status %d", st)
	}
	return ip
}

func TestLeaseCycle(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	c.name = "Portable"

	adv := v.send(c.msg(dhcpv6.MessageTypeSolicit, nil, ""))
	ip, _ := given(adv)
	if adv.MessageType != dhcpv6.MessageTypeAdvertise || ip == "" {
		t.Fatalf("advertise: %v", adv)
	}
	if len(v.e.Leases()) != 0 {
		t.Fatal("an Advertise must store nothing")
	}
	rep := v.send(c.msg(dhcpv6.MessageTypeRequest, serverID, ip))
	if got, _ := given(rep); rep.MessageType != dhcpv6.MessageTypeReply || got != ip {
		t.Fatalf("reply: %v, want %s", rep, ip)
	}
	o := rep.Options.OneIANA()
	a := o.Options.OneAddress()
	if a.ValidLifetime != DefaultValid*time.Second || a.PreferredLifetime != DefaultPreferred*time.Second ||
		o.T1 != a.PreferredLifetime/2 || o.T2 != a.PreferredLifetime*4/5 {
		t.Fatalf("lifetimes: %v", o)
	}
	if len(rep.Options.DNS()) != 1 || rep.Options.DomainSearchList() == nil || !rep.Options.ServerID().Equal(serverID) {
		t.Fatalf("options: %v", rep)
	}
	l := v.lease(ip)
	if l == nil || l.State != StateBound || l.MAC != "00:11:22:00:00:01" || l.Hostname != "portable" || l.DNSName != "portable.maison.lan." {
		t.Fatalf("lease: %+v", l)
	}
	// The Request again (lost Reply): the same address.
	if got, _ := given(v.send(c.msg(dhcpv6.MessageTypeRequest, serverID, ip))); got != ip || len(v.e.Leases()) != 1 {
		t.Fatalf("retransmission: %s", got)
	}
	// Known after a restart.
	v.start("n1")
	v.now = v.now.Add(6 * time.Hour)
	if got, _ := given(v.send(c.msg(dhcpv6.MessageTypeRenew, serverID, ip))); got != ip {
		t.Fatalf("renew: %s", got)
	}
	if l = v.lease(ip); !l.Ends.Equal(v.now.Add(DefaultValid * time.Second)) {
		t.Fatalf("not extended: %v", l.Ends)
	}
	if u := v.e.Usage()[v.sc.ID]; u.Size != 256 || u.Used != 1 || u.Active != 1 {
		t.Fatalf("usage: %+v", u)
	}
	// Another server's messages are not ours.
	if v.send(c.msg(dhcpv6.MessageTypeRequest, clientID, ip)) != nil || v.send(c.msg(dhcpv6.MessageTypeRenew, nil, ip)) != nil {
		t.Fatal("answered for another server")
	}
	rep = v.send(c.msg(dhcpv6.MessageTypeRelease, serverID, ip))
	if st := rep.Options.Status(); st == nil || st.StatusCode != iana.StatusSuccess {
		t.Fatalf("release: %v", rep)
	}
	if l = v.lease(ip); l.State != StateReleased || len(v.hook.names) != 0 {
		t.Fatalf("after release: %+v %v", l, v.hook.names)
	}
	if _, st := given(v.send(c.msg(dhcpv6.MessageTypeRelease, serverID, ip))); st != iana.StatusNoBinding {
		t.Fatalf("second release: %d", st)
	}
	if _, st := given(v.send(c.msg(dhcpv6.MessageTypeRenew, serverID, ip))); st != iana.StatusNoBinding {
		t.Fatalf("renew after release: %d", st)
	}
	// Expiry.
	ip = v.request(c)
	v.now = v.now.Add(DefaultValid * time.Second)
	v.e.Sweep(ctx)
	if l = v.lease(ip); l.State != StateExpired || len(v.hook.names) != 0 {
		t.Fatalf("after expiry: %+v", l)
	}
}

func TestOtherNetworks(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	var events []dhcpsrv.Event
	v.e.OnEvent = func(ev dhcpsrv.Event) { events = append(events, ev) }
	// No scope on this interface: no answer, said once in the log.
	for range 3 {
		if v.sendOn(v.e, 3, c.msg(dhcpv6.MessageTypeSolicit, nil, "")) != nil {
			t.Fatal("answered on a network without scope")
		}
	}
	if len(events) != 1 || events[0].Kind != "ignored" {
		t.Fatalf("events: %+v", events)
	}
	if _, st := given(v.send(c.msg(dhcpv6.MessageTypeRequest, serverID, "fd00:99::5"))); st != iana.StatusNotOnLink {
		t.Fatalf("status %d", st)
	}
	for ip, want := range map[string]iana.StatusCode{"fd00:99::5": iana.StatusNotOnLink, "fd00:20::1234": iana.StatusSuccess} {
		if st := v.send(c.msg(dhcpv6.MessageTypeConfirm, nil, ip)).Options.Status(); st.StatusCode != want {
			t.Fatalf("confirm %s: %v", ip, st)
		}
	}
	if v.send(c.msg(dhcpv6.MessageTypeConfirm, nil, "")) != nil {
		t.Fatal("confirm without address answered")
	}
	// Only a prefix asked: left to another server.
	m := c.msg(dhcpv6.MessageTypeSolicit, nil, "")
	m.Options.Del(dhcpv6.OptionIANA)
	m.AddOption(&dhcpv6.OptIAPD{IaId: [4]byte{1}})
	if v.send(m) != nil {
		t.Fatal("prefix request answered")
	}
	// A disabled scope gives nothing.
	off := false
	if _, err := v.conf.SaveScope(ctx, v.sc.ID, ScopeInput{Name: "lan", Enabled: &off, Network: "fd00:20::/64",
		RangeStart: "fd00:20::1000", RangeEnd: "fd00:20::10ff", Domain: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	if v.e.Enabled() || v.send(c.msg(dhcpv6.MessageTypeSolicit, nil, "")) != nil {
		t.Fatal("disabled scope answered")
	}
}

func TestRapidCommit(t *testing.T) {
	for _, on := range []bool{false, true} {
		v := newEnv(t, ScopeInput{RapidCommit: on})
		m := v.send(client(1).msg(dhcpv6.MessageTypeSolicit, nil, "", dhcpv6.WithRapidCommit))
		if on != (m.MessageType == dhcpv6.MessageTypeReply) || on != (m.GetOneOption(dhcpv6.OptionRapidCommit) != nil) || on != (len(v.e.Leases()) == 1) {
			t.Fatalf("rapid commit %v: %v", on, m)
		}
	}
}

func TestReservations(t *testing.T) {
	v := newEnv(t, ScopeInput{Exclusions: []dhcpconf.Range{{Start: "fd00:20::1000", End: "fd00:20::10fd"}}}) // two addresses left
	duid := hexColons(client(1).duid.ToBytes())
	for _, in := range []ReservationInput{
		{ScopeID: v.sc.ID, IP: "fd00:20::10ff", DUID: duid, Hostname: "nas"}, // inside the range
		{ScopeID: v.sc.ID, IP: "fd00:20::5", MAC: "00-11-22-00-00-02"},       // outside
	} {
		if _, err := v.conf.SaveReservation(ctx, "", in); err != nil {
			t.Fatal(err)
		}
	}
	v.reload()
	if ip := v.request(client(1)); ip != "fd00:20::10ff" {
		t.Fatalf("by DUID: %s", ip)
	}
	if ip := v.request(client(2)); ip != "fd00:20::5" {
		t.Fatalf("by the MAC of the DUID: %s", ip)
	}
	// The only address not reserved, then nothing.
	if ip := v.request(client(3)); ip != "fd00:20::10fe" {
		t.Fatalf("other client: %s", ip)
	}
	if _, st := given(v.send(client(4).msg(dhcpv6.MessageTypeSolicit, nil, "fd00:20::5"))); st != iana.StatusNoAddrsAvail {
		t.Fatalf("status %d", st)
	}
	// By the MAC a relay gives (RFC 6939): the DUID says nothing.
	c := cli{duid: &dhcpv6.DUIDUUID{UUID: [16]byte{9}}}
	relay := func(c cli, mac net.HardwareAddr) *dhcpv6.RelayMessage {
		m, err := dhcpv6.EncapsulateRelay(c.msg(dhcpv6.MessageTypeSolicit, nil, ""), dhcpv6.MessageTypeRelayForward,
			net.ParseIP("fd00:20::1"), net.ParseIP("fe80::9"))
		if err != nil {
			t.Fatal(err)
		}
		m.AddOption(dhcpv6.OptClientLinkLayerAddress(iana.HWTypeEthernet, mac))
		return m
	}
	if ip, _ := given(v.sendOn(v.e, 3, relay(c, net.HardwareAddr{0, 0x11, 0x22, 0, 0, 2}))); ip != "fd00:20::5" {
		t.Fatalf("by the relay's MAC: %s", ip)
	}
	// A second relay on the way, without a network of its own.
	outer, _ := dhcpv6.EncapsulateRelay(relay(c, net.HardwareAddr{0, 0x11, 0x22, 0, 0, 2}), dhcpv6.MessageTypeRelayForward,
		net.IPv6unspecified, net.ParseIP("fd00:20::1"))
	if ip, _ := given(v.sendOn(v.e, 3, outer)); ip != "fd00:20::5" {
		t.Fatalf("two relays: %s", ip)
	}

	// A new reservation moves a client at its next renewal: the old address
	// stops at once.
	if _, err := v.conf.SaveReservation(ctx, "", ReservationInput{ScopeID: v.sc.ID, IP: "fd00:20::7", MAC: "00:11:22:00:00:03"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	rep := v.send(client(3).msg(dhcpv6.MessageTypeRenew, serverID, "fd00:20::10fe"))
	if ip, _ := given(rep); ip != "fd00:20::7" || fmt.Sprint(dropped(rep)) != "[fd00:20::10fe]" || v.lease("fd00:20::10fe").State != StateReleased {
		t.Fatalf("moved to %s, dropped %v", ip, dropped(rep))
	}

	// Conflicts and errors.
	for _, in := range []ReservationInput{
		{ScopeID: v.sc.ID, IP: "fd00:20::7", MAC: "00:11:22:00:00:09"},
		{ScopeID: v.sc.ID, IP: "fd00:20::8", DUID: duid},
		{ScopeID: v.sc.ID, IP: "fd00:21::8", MAC: "00:11:22:00:00:09"},
		{ScopeID: v.sc.ID, IP: "fd00:20::8"},
		{ScopeID: v.sc.ID, IP: "fd00:20::8", DUID: "zz"},
		{ScopeID: "x", IP: "fd00:20::8", MAC: "00:11:22:00:00:09"},
	} {
		if _, err := v.conf.SaveReservation(ctx, "", in); err == nil {
			t.Errorf("accepted: %+v", in)
		}
	}
}

func TestRebindAndConfigChange(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	a, b := client(1), client(2)
	ip := v.request(a)
	if got, _ := given(v.send(a.msg(dhcpv6.MessageTypeRebind, nil, ip))); got != ip {
		t.Fatalf("rebind: %s", got)
	}
	// Someone else's address: to be dropped.
	if rep := v.send(b.msg(dhcpv6.MessageTypeRebind, nil, ip)); fmt.Sprint(dropped(rep)) != "["+ip+"]" {
		t.Fatalf("rebind of a used address: %v", rep)
	}
	// Free address we have never heard of (database lost): taken over.
	if got, _ := given(v.send(b.msg(dhcpv6.MessageTypeRebind, nil, "fd00:20::10aa"))); got != "fd00:20::10aa" {
		t.Fatalf("rebind of a free address: %s", got)
	}
	// Outside the range: another server's.
	if v.send(client(3).msg(dhcpv6.MessageTypeRebind, nil, "fd00:20::ffff")) != nil {
		t.Fatal("rebind of an unknown address answered")
	}
	// Released from the interface: the client must start again.
	if _, err := v.e.Release(ctx, v.sc.ID, netip.MustParseAddr(ip)); err != nil {
		t.Fatal(err)
	}
	if _, st := given(v.send(a.msg(dhcpv6.MessageTypeRenew, serverID, ip))); st != iana.StatusNoBinding {
		t.Fatalf("renew after a release: %d", st)
	}
	if rep := v.send(a.msg(dhcpv6.MessageTypeRebind, nil, ip)); len(dropped(rep)) != 1 {
		t.Fatalf("rebind after a release: %v", rep)
	}
	// The range moves away from a leased address.
	if _, err := v.conf.SaveScope(ctx, v.sc.ID, ScopeInput{Name: "lan", Network: "fd00:20::/64", RangeStart: "fd00:20::2000",
		RangeEnd: "fd00:20::20ff", Domain: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	v.reload()
	rep := v.send(b.msg(dhcpv6.MessageTypeRenew, serverID, "fd00:20::10aa"))
	got, _ := given(rep)
	if x := netip.MustParseAddr(got); x.Less(netip.MustParseAddr("fd00:20::2000")) || len(dropped(rep)) != 1 {
		t.Fatalf("renew out of the range: %v", rep)
	}
	// Scope deleted: its leases and names go.
	b.name = "tele"
	v.request(b)
	if len(v.hook.names) != 1 {
		t.Fatal(v.hook.names)
	}
	if err := v.conf.DeleteScope(ctx, v.sc.ID); err != nil {
		t.Fatal(err)
	}
	v.reload()
	if len(v.e.Leases()) != 0 || len(v.hook.names) != 0 {
		t.Fatalf("left: %v %v", v.e.Leases(), v.hook.names)
	}
}

func TestDecline(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	c := client(1)
	ip := v.request(c)
	// Not by another client.
	v.send(client(2).msg(dhcpv6.MessageTypeDecline, serverID, ip))
	if v.lease(ip).State != StateBound {
		t.Fatal("declined by another client")
	}
	v.send(c.msg(dhcpv6.MessageTypeDecline, serverID, ip))
	if v.lease(ip).State != StateDeclined {
		t.Fatalf("lease: %+v", v.lease(ip))
	}
	if next := v.request(c); next == ip {
		t.Fatal("declined address given again")
	}
}

// Every client gets its own address, until there is none left.
func TestPoolFull(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	seen := map[string]bool{}
	for i := range 256 {
		ip := v.request(client(i))
		if seen[ip] {
			t.Fatalf("%s given twice", ip)
		}
		seen[ip] = true
	}
	if _, st := given(v.send(client(999).msg(dhcpv6.MessageTypeRequest, serverID, "fd00:20::1000"))); st != iana.StatusNoAddrsAvail {
		t.Fatalf("status %d", st)
	}
	// Two interfaces of one device are two clients.
	v = newEnv(t, ScopeInput{})
	m := client(1).msg(dhcpv6.MessageTypeRequest, serverID, "")
	m.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{9}})
	rep := v.send(m)
	ias := rep.Options.IANA()
	if len(ias) != 2 || ias[0].Options.OneAddress().IPv6Addr.Equal(ias[1].Options.OneAddress().IPv6Addr) {
		t.Fatalf("two associations: %v", ias)
	}
}

// Two nodes: each new address comes from the node's own share, whichever
// node answers, and an extension the other node did not get is not granted.
func TestTwoNodes(t *testing.T) {
	a, b := newEnv(t, ScopeInput{}), newEnv(t, ScopeInput{})
	b.sc.ID = a.sc.ID
	if _, err := b.db.Exec(`UPDATE dhcp6_scopes SET id = ?`, a.sc.ID); err != nil {
		t.Fatal(err)
	}
	b.start("n2")
	nodes := []string{"n1", "n2"}
	linked := true
	ship := func(from, to *env) func(context.Context) bool {
		return func(context.Context) bool {
			if !linked {
				return false
			}
			to.e.ApplyRemote(ctx, from.e.TakeOutbox())
			return true
		}
	}
	a.e.Sync, b.e.Sync = ship(a, b), ship(b, a)
	for i, v := range []*env{a, b} {
		v.e.SetPolicy(dhcpsrv.AddressOwner(nodes, nodes[i]), dhcpsrv.Buckets(nodes, nodes[i]))
	}
	seen := map[string]int{}
	answers := map[bool]int{}
	for i := range 60 {
		sol := client(i).msg(dhcpv6.MessageTypeSolicit, nil, "")
		ra, rb := a.send(sol), b.send(sol)
		if (ra == nil) == (rb == nil) {
			t.Fatalf("client %d answered by %v and %v", i, ra, rb)
		}
		answers[ra != nil]++
		// Clients that waited are answered by both.
		sol.AddOption(dhcpv6.OptElapsedTime(6 * time.Second))
		if a.send(sol) == nil || b.send(sol) == nil {
			t.Fatal("a client that waited got no answer")
		}
		linked = i < 40 // cut from the 40th on: still no duplicate
		v := a
		if i%2 == 1 {
			v = b
		}
		ip := v.request(client(i))
		if j, dup := seen[ip]; dup {
			t.Fatalf("%s given to %d and %d", ip, j, i)
		}
		seen[ip] = i
	}
	if answers[true] < 15 || answers[false] < 15 {
		t.Fatalf("shares: %v", answers)
	}
	linked = true
	ship(a, b)(ctx)
	ship(b, a)(ctx)
	if len(a.e.Leases()) != 60 || len(b.e.Leases()) != 60 {
		t.Fatalf("%d and %d leases", len(a.e.Leases()), len(b.e.Leases()))
	}

	// Client 0 has an address of node a. It rebinds with b.
	c := client(0)
	var ip string
	for x, i := range seen {
		if i == 0 {
			ip = x
		}
	}
	first := b.lease(ip).Ends
	a.now, b.now = a.now.Add(time.Hour), b.now.Add(time.Hour)
	rebind := func() *dhcpv6.OptIAAddress {
		m := b.send(c.msg(dhcpv6.MessageTypeRebind, nil, ip, dhcpv6.WithOption(dhcpv6.OptElapsedTime(10*time.Second))))
		return m.Options.OneIANA().Options.OneAddress()
	}
	linked = false
	if got := rebind(); got.ValidLifetime != first.Sub(b.now) || !b.lease(ip).Ends.Equal(first) {
		t.Fatalf("extended without the owner: %v", got)
	}
	linked = true
	if got := rebind(); got.ValidLifetime != DefaultValid*time.Second || !a.lease(ip).Ends.Equal(b.lease(ip).Ends) {
		t.Fatalf("not extended with the owner: %v", got)
	}
	// Alone with the whole range: extended anyway.
	b.e.SetPolicy(func(string, uint32) bool { return true }, func(byte) bool { return true })
	linked = false
	if got := rebind(); got.ValidLifetime != DefaultValid*time.Second {
		t.Fatalf("not extended alone: %v", got)
	}
	// A passive node answers nobody, even a client that waited.
	b.e.SetPolicy(func(string, uint32) bool { return false }, func(byte) bool { return false })
	if b.send(client(99).msg(dhcpv6.MessageTypeSolicit, nil, "", dhcpv6.WithOption(dhcpv6.OptElapsedTime(time.Minute)))) != nil {
		t.Fatal("passive node answered")
	}
}

func TestScopeValidation(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	ok := ScopeInput{Name: "b", Network: "2001:db8:1::/64", RangeStart: "2001:db8:1::10", RangeEnd: "2001:db8:1::20", Domain: "lan"}
	bad := map[string]func(*ScopeInput){
		"network":           func(s *ScopeInput) { s.Network = "2001:db8:1::/56" },
		"network ":          func(s *ScopeInput) { s.Network = "fe80::/64" },
		"network  ":         func(s *ScopeInput) { s.Network = "10.0.0.0/24" },
		"rangeStart":        func(s *ScopeInput) { s.RangeStart = "2001:db8:2::10" },
		"rangeEnd":          func(s *ScopeInput) { s.RangeEnd = "2001:db8:1::1" },
		"rangeEnd ":         func(s *ScopeInput) { s.RangeEnd = "2001:db8:1::1:0010" },
		"validLifetime":     func(s *ScopeInput) { s.Valid = 5 },
		"preferredLifetime": func(s *ScopeInput) { s.Preferred, s.Valid = 4000, 3600 },
		"dnsServers":        func(s *ScopeInput) { s.DNSServers = []string{"1.1.1.1"} },
		"exclusions[0]":     func(s *ScopeInput) { s.Exclusions = []dhcpconf.Range{{Start: "2001:db8:1::1", End: "2001:db8:1::12"}} },
		"ddnsDomain":        func(s *ScopeInput) { s.Domain = "" },
		"name":              func(s *ScopeInput) { s.Name = " " },
	}
	for field, f := range bad {
		in := ok
		f(&in)
		_, err := v.conf.SaveScope(ctx, "", in)
		errs, isV := err.(dhcpconf.Validation)
		for field[len(field)-1] == ' ' {
			field = field[:len(field)-1]
		}
		if !isV || errs[field] == "" {
			t.Errorf("%s: %v", field, err)
		}
	}
	if _, err := v.conf.SaveScope(ctx, "", ScopeInput{Name: "c", Network: "fd00:20::/96", RangeStart: "fd00:20::10", RangeEnd: "fd00:20::20", Domain: "lan"}); err == nil {
		t.Error("overlap accepted")
	}
	if _, err := v.conf.SaveScope(ctx, "", ok); err != nil {
		t.Error(err)
	}
}

// Packets damaged at random never crash the server nor produce an
// unreadable answer.
func TestHostilePackets(t *testing.T) {
	v := newEnv(t, ScopeInput{RapidCommit: true})
	for _, seed := range hostileSeeds() {
		rnd := rand.New(rand.NewSource(1))
		for range 3000 {
			b := append([]byte(nil), seed...)
			for range 1 + rnd.Intn(4) {
				switch rnd.Intn(3) {
				case 0:
					b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
				case 1:
					b = b[:1+rnd.Intn(len(b))]
				case 2:
					i := rnd.Intn(len(b))
					b = append(b[:i], append([]byte{0, byte(rnd.Intn(40)), 0, byte(rnd.Intn(20))}, b[i:]...)...)
				}
			}
			hostile(t, v.e, b)
		}
	}
	v.e.Sweep(ctx)
}

func hostileSeeds() [][]byte {
	c := client(1)
	c.name = "x"
	var out [][]byte
	for _, mt := range []dhcpv6.MessageType{dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew,
		dhcpv6.MessageTypeRebind, dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline} {
		var sid dhcpv6.DUID
		if mt != dhcpv6.MessageTypeSolicit && mt != dhcpv6.MessageTypeRebind && mt != dhcpv6.MessageTypeConfirm {
			sid = serverID
		}
		m := c.msg(mt, sid, "fd00:20::1010", dhcpv6.WithRapidCommit)
		out = append(out, m.ToBytes())
		r, _ := dhcpv6.EncapsulateRelay(m, dhcpv6.MessageTypeRelayForward, net.ParseIP("fd00:20::1"), net.ParseIP("fe80::9"))
		r.AddOption(dhcpv6.OptClientLinkLayerAddress(iana.HWTypeEthernet, net.HardwareAddr{0, 1, 2, 3, 4, 5}))
		out = append(out, r.ToBytes())
	}
	return out
}

func hostile(t testing.TB, e *Engine, b []byte) {
	pkt, err := dhcpv6.FromBytes(b)
	if err != nil {
		return
	}
	r, ok := NewRequest(pkt, 2, netip.MustParseAddr("fe80::1"))
	if !ok {
		return
	}
	rep := e.Handle(ctx, r, serverID, info).Reply
	if rep == nil {
		return
	}
	out, why := wrap(pkt, rep)
	if out == nil {
		t.Fatalf("reply not wrapped: %s", why)
	}
	if _, err := dhcpv6.FromBytes(out.ToBytes()); err != nil {
		t.Fatalf("unreadable reply to %x: %v", b, err)
	}
}

func FuzzHandle(f *testing.F) {
	for _, s := range hostileSeeds() {
		f.Add(s)
	}
	db, err := store.Open(filepath.Join(f.TempDir(), "t.db"))
	if err != nil {
		f.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, f.TempDir(), quiet); err != nil {
		f.Fatal(err)
	}
	conf := &ConfStore{DB: db}
	sc, err := conf.SaveScope(ctx, "", ScopeInput{Name: "lan", Network: "fd00:20::/64", RangeStart: "fd00:20::1000",
		RangeEnd: "fd00:20::10ff", Domain: "lan", RapidCommit: true})
	if err != nil {
		f.Fatal(err)
	}
	e, err := NewEngine(ctx, db, quiet)
	if err != nil {
		f.Fatal(err)
	}
	e.SetConfig(ctx, []*Scope{sc}, nil)
	e.SetInterfaces([]netif.Interface{{Name: "lan", Index: 2, Addresses: []netif.Address{{Prefix: netip.MustParsePrefix("fd00:20::1/64")}}}})
	f.Fuzz(func(t *testing.T, b []byte) { hostile(t, e, b) })
}
