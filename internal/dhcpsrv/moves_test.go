package dhcpsrv

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// oneName registers one name, for the first lease that wants it, as the DNS
// registration does.
type oneName struct {
	e     *Engine
	mu    sync.Mutex
	owner *Lease
}

func (h *oneName) Bound(_ context.Context, _ *dhcpconf.Scope, l Lease) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.owner; o != nil && (o.ScopeID != l.ScopeID || o.Key() != l.Key()) {
		h.e.NameFollows(o.ScopeID, o.Key(), l.ScopeID, l.Key())
		return ""
	}
	h.owner = &l
	return "pc.lan."
}

func (h *oneName) Ended(_ context.Context, _ *dhcpconf.Scope, l Lease) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.owner; o != nil && o.IP == l.IP {
		h.owner = nil
	}
}

func (h *oneName) at() string {
	for busy := true; busy; time.Sleep(time.Millisecond) {
		h.e.moves.mu.Lock()
		busy = len(h.e.moves.busy) > 0
		h.e.moves.mu.Unlock()
	}
	h.e.WaitHooks(context.Background()) // the name taken away
	h.e.WaitHooks(context.Background()) // and registered again
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.owner.IP.String()
}

// newMoves: a device with a lease on VLAN 10, which holds its name.
func newMoves(t *testing.T, mods ...dhcpv4.Modifier) (*Engine, *oneName, *answering, netip.Addr) {
	t.Helper()
	e, _, _ := newEngine(t)
	h := &oneName{e: e}
	link := &answering{m: map[string][]string{}}
	link.set(addr("10.0.10.1"), "02:00:00:00:00:fe") // the gateways
	link.set(addr("10.0.20.1"), "02:00:00:00:00:fe")
	link.set(addr("10.0.40.1"), "02:00:00:00:00:fe")
	e.Hooks, e.Who, e.Pinger, e.moves.wait = h, link.who, link, time.Millisecond
	e.CanAsk = func(int, netip.Addr) bool { return true }
	ip, _ := dora(t, e, mac(1), 10, mods...)
	if h.at() != ip.String() {
		t.Fatalf("name at %s", h.at())
	}
	return e, h, link, ip
}

// The name of a device follows it to another network once its old address no
// longer answers. Its old lease is left alone.
func TestNameFollowsDevice(t *testing.T) {
	e, h, _, old := newMoves(t)
	ip, _ := dora(t, e, mac(1), 20)
	if got := h.at(); got != ip.String() {
		t.Fatalf("name at %s, device at %s", got, ip)
	}
	if l := leaseOf(e, ip); l.DNSName != "pc.lan." {
		t.Fatalf("new lease %+v", l)
	}
	if l := leaseOf(e, old); l.State != StateBound || l.DNSName != "" {
		t.Fatalf("old lease %+v", l)
	}
	// Back: the renewal of the old lease takes the name again.
	if r := e.Handle(context.Background(), Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
		t.Fatal(r)
	}
	if got := h.at(); got != old.String() {
		t.Fatalf("back: name at %s", got)
	}
}

// The name stays when the device may still be at its old address: anyone can
// write its MAC address on another network.
func TestNameNotTakenFromDeviceInUse(t *testing.T) {
	cid := dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionClientIdentifier, []byte{1, 2, 3}))
	for what, change := range map[string]func(e *Engine, link *answering, old netip.Addr){
		"answers":            func(_ *Engine, link *answering, old netip.Addr) { link.set(old, mac(1).String()) },
		"another answers":    func(_ *Engine, link *answering, old netip.Addr) { link.set(old, mac(9).String()) },
		"cannot ask":         func(e *Engine, _ *answering, _ netip.Addr) { e.CanAsk = func(int, netip.Addr) bool { return false } },
		"no way to ask":      func(e *Engine, _ *answering, _ netip.Addr) { e.Who = nil },
		"network cut":        func(_ *Engine, link *answering, _ netip.Addr) { link.set(addr("10.0.10.1")) },
		"interface gone":     func(e *Engine, _ *answering, _ netip.Addr) { delete(e.ifaces, 10) },
		"too many checks":    func(e *Engine, _ *answering, _ netip.Addr) { e.moves.busy = tooManyMoves() },
		"answers once later": func(e *Engine, _ *answering, _ netip.Addr) { e.Who = lateAnswer() },
	} {
		e, h, link, old := newMoves(t)
		change(e, link, old)
		ip, _ := dora(t, e, mac(1), 20)
		if !ip.IsValid() {
			t.Fatalf("%s: no lease", what)
		}
		if what == "too many checks" {
			if len(e.moves.busy) != maxMoves {
				t.Fatalf("%s: %d", what, len(e.moves.busy))
			}
			e.moves.busy = nil
		}
		if got := h.at(); got != old.String() {
			t.Errorf("%s: name moved to %s", what, got)
		}
	}
	// Another client identifier, or another MAC address: another device.
	e, h, _, old := newMoves(t)
	dora(t, e, mac(1), 20, cid)
	dora(t, e, mac(2), 30)
	if got := h.at(); got != old.String() {
		t.Errorf("another device: name moved to %s", got)
	}
}

func tooManyMoves() map[outKey]bool {
	m := map[outKey]bool{}
	for i := range maxMoves {
		m[outKey{ip: netip.AddrFrom4([4]byte{10, 0, 99, byte(i)})}] = true
	}
	return m
}

// lateAnswer: a phone that sleeps answers the last question only.
func lateAnswer() func(context.Context, int, netip.Addr) []string {
	var mu sync.Mutex
	n := 0
	return func(_ context.Context, _ int, ip netip.Addr) []string {
		mu.Lock()
		defer mu.Unlock()
		if ip == addr("10.0.10.1") {
			return []string{"02:00:00:00:00:fe"}
		}
		if n++; n == checkTimes {
			return []string{mac(1).String()}
		}
		return nil
	}
}

// The device renews its old lease while it is checked: it is there.
func TestNameKeptWhenRenewedMeanwhile(t *testing.T) {
	e, h, link, old := newMoves(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.Who = func(ctx context.Context, i int, ip netip.Addr) []string {
		if ip == old {
			once.Do(func() { close(asked); <-answer })
		}
		return link.who(ctx, i, ip)
	}
	dora(t, e, mac(1), 20)
	<-asked
	if r := e.Handle(context.Background(), Packet{Msg: renew(mac(1), old), IfIndex: 10, Src: old}); !isAck(r) {
		t.Fatal(r)
	}
	close(answer)
	if got := h.at(); got != old.String() {
		t.Fatalf("name moved to %s", got)
	}
}

// Behind a relay, the old address is pinged, and the relay must answer too.
func TestNameFollowsRelayedDevice(t *testing.T) {
	for _, up := range []bool{true, false} {
		e, h, link, _ := newMoves(t)
		h.owner = nil
		e.Release(context.Background(), firstScope(e, "eth0.10"), addr("10.0.10.100"))
		old, _ := dora(t, e, mac(1), 1, gi40)
		if got := h.at(); got != old.String() || !strings.HasPrefix(got, "10.0.40.") {
			t.Fatalf("relayed lease: name at %s", got)
		}
		if !up {
			link.set(addr("10.0.40.1"))
		}
		ip, _ := dora(t, e, mac(1), 20)
		want := old
		if up {
			want = ip
		}
		if got := h.at(); got != want.String() {
			t.Fatalf("relay answers %v: name at %s, want %s", up, got, want)
		}
	}
}
