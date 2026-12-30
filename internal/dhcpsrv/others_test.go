package dhcpsrv

import (
	"context"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func TestOtherServers(t *testing.T) {
	ctx := context.Background()
	e, _, now := newEngine(t)
	ask := func(m *dhcpv4.DHCPv4) { e.Handle(ctx, Packet{Msg: m, IfIndex: 10}) }
	seen := func(synced bool) int { return len(e.OtherServers(synced)) }

	// Our own server, and the cluster's lease of the other node.
	dora(t, e, mac(1), 10)
	ask(request(mac(2), addr("10.0.10.120"), addr("10.0.10.3")))
	peer := Lease{ScopeID: firstScope(e, "eth0.10"), IP: addr("10.0.10.120"), MAC: mac(2).String(), State: StateBound, Starts: *now, Ends: now.Add(time.Hour), Owner: "peer", HLC: 1 << 62}
	e.ApplyRemote(ctx, []Lease{peer})
	*now = now.Add(time.Minute)
	if n := seen(true); n != 0 {
		t.Fatalf("own cluster reported: %d", n)
	}

	// A stranger, once the lease had the time to arrive.
	ask(request(mac(3), addr("10.0.10.7"), addr("10.0.10.1")))
	if n := seen(true); n != 0 {
		t.Fatal("reported at once")
	}
	*now = now.Add(chosenWait)
	l := e.OtherServers(true)
	if len(l) != 1 || l[0].Server != addr("10.0.10.1") || l[0].MAC != mac(3).String() || l[0].Given != addr("10.0.10.7") || l[0].ScopeID != firstScope(e, "eth0.10") {
		t.Fatalf("other server: %+v", l)
	}
	*now = now.Add(otherKept)
	if n := seen(true); n != 0 {
		t.Fatal("reported forever")
	}

	// Without the leases of the other node, nothing is said.
	ask(request(mac(4), addr("10.0.10.7"), addr("10.0.10.1")))
	seen(false)
	*now = now.Add(time.Minute)
	if n := seen(true); n != 0 {
		t.Fatal("reported while the other node was cut off")
	}

	// Bounded.
	for i := range 4 * maxChosen {
		ask(request(mac(100+i), addr("10.0.10.7"), addr("10.0.10.1")))
	}
	if n := len(e.chosen[firstScope(e, "eth0.10")]); n != maxChosen {
		t.Fatalf("%d requests kept", n)
	}
}
