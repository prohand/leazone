package cluster

import (
	"context"
	"net/netip"
	"testing"

	"github.com/prohand/leazone/internal/config"
)

type pingSet map[string]bool

func (p pingSet) InUse(_ context.Context, ip netip.Addr) bool { return p[ip.String()] }

// A ping witness with several addresses: the node is connected while at
// least one of them answers.
func TestPingWitnessSeveralAddresses(t *testing.T) {
	if got := WitnessPingAddrs("ping:192.168.1.1,192.168.1.254"); len(got) != 2 {
		t.Fatalf("addresses: %v", got)
	}
	if WitnessPingAddrs("ping:192.168.1.1,nope") != nil || WitnessPingAddrs("https://x") != nil {
		t.Fatal("invalid list accepted")
	}
	n := &Node{d: Deps{Config: &config.Config{Witness: "ping:192.168.1.1,192.168.1.254"}}}
	for _, c := range []struct {
		up   pingSet
		want bool
	}{
		{pingSet{"192.168.1.1": true, "192.168.1.254": true}, true},
		{pingSet{"192.168.1.254": true}, true}, // gateway down: still connected
		{pingSet{}, false},                     // nothing answers: isolated
	} {
		n.d.Pinger = c.up
		if got := n.pingWitness(context.Background()); got != c.want {
			t.Errorf("%v: got %v, want %v", c.up, got, c.want)
		}
	}
}
