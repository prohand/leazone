package dhcpsrv

import (
	"context"
	"testing"
	"time"
)

// A lease still bound here but past its end, expired by the peer: its DNS
// records are removed once (not by ApplyRemote and Sweep both, nor by none).
func TestApplyRemoteExpiredEndsUnsweptLease(t *testing.T) {
	e, h, now := newEngine(t)
	e.NodeID = "a"
	ctx := context.Background()
	ip, _ := dora(t, e, mac(1), 10)
	*now = now.Add(3601 * time.Second)
	l := *leaseOf(e, ip)
	l.State, l.DNSName, l.Owner, l.HLC = StateExpired, "", "b", l.HLC+1
	e.ApplyRemote(ctx, []Lease{l})
	e.Sweep(ctx)
	if h.ended != 1 {
		t.Fatalf("ended hooks = %d", h.ended)
	}
	// Same client, still bound but past its end on the peer: Sweep ends it, once.
	ip2, _ := dora(t, e, mac(2), 10)
	*now = now.Add(3601 * time.Second)
	l = *leaseOf(e, ip2)
	l.Owner, l.HLC = "b", l.HLC+1
	e.ApplyRemote(ctx, []Lease{l})
	e.Sweep(ctx)
	if h.ended != 2 {
		t.Fatalf("ended hooks = %d", h.ended)
	}
}
