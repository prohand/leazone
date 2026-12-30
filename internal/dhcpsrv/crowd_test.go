package dhcpsrv

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// One machine that writes many MAC addresses takes half of the range at most;
// the others, and a reserved client behind it, are still served.
func TestOneMachineLeavesHalf(t *testing.T) {
	const machine = "02:00:00:00:ff:66"
	e, _, _ := newEngine(t)
	id := firstScope(e, "eth0.10")
	setConfig(e, scopesOf(e), &dhcpconf.Reservation{ID: "r1", ScopeID: id, MAC: mac(900).String(), IP: "10.0.10.200"})
	ctx := context.Background()
	take := func(i int, frame string) *Reply {
		off := e.Handle(ctx, from(frame, discover(mac(i)), netip.Addr{}))
		if off == nil {
			return nil
		}
		ip, _ := netip.AddrFromSlice(off.Msg.YourIPAddr.To4())
		return e.Handle(ctx, from(frame, request(mac(i), ip, addr("10.0.10.2")), netip.Addr{}))
	}
	n := 0
	for i := 100; i < 140; i++ {
		if isAck(take(i, machine)) {
			n++
		}
	}
	if n != 25 { // 50 addresses
		t.Fatalf("%d addresses for one machine", n)
	}
	// Without DISCOVER either.
	if isAck(e.Handle(ctx, from(machine, request(mac(300), addr("10.0.10.149"), netip.Addr{}), netip.Addr{}))) {
		t.Fatal("limit avoided by a direct request")
	}
	if !isAck(take(100, machine)) {
		t.Fatal("a client that has its address is not served")
	}
	if !isAck(take(900, machine)) {
		t.Fatal("reserved client refused")
	}
	for i := 200; i < 225; i++ {
		if !isAck(take(i, mac(i).String())) {
			t.Fatalf("device %d refused", i)
		}
	}
}

func TestLogsBounded(t *testing.T) {
	e, _, _ := newEngine(t)
	var b bytes.Buffer
	e.logs = NewLogLimit(slog.New(slog.NewTextHandler(&b, nil)))
	for i := range 500 {
		r := e.Handle(context.Background(), from(mac(i).String(), request(mac(i), addr("172.16.0.1"), netip.Addr{}), netip.Addr{}))
		if r == nil || r.Msg.MessageType() != dhcpv4.MessageTypeNak {
			t.Fatalf("reply: %v", r)
		}
	}
	if n := strings.Count(b.String(), "\n"); n == 0 || n > logBurst+1 {
		t.Fatalf("%d lines", n)
	}
}
