package app

import (
	"log/slog"
	"net/netip"
	"testing"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/netif"
	"github.com/prohand/leazone/internal/store"
)

func TestRouteInterface(t *testing.T) {
	ifs, err := netif.List()
	if err != nil {
		t.Skip(err)
	}
	if n := routeInterface(ifs, netip.MustParseAddr("127.0.0.1")); n != "lo" {
		t.Fatalf("got %q", n)
	}
	if n := routeInterface(nil, netip.MustParseAddr("127.0.0.1")); n != "" {
		t.Fatalf("got %q", n)
	}
}

func TestLocalDomain(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	conf := dnsconf.New(db)
	if _, err := conf.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.example"}); err != nil {
		t.Fatal(err)
	}
	for domain, server := range map[string]string{"corp.example": "192.168.1.5", "public.example": "9.9.9.9"} {
		if _, err := conf.CreateForwarder(ctx, dnsconf.ForwarderInput{Domain: domain, Protocol: "udp", Address: server, Port: 53}); err != nil {
			t.Fatal(err)
		}
	}
	for host, want := range map[string]bool{"nas.maison.example": true, "maison.example": true, "x.corp.example": true,
		"x.public.example": false, "xmaison.example": false, "example": false} {
		if got := localDomain(ctx, conf, host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
}
