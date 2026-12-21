package dnsconf

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/store"
)

// A name is either a zone of this server or a copy of another one's, and
// the DHCP never creates a zone over a copy.
func TestSecondaryZoneNames(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	if _, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	from := []string{"192.0.2.1"}
	if _, err := s.CreateSecondaryZone(ctx, SecondaryInput{Name: "Maison.LAN.", Primaries: from}); err == nil {
		t.Error("copy of a zone of this server accepted")
	}
	z, err := s.CreateSecondaryZone(ctx, SecondaryInput{Name: "192.168.0.0/16", Primaries: from})
	if err != nil || z.Name != "168.192.in-addr.arpa" || !slices.Equal(z.Primaries, []string{"192.0.2.1:53"}) {
		t.Fatalf("%+v %v", z, err)
	}
	if _, err := s.CreateSecondaryZone(ctx, SecondaryInput{Name: "168.192.in-addr.arpa", Primaries: from}); err == nil {
		t.Error("same copy accepted twice")
	}
	if _, err := s.CreateZone(ctx, ZoneInput{Name: "192.168.0.0/16"}); err == nil {
		t.Error("zone created over a copy")
	}
	if got, err := s.EnsureReverseZones(ctx, netip.MustParsePrefix("192.168.20.0/24")); err != nil || len(got) != 0 {
		t.Errorf("reverse zone under a copy: %v %v", got, err)
	}
	for _, p := range [][]string{nil, {"pas une ip"}, {"0.0.0.0"}, {"224.0.0.1"}, {"192.0.2.1:0"}, {"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6"}} {
		if _, err := s.CreateSecondaryZone(ctx, SecondaryInput{Name: "x.lan", Primaries: p}); err == nil {
			t.Errorf("primaries %v accepted", p)
		}
	}
}

// The copied content goes away with its zone.
func TestSecondaryCopyDropped(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateSecondaryZone(ctx, SecondaryInput{Name: "copie.lan", Primaries: []string{"192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCopy(ctx, z.ID, ZoneCopy{Serial: 7, CheckedAt: time.Now(), TransferredAt: time.Now()}, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if c, data, err := s.LoadCopy(ctx, z.ID); err != nil || c.Serial != 7 || string(data) != "x" {
		t.Fatalf("%+v %q %v", c, data, err)
	}
	if err := s.DeleteSecondaryZone(ctx, z.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DropOrphanCopies(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadCopy(ctx, z.ID); err != store.ErrNotFound {
		t.Errorf("copy still there: %v", err)
	}
}

func TestZoneTransferRules(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if z.Transfer.Enabled() {
		t.Fatal("a new zone can be copied")
	}
	for _, in := range []Transfer{{Networks: []string{"0.0.0.0/0"}}, {Networks: []string{"::/0"}}, {Networks: []string{"nope"}}, {Keys: []string{"inconnue"}}, {Notify: []string{"ns.autre.lan"}}} {
		if _, err := s.SetZoneTransfer(ctx, z.ID, in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
	got, err := s.SetZoneTransfer(ctx, z.ID, Transfer{Networks: []string{"10.0.0.7/24"}, Notify: []string{"10.0.0.2"}})
	if err != nil || !slices.Equal(got.Transfer.Networks, []string{"10.0.0.0/24"}) || !slices.Equal(got.Transfer.Notify, []string{"10.0.0.2:53"}) {
		t.Fatalf("%+v %v", got, err)
	}
	if ok, err := s.BumpSerial(ctx, z.ID, got.Serial); err != nil || !ok {
		t.Fatalf("serial not raised: %v %v", ok, err)
	}
	// Another change came first: nothing to do.
	if ok, err := s.BumpSerial(ctx, z.ID, got.Serial); err != nil || ok {
		t.Errorf("serial raised twice: %v %v", ok, err)
	}
}
