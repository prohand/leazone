package dhcpconf

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// The same address, client, name or network asked twice at the same time: one
// request wins, the other gets a conflict it can read.
func TestSameThingTwiceTogether(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	scope := func(name, net string) func() error {
		return func() error {
			_, err := s.CreateScope(ctx, ScopeInput{Name: name, Network: net + ".0/24", RangeStart: net + ".10", RangeEnd: net + ".20", DDNSDomain: "lan"})
			return err
		}
	}
	lan, err := s.CreateScope(ctx, ScopeInput{Name: "LAN", Network: "10.1.0.0/16", RangeStart: "10.1.0.10", RangeEnd: "10.1.0.20", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	reserve := func(mac, ip string) func() error {
		return func() error {
			_, err := s.CreateReservation(ctx, ReservationInput{ScopeID: lan.ID, MAC: mac, IP: ip})
			return err
		}
	}
	// Two reservations moved to the same address.
	var ids []string
	for i := range 2 {
		r, err := s.CreateReservation(ctx, ReservationInput{ScopeID: lan.ID, MAC: fmt.Sprintf("02:00:00:00:09:%02x", i), IP: fmt.Sprintf("10.1.9.%d", i+1)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	move := func(i int, ip string) func() error {
		return func() error {
			_, err := s.UpdateReservation(ctx, ids[i], ReservationInput{ScopeID: lan.ID, MAC: fmt.Sprintf("02:00:00:00:09:%02x", i), IP: ip})
			return err
		}
	}
	for i := range 20 {
		n, mac := fmt.Sprintf("10.2.%d", i), fmt.Sprintf("02:00:00:00:%%02x:%02x", i)
		for what, calls := range map[string][2]func() error{
			"network":      {scope("a"+n, n), scope("b"+n, n)},
			"scope name":   {scope("n"+n, fmt.Sprintf("10.3.%d", i)), scope("n"+n, fmt.Sprintf("10.4.%d", i))},
			"client":       {reserve(fmt.Sprintf(mac, 1), fmt.Sprintf("10.1.1.%d", i+1)), reserve(fmt.Sprintf(mac, 1), fmt.Sprintf("10.1.2.%d", i+1))},
			"address":      {reserve(fmt.Sprintf(mac, 2), fmt.Sprintf("10.1.3.%d", i+1)), reserve(fmt.Sprintf(mac, 3), fmt.Sprintf("10.1.3.%d", i+1))},
			"moved to one": {move(0, fmt.Sprintf("10.1.4.%d", i+1)), move(1, fmt.Sprintf("10.1.4.%d", i+1))},
		} {
			var errs [2]error
			var wg sync.WaitGroup
			for k, f := range calls {
				wg.Go(func() { errs[k] = f() })
			}
			wg.Wait()
			var c ErrConflict
			if (errs[0] == nil) == (errs[1] == nil) || !errors.As(errors.Join(errs[0], errs[1]), &c) {
				t.Fatalf("round %d, same %s: %v / %v", i, what, errs[0], errs[1])
			}
		}
	}
}

// Two scopes whose names differ only by capitals: each line of a file goes to
// the one it names.
func TestImportScopeNameCase(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for i, name := range []string{"Invités", "invités"} {
		n := fmt.Sprintf("10.%d.0", i+3)
		if _, err := s.CreateScope(ctx, ScopeInput{Name: name, Network: n + ".0/24", RangeStart: n + ".10", RangeEnd: n + ".20", DDNSDomain: "lan"}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.ImportReservations(ctx, "scope;mac;ip\ninvités;02:00:00:00:00:01;10.4.0.5\nInvités;02:00:00:00:00:02;10.3.0.5\nINVITÉS;02:00:00:00:00:03;10.3.0.6\n", "", false, nil)
	if err != nil || !res.Applied {
		t.Fatalf("%+v %v", res, err)
	}
}
