package dhcp6

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// Same as IPv4: the same thing asked twice at the same time.
func TestSameThingTwiceTogether(t *testing.T) {
	v := newEnv(t, ScopeInput{})
	scope := func(name, n string) func() error {
		return func() error {
			_, err := v.conf.SaveScope(ctx, "", ScopeInput{Name: name, Network: n + "/64", RangeStart: n + "1000", RangeEnd: n + "1010", Domain: "lan"})
			return err
		}
	}
	reserve := func(mac, ip string) func() error {
		return func() error {
			_, err := v.conf.SaveReservation(ctx, "", ReservationInput{ScopeID: v.sc.ID, MAC: mac, IP: ip})
			return err
		}
	}
	for i := 1; i <= 20; i++ {
		n, mac := fmt.Sprintf("fd01:%x::", i), fmt.Sprintf("02:00:00:00:%%02x:%02x", i)
		for what, calls := range map[string][2]func() error{
			"network":    {scope("a"+n, n), scope("b"+n, n)},
			"scope name": {scope("n"+n, fmt.Sprintf("fd02:%x::", i)), scope("n"+n, fmt.Sprintf("fd03:%x::", i))},
			"client":     {reserve(fmt.Sprintf(mac, 1), fmt.Sprintf("fd00:20::1:%x", i)), reserve(fmt.Sprintf(mac, 1), fmt.Sprintf("fd00:20::2:%x", i))},
			"address":    {reserve(fmt.Sprintf(mac, 2), fmt.Sprintf("fd00:20::3:%x", i)), reserve(fmt.Sprintf(mac, 3), fmt.Sprintf("fd00:20::3:%x", i))},
		} {
			var errs [2]error
			var wg sync.WaitGroup
			for k, f := range calls {
				wg.Go(func() { errs[k] = f() })
			}
			wg.Wait()
			var c dhcpconf.ErrConflict
			if (errs[0] == nil) == (errs[1] == nil) || !errors.As(errors.Join(errs[0], errs[1]), &c) {
				t.Fatalf("round %d, same %s: %v / %v", i, what, errs[0], errs[1])
			}
		}
	}
}
