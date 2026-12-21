package dhcp6

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// CheckScopes verifies, in the transaction of an undo (package history),
// that scopes put back as they were still fit the rest of the
// configuration: the rules of SaveScope and SaveReservation that do not
// depend on the row alone. Scopes that do not exist are ignored.
func CheckScopes(ctx context.Context, tx *sql.Tx, ids map[string]bool) error {
	if len(ids) == 0 {
		return nil
	}
	all, err := listScopes(ctx, tx)
	if err != nil {
		return err
	}
	for _, sc := range all {
		if !ids[sc.ID] {
			continue
		}
		p := sc.Prefix()
		for _, o := range all {
			if o.ID != sc.ID && o.Prefix().Overlaps(p) {
				return dhcpconf.ErrConflict{Msg: fmt.Sprintf("le réseau %s chevaucherait l'étendue « %s » (%s)", sc.Network, o.Name, o.Network)}
			}
		}
		list, err := listReservations(ctx, tx, sc.ID)
		if err != nil {
			return err
		}
		owner := map[string]string{} // DUID or MAC -> address
		for _, r := range list {
			if a, _ := netip.ParseAddr(r.IP); !p.Contains(a) || a == p.Addr() {
				return dhcpconf.ErrConflict{Msg: fmt.Sprintf("la réservation %s (%s) serait hors du réseau de l'étendue « %s »", r.IP, r.label(), sc.Name)}
			}
			for _, k := range []string{"duid " + r.DUID, "mac " + r.MAC} {
				if k == "duid " || k == "mac " {
					continue
				}
				if o, ok := owner[k]; ok {
					return dhcpconf.ErrConflict{Msg: fmt.Sprintf("le même appareil aurait deux réservations dans l'étendue « %s » (%s et %s)", sc.Name, o, r.IP)}
				}
				owner[k] = r.IP
			}
		}
	}
	return nil
}
