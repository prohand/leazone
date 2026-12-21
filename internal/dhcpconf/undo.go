package dhcpconf

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
)

// CheckScopes verifies, in the transaction of an undo (package history),
// that scopes put back as they were still fit the rest of the
// configuration: the rules of CreateScope and CreateReservation that do not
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
		if err := overlaps(all, *sc, sc.ID); err != nil {
			return err
		}
		list, err := listReservations(ctx, tx, sc.ID)
		if err != nil {
			return err
		}
		idx := newResIndex(nil)
		for _, r := range list {
			a, _ := netip.ParseAddr(r.IP)
			if msg := reservationIPError(sc, a); msg != "" {
				return ErrConflict{Msg: fmt.Sprintf("la réservation %s (%s) ne serait plus valide dans l'étendue « %s » : %s", r.IP, r.label(), sc.Name, msg)}
			}
			o := idx.mac[r.MAC]
			if o == nil {
				o = idx.cid[r.ClientID]
			}
			if o != nil {
				return ErrConflict{Msg: fmt.Sprintf("le même client aurait deux réservations dans l'étendue « %s » (%s et %s)", sc.Name, o.IP, r.IP)}
			}
			idx.add(r)
		}
	}
	return nil
}
