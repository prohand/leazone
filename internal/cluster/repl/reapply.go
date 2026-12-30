package repl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// A lost change holds a whole row as a former primary wrote it: like a backup
// (see backup.Restore), re-applying it must not give back an access removed
// since on the primary.

// ErrAccessChange refuses a lost change that would give an access.
var ErrAccessChange = errors.New("ce changement donne ou modifie un accès (jeton d'API, second facteur, liaison SSO, clé TSIG ou réglage d'accès) : " +
	"il n'est pas réappliqué, car cet accès a pu être retiré depuis. Refaites-le à la main s'il est toujours voulu, puis ignorez ce conflit")

// GivesAccess tells whether a lost change is never re-applied: nothing in it
// says whether what it gives was taken away since (tokens revoked and factors
// removed by a reset, for example).
func GivesAccess(c proto.Change) bool {
	switch c.Table {
	case "webauthn_credentials", "totp", "recovery_codes":
		return true // a deletion too: it may leave the account without a factor
	case "sso_links", "tsig_keys":
		return c.Op != "delete"
	case "sso_refusals":
		return c.Op == "delete" // the identity could get an account again
	case "api_tokens":
		row, err := decodeRow(c.Row)
		return c.Op != "delete" && (err != nil || row["revoked_at"] == nil)
	case "settings":
		return slices.Contains(AccessSettings, c.PK)
	}
	return false
}

// applyLost applies one lost change inside tx, on the primary:
//   - an account keeps its current password when it is more recent, stays
//     disabled when it is, and keeps the lower role; deleted since, it comes
//     back disabled. Its sessions end when it changes;
//   - of an API token, only the revocation is applied;
//   - a refused SSO identity stays refused;
//   - a zone keeps its current transfer rule; deleted since, it has none. Its
//     serial goes on from the higher of the two, and it stays signed when it is;
//   - a certificate in service replaces the one of the primary.
func (s *Store) applyLost(ctx context.Context, tx *sql.Tx, c proto.Change) error {
	t := s.byName[c.Table]
	if t == nil {
		return fmt.Errorf("table inconnue %s", c.Table)
	}
	if GivesAccess(c) {
		return ErrAccessChange
	}
	if c.Op == "delete" {
		_, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), c.PK)
		return err
	}
	row, err := decodeRow(c.Row)
	if err != nil {
		return err
	}
	switch t.name {
	case "users":
		if err := keepAccount(ctx, tx, row); err != nil {
			return err
		}
	case "api_tokens":
		at, _ := intOf(row["revoked_at"])
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, at, row["id"])
		return err
	case "sso_refusals":
		// Both nodes may have refused the identity, each with its own row: the
		// one of the primary does.
		n := 0
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_refusals WHERE issuer = ? AND subject = ? AND id <> ?`,
			row["issuer"], row["subject"], row["id"]).Scan(&n); err != nil || n > 0 {
			return err
		}
	case "zones":
		if err := keepZone(ctx, tx, row); err != nil {
			return err
		}
	case "certificates":
		if at, _ := intOf(row["active"]); at != 0 {
			// The change that put the other one out of service is another one,
			// maybe not re-applied: only one is served.
			if _, err := tx.ExecContext(ctx, `UPDATE certificates SET active = 0 WHERE id <> ? AND active <> 0`, row["id"]); err != nil {
				return err
			}
		}
	}
	err = s.upsert(ctx, tx, t, row)
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrTaken
	}
	return err
}

// keepZone: every change of a record is saved with the row of its zone, so a
// lost row says nothing of what the primary did with the zone since.
func keepZone(ctx context.Context, tx *sql.Tx, row map[string]any) error {
	var transfer, nsec string
	var serial, algorithm int64
	var signed bool
	// Signed and with its keys: a lost "stop signing" deletes the keys first, and
	// then goes to its end.
	err := tx.QueryRowContext(ctx, `SELECT transfer, serial, dnssec_algorithm, nsec_mode,
		dnssec_enabled AND EXISTS (SELECT 1 FROM dnssec_keys WHERE zone_id = zones.id) FROM zones WHERE id = ?`, row["id"]).
		Scan(&transfer, &serial, &algorithm, &nsec, &signed)
	if errors.Is(err, sql.ErrNoRows) {
		row["transfer"] = ""
		return nil
	}
	if err != nil {
		return err
	}
	row["transfer"] = transfer
	// Servers that copy the zone ignore a serial that goes back.
	if lost, ok := intOf(row["serial"]); !ok || int32(uint32(serial)-uint32(lost)) > 0 {
		row["serial"] = serial
	}
	last, _ := intOf(row["serial"])
	zones := dnsconf.Store{Now: time.Now}
	row["serial"] = int64(zones.NextSerial(uint32(last)))
	if signed {
		// Unsigned while its DS is published, the zone would be refused by the
		// resolvers that validate.
		row["dnssec_enabled"], row["dnssec_algorithm"], row["nsec_mode"] = 1, algorithm, nsec
	}
	return nil
}

// ErrNoParent: what the change belongs to was deleted since.
var ErrNoParent = errors.New("l'élément auquel il appartient (zone, étendue, compte...) n'existe plus : recréez-le, ou ignorez ce conflit")

// ErrTaken: something created since has the same name or the same address.
var ErrTaken = errors.New("un autre élément a déjà ce nom ou cette valeur : changez-le ou supprimez-le, ou ignorez ce conflit")

// ErrNoCertificate: the change only holds one half of a replacement.
var ErrNoCertificate = errors.New("plus aucun certificat ne serait en service : réappliquez d'abord celui qui le remplace, ou ignorez ce conflit")

// lostError tells which change of several was refused.
type lostError struct {
	c   proto.Change
	err error
}

func (e *lostError) Error() string {
	return fmt.Sprintf("%s %s (%s) : %v", e.c.Table, e.c.PK, e.c.Op, e.err)
}

func (e *lostError) Unwrap() error { return e.err }

// applyLostAll applies lost changes in order. The journal has a record before
// the row of its zone: parents are checked at the end, once a zone deleted
// since is back. The error names the change that failed.
func (s *Store) applyLostAll(ctx context.Context, tx *sql.Tx, changes []proto.Change, applied func(i int, err error) error) error {
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
		return err
	}
	named := func(c proto.Change, err error) error { return &lostError{c, err} }
	var served bool // a certificate is in service
	if err := tx.QueryRowContext(ctx, servedCert).Scan(&served); err != nil {
		return err
	}
	zones := map[string]bool{}  // with a record changed
	vlans := map[string]int64{} // number of those deleted
	for i, c := range changes {
		if c.Table == "records" {
			// Read before: the record may move, or go away.
			if err := zoneOf(ctx, tx, c.PK, zones); err != nil {
				return err
			}
		}
		if c.Table == "vlans" && c.Op == "delete" {
			var n int64
			if err := tx.QueryRowContext(ctx, `SELECT vlan_id FROM vlans WHERE id = ?`, c.PK).Scan(&n); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			vlans[c.PK] = n
		}
		if err := applied(i, s.applyLost(ctx, tx, c)); err != nil {
			return named(c, err)
		}
	}
	// Before the commit: its own error would name nothing.
	orphans := map[string]map[string]bool{}
	for _, c := range changes {
		if c.Op == "delete" || s.byName[c.Table] == nil {
			continue
		}
		if orphans[c.Table] == nil {
			var err error
			if orphans[c.Table], err = s.orphans(ctx, tx, s.byName[c.Table]); err != nil {
				return err
			}
		}
		if orphans[c.Table][c.PK] {
			return named(c, ErrNoParent)
		}
	}
	if i := slices.IndexFunc(changes, func(c proto.Change) bool { return c.Table == "certificates" }); i >= 0 && served {
		if err := tx.QueryRowContext(ctx, servedCert).Scan(&served); err != nil {
			return err
		} else if !served {
			return named(changes[i], ErrNoCertificate)
		}
	}
	return checkLost(ctx, tx, changes, zones, vlans, named)
}

const servedCert = `SELECT EXISTS (SELECT 1 FROM certificates WHERE active <> 0)`

// zoneOf adds the zone of a record to zones, if the record exists.
func zoneOf(ctx context.Context, tx *sql.Tx, id string, zones map[string]bool) error {
	var zone string
	err := tx.QueryRowContext(ctx, `SELECT zone_id FROM records WHERE id = ?`, id).Scan(&zone)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	zones[zone] = true
	return err
}

// checkLost applies the rules of a normal change once every row is there, as an
// undo does (history.undoing.finish): the primary went on without these rows,
// and a row alone does not tell whether it can live with those made since.
func checkLost(ctx context.Context, tx *sql.Tx, changes []proto.Change, zones map[string]bool, vlans map[string]int64, named func(proto.Change, error) error) error {
	for _, c := range changes {
		gone := c.Op == "delete"
		if gone && c.Table != "dns_views" && c.Table != "tsig_keys" && c.Table != "vlans" {
			continue
		}
		var err error
		switch c.Table {
		case "tsig_keys": // only a deletion gets here, see GivesAccess
			err = dnsconf.CheckKeyUnused(ctx, tx, c.PK)
		case "vlans":
			var n int
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dhcp_scopes WHERE vlan_id = ? AND vlan_id NOT IN (SELECT vlan_id FROM vlans)`,
				vlans[c.PK]).Scan(&n); err == nil && gone && n > 0 {
				err = dhcpconf.ErrConflict{Msg: "des étendues utilisent ce VLAN"}
			}
		case "block_rules":
			err = blocking.CheckRule(ctx, tx, c.PK)
		case "records":
			if err = zoneOf(ctx, tx, c.PK, zones); err != nil {
				return err
			}
			// Made again by hand since: the one of the primary does.
			if _, err = tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND EXISTS (SELECT 1 FROM records o WHERE o.id <> records.id
				AND o.source = 'manual' AND o.zone_id = records.zone_id AND o.name = records.name AND o.type = records.type
				AND o.data = records.data AND o.view_id = records.view_id)`, c.PK); err != nil {
				return err
			}
			err = dnsconf.CheckRecord(ctx, tx, c.PK)
		case "dns_views":
			if !gone {
				err = dnsconf.CheckViews(ctx, tx)
				break
			}
			var n int
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE view_id = ?
				AND view_id NOT IN (SELECT id FROM dns_views)`, c.PK).Scan(&n); err == nil && n > 0 {
				err = dnsconf.ErrConflict{Msg: fmt.Sprintf("cette vue est utilisée par %d enregistrement(s) : supprimez-les ou changez-les d'abord", n)}
			}
		case "zones":
			var name string
			if err = tx.QueryRowContext(ctx, `SELECT name FROM zones WHERE id = ?`, c.PK).Scan(&name); err == nil {
				err = dnsconf.CheckZoneName(ctx, tx, name)
			}
		case "secondary_zones":
			var name, key string
			if err = tx.QueryRowContext(ctx, `SELECT name, tsig_key_id FROM secondary_zones WHERE id = ?`, c.PK).Scan(&name, &key); err == nil {
				err = dnsconf.CheckSecondaryZone(ctx, tx, name, key)
			}
		case "dhcp_scopes", "dhcp6_scopes":
			err = checkScope(ctx, tx, c.Table, c.PK)
		case "dhcp_reservations", "dhcp6_reservations":
			var scope string
			if err = tx.QueryRowContext(ctx, `SELECT scope_id FROM `+c.Table+` WHERE id = ?`, c.PK).Scan(&scope); err == nil {
				err = checkScope(ctx, tx, strings.TrimSuffix(c.Table, "_reservations")+"_scopes", scope)
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			continue // deleted by a later change of the list
		}
		if err != nil {
			return named(c, err)
		}
	}
	// The servers that copy a zone only look at its serial.
	st := dnsconf.Store{Now: time.Now}
	for z := range zones {
		if slices.ContainsFunc(changes, func(c proto.Change) bool { return c.Table == "zones" && c.PK == z }) {
			continue // see keepZone
		}
		if err := st.TouchZone(ctx, tx, z); err != nil {
			return err
		}
	}
	return nil
}

func checkScope(ctx context.Context, tx *sql.Tx, table, id string) error {
	if table == "dhcp6_scopes" {
		return dhcp6.CheckScopes(ctx, tx, map[string]bool{id: true})
	}
	return dhcpconf.CheckScopes(ctx, tx, map[string]bool{id: true})
}

// applyOne is applyLostAll for one change: the error does not name it.
func (s *Store) applyOne(ctx context.Context, tx *sql.Tx, c proto.Change) error {
	err := s.applyLostAll(ctx, tx, []proto.Change{c}, func(_ int, err error) error { return err })
	var le *lostError
	if errors.As(err, &le) {
		return le.err
	}
	return err
}

// orphans returns the keys of the rows of t whose parent does not exist.
func (s *Store) orphans(ctx context.Context, tx *sql.Tx, t *table) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT t.%s FROM pragma_foreign_key_check('%s') f JOIN %s t ON t.rowid = f.rowid`, t.pk, t.name, t.name))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var pk string
		if err := rows.Scan(&pk); err != nil {
			return nil, err
		}
		out[pk] = true
	}
	return out, rows.Err()
}

// roleRank orders the roles from the least to the most powerful.
var roleRank = map[string]int{"readonly": 0, "operator": 1, "admin": 2}

func keepAccount(ctx context.Context, tx *sql.Tx, row map[string]any) error {
	var role, hash, gen, kept string
	var disabled bool
	var changed, updated int64
	err := tx.QueryRowContext(ctx, `SELECT role, password_hash, password_changed_at, disabled, updated_at, sessions_gen, sessions_kept FROM users WHERE id = ?`, row["id"]).
		Scan(&role, &hash, &changed, &disabled, &updated, &gen, &kept)
	if errors.Is(err, sql.ErrNoRows) {
		row["disabled"], row["sessions_gen"], row["sessions_kept"] = 1, ids.New(), ""
		return nil
	}
	if err != nil {
		return err
	}
	if at, _ := intOf(row["password_changed_at"]); changed > at {
		row["password_hash"], row["password_changed_at"] = hash, changed
	}
	if disabled {
		row["disabled"] = 1
	}
	if r, ok := roleRank[fmt.Sprint(row["role"])]; !ok || roleRank[role] < r {
		row["role"] = role
	}
	if at, _ := intOf(row["updated_at"]); updated > at {
		row["updated_at"] = updated
	}
	// The sessions go on only when neither side reset the account and the
	// change is not a reset itself: otherwise a new number ends them all.
	lost, numbered := row["sessions_gen"]
	if numbered && lost != gen || row["password_hash"] != hash || row["role"] != role || disabled != (fmt.Sprint(row["disabled"]) != "0") {
		gen, kept = ids.New(), ""
	}
	row["sessions_gen"], row["sessions_kept"] = gen, kept
	return nil
}

// Reapply applies a saved conflict as a normal local change (on the
// primary, so it is journaled and replicated) and marks it done.
func (s *Store) Reapply(ctx context.Context, id string) error {
	var c proto.Change
	err := s.db.QueryRowContext(ctx, `SELECT tbl, pk, op, COALESCE(row, '') FROM conflicts WHERE id = ? AND status = 'pending'`, id).
		Scan(&c.Table, &c.PK, &c.Op, &c.Row)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.applyOne(ctx, tx, c); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE conflicts SET status = 'reapplied' WHERE id = ?`, id)
		return err
	})
}

// ApplyLocal applies a lost change of the other node as a local write
// (journaled on the primary).
func (s *Store) ApplyLocal(ctx context.Context, c proto.Change) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error { return s.applyOne(ctx, tx, c) })
}

// ApplyLocalBatch applies lost changes of the other node in order as local
// writes, in one transaction: all or none. The error names the change that
// failed. Those that give an access are left out: the other node keeps them
// pending, or does not know yet that they are (older version).
func (s *Store) ApplyLocalBatch(ctx context.Context, changes []proto.Change) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.applyLostAll(ctx, tx, changes, func(_ int, err error) error {
			if errors.Is(err, ErrAccessChange) {
				return nil
			}
			return err
		})
	})
}

// Change is the conflict as sent to the primary.
func (c Conflict) Change() proto.Change {
	return proto.Change{Table: c.Table, PK: c.PK, Op: c.Op, Row: c.Row}
}

// Reappliable returns the conflicts of list that ReapplyAll applies; the
// others stay pending (GivesAccess).
func Reappliable(list []Conflict) []Conflict {
	return slices.DeleteFunc(slices.Clone(list), func(c Conflict) bool { return GivesAccess(c.Change()) })
}

// ReapplyAll applies every pending conflict that does not give an access,
// oldest first, as local changes (on the primary) in one transaction, and
// marks them re-applied. All or none: the error names the change that failed.
func (s *Store) ReapplyAll(ctx context.Context) (int, error) {
	list, err := s.PendingConflicts(ctx)
	if err != nil {
		return 0, err
	}
	if list = Reappliable(list); len(list) == 0 {
		return 0, nil
	}
	changes := make([]proto.Change, len(list))
	for i, c := range list {
		changes[i] = c.Change()
	}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.applyLostAll(ctx, tx, changes, func(i int, err error) error {
			if err == nil {
				_, err = tx.ExecContext(ctx, `UPDATE conflicts SET status = 'reapplied' WHERE id = ?`, list[i].ID)
			}
			return err
		})
	})
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// Redacted returns the conflict without the secrets of its row: password and
// token hashes, and the values sealed with the data key.
func (c Conflict) Redacted() Conflict {
	row, err := decodeRow(c.Row)
	if err != nil {
		return c // no row (deletion)
	}
	if v, ok := row["value"].(string); ok && c.Table == "settings" {
		if in, err := decodeRow(v); err == nil {
			redact(in)
			b, _ := json.Marshal(in)
			row["value"] = string(b)
		}
	}
	redact(row)
	b, _ := json.Marshal(row)
	c.Row = string(b)
	return c
}

const redacted = "(masqué)"

func redact(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, in := range x {
			if s, ok := in.(string); ok {
				if n := strings.ToLower(k); s != "" && (strings.HasSuffix(n, "_hash") || strings.HasSuffix(n, "enc") || strings.HasSuffix(n, "sealed")) {
					x[k] = redacted
				}
				continue
			}
			redact(in)
		}
	case []any:
		for _, in := range x {
			redact(in)
		}
	}
}
