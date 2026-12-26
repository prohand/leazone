package repl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/cluster/proto"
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
//   - a zone keeps its current transfer rule; deleted since, it has none.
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
		transfer := ""
		if err := tx.QueryRowContext(ctx, `SELECT transfer FROM zones WHERE id = ?`, row["id"]).Scan(&transfer); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		row["transfer"] = transfer
	}
	return s.upsert(ctx, tx, t, row)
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
		if err := s.applyLost(ctx, tx, c); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE conflicts SET status = 'reapplied' WHERE id = ?`, id)
		return err
	})
}

// ApplyLocal applies a lost change of the other node as a local write
// (journaled on the primary).
func (s *Store) ApplyLocal(ctx context.Context, c proto.Change) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error { return s.applyLost(ctx, tx, c) })
}

// ApplyLocalBatch applies lost changes of the other node in order as local
// writes, in one transaction: all or none. The error names the change that
// failed. Those that give an access are left out: the other node keeps them
// pending, or does not know yet that they are (older version).
func (s *Store) ApplyLocalBatch(ctx context.Context, changes []proto.Change) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, c := range changes {
			if err := s.applyLost(ctx, tx, c); err != nil && !errors.Is(err, ErrAccessChange) {
				return fmt.Errorf("%s %s (%s) : %w", c.Table, c.PK, c.Op, err)
			}
		}
		return nil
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
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, c := range list {
			if err := s.applyLost(ctx, tx, c.Change()); err != nil {
				return fmt.Errorf("%s %s (%s) : %w", c.Table, c.PK, c.Op, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE conflicts SET status = 'reapplied' WHERE id = ?`, c.ID); err != nil {
				return err
			}
		}
		return nil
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
