package repl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/store"
)

// historyRule tells how the rows of a table are kept in the history of the
// user actions (package history).
type historyRule struct {
	// derived columns are not part of a change: never compared, and never put
	// back on a row that exists. A change of these alone is not recorded.
	derived []string
	// loose columns are recorded and put back, but may have changed since
	// without preventing an undo.
	loose []string
}

// historyTables are the only tables of the history. This is an allow list:
// accounts, second factors, tokens, keys, certificates and the cluster
// history must never be captured, nor put back by an undo (it would give
// back an access that was removed).
var historyTables = map[string]historyRule{
	// The serial only goes forward, and the DNSSEC state goes with the keys,
	// which are not in the history. Who may copy a zone is an access rule.
	"zones":              {derived: []string{"serial", "dnssec_enabled", "dnssec_algorithm", "nsec_mode", "transfer"}},
	"secondary_zones":    {},
	"dns_views":          {},
	"records":            {},
	"forwarders":         {loose: []string{"position"}}, // renumbered with its neighbours
	"interface_settings": {},
	"vlans":              {},
	"dhcp_scopes":        {},
	"dhcp_reservations":  {},
	"dhcp6_scopes":       {},
	"dhcp6_reservations": {},
	"devices":            {},
	"block_lists":        {},
	"block_rules":        {},
	"block_policies":     {},
	"settings":           {},
}

// HistorySettings are the only settings rows of the history: no secret, no
// access rule. "general" (sealed backup password, trusted proxies),
// "security", "sso", "notify", "backup_destinations", "tls.acme" and
// "cluster" are left out on purpose.
var HistorySettings = []string{"dns", "dhcpv6", "blocking", "blocking_services", "modules", "logs"}

// AccessSettings are the settings rows that decide who may log in, and where
// the backups go: "general" holds the public address (passkeys), the trusted
// proxies and the backup password. An old copy of them (backup of this
// installation, change lost by a former primary) never replaces the current
// ones.
var AccessSettings = []string{"sso", "security", "general", "backup_destinations"}

// InHistoryScope reports whether a row may be in the history.
func InHistoryScope(tbl, pk string) bool {
	if _, ok := historyTables[tbl]; !ok {
		return false
	}
	return tbl != "settings" || slices.Contains(HistorySettings, pk)
}

func (t *table) derived(col string) bool {
	return col == "updated_at" || slices.Contains(historyTables[t.name].derived, col)
}

// historySQL is the trigger statement that records the row before and after
// a change, when it belongs to a user action (repl_state.op). It runs after
// the journal entry of the same change.
func (t *table) historySQL(old, new bool) string {
	if _, ok := historyTables[t.name]; !ok {
		return ""
	}
	p, before, after, cond := "NEW", "NULL", "NULL", ""
	if old {
		before = t.rowJSON("OLD")
	}
	if new {
		after = t.rowJSON("NEW")
	} else {
		p = "OLD"
	}
	if old && new {
		var diff []string
		for _, c := range t.cols {
			if !t.derived(c.name) {
				diff = append(diff, fmt.Sprintf("NEW.%s IS NOT OLD.%s", c.name, c.name))
			}
		}
		cond = " AND (" + strings.Join(diff, " OR ") + ")"
	}
	if t.name == "settings" {
		cond += fmt.Sprintf(" AND %s.%s IN ('%s')", p, t.pk, strings.Join(HistorySettings, "', '"))
	}
	return fmt.Sprintf(`INSERT INTO history_pending(op, epoch, pos, ts, tbl, pk, old, new)
		SELECT op, epoch, (SELECT MAX(seq) FROM changelog), %s, '%s', %s.%s, %s, %s FROM repl_state WHERE id = 1 AND op <> ''%s;`,
		nowMs, t.name, p, t.pk, before, after, cond)
}

// acceptHistory returns the test of the history entries sent by the peer. The
// primary refuses the entries that are not part of its own history: changes
// lost by a former primary, or made on a node before it joined.
func (s *Store) acceptHistory(ctx context.Context, tx *sql.Tx) (func(row map[string]any) bool, error) {
	var primary bool
	if err := tx.QueryRowContext(ctx, `SELECT record = 1 FROM repl_state WHERE id = 1`).Scan(&primary); err != nil {
		return nil, err
	}
	if !primary {
		return func(map[string]any) bool { return true }, nil
	}
	l, err := s.Lineage(ctx, tx)
	if err != nil {
		return nil, err
	}
	return func(row map[string]any) bool {
		epoch, _ := intOf(row["epoch"])
		pos, _ := intOf(row["pos"])
		node, _ := row["node_id"].(string)
		return l.Has(uint64(epoch), uint64(pos), node)
	}, nil
}

// Lineage tells which changes belong to the history of the configuration.
type Lineage []proto.EpochStart

// Lineage reads the epochs with q (the database or a transaction).
func (s *Store) Lineage(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (Lineage, error) {
	rows, err := q.QueryContext(ctx, `SELECT epoch, start_seq, node_id FROM epochs ORDER BY epoch`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var l Lineage
	for rows.Next() {
		var e proto.EpochStart
		if err := rows.Scan(&e.Epoch, &e.StartSeq, &e.NodeID); err != nil {
			return nil, err
		}
		l = append(l, e)
	}
	return l, rows.Err()
}

// Has reports whether the change (epoch, seq) made on node is in l. Epoch 0
// is the time before the cluster: the changes of the node that started it.
func (l Lineage) Has(epoch, seq uint64, node string) bool {
	if len(l) == 0 {
		return epoch == 0
	}
	opener := l[0].NodeID
	for _, e := range l {
		if e.Epoch == epoch {
			opener = e.NodeID
		}
	}
	return opener == node && InHistory(l, math.MaxUint64, seq, epoch)
}

// Row is a row of a config table, as in the journal.
type Row map[string]any

// DecodeRow parses the JSON of a row (nil for "" or null).
func DecodeRow(raw json.RawMessage) (Row, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	return decodeRow(string(raw))
}

// UndoTx is the transaction of an undo: it writes rows of the history as a
// local change (journaled, and recorded as the user action of ctx).
type UndoTx struct {
	*sql.Tx
	s    *Store
	done map[string]map[string]bool // rows already put back, by table
}

// Undo runs fn in one transaction, rolled back unless commit is set (dry
// run) or when fn fails. Foreign keys are checked at the end, as for a
// restore: rows without parent that are not configuration (leases, records
// of the DHCP) are deleted, a configuration row without parent is an error.
func (s *Store) Undo(ctx context.Context, commit bool, fn func(*UndoTx) error) error {
	err := s.withConnTx(ctx, true, false, func(tx *sql.Tx) error {
		if err := store.TagOp(ctx, tx, true); err != nil {
			return err
		}
		if err := fn(&UndoTx{Tx: tx, s: s, done: map[string]map[string]bool{}}); err != nil {
			return err
		}
		if err := s.cleanOrphans(ctx, tx); err != nil {
			return err
		}
		if !commit {
			return errRollback
		}
		return store.TagOp(ctx, tx, false)
	})
	if errors.Is(err, errRollback) {
		return nil
	}
	return err
}

func (u *UndoTx) table(tbl, pk string) (*table, error) {
	t := u.s.byName[tbl]
	if t == nil || !InHistoryScope(tbl, pk) {
		return nil, fmt.Errorf("history: %s %s is not in the scope", tbl, pk)
	}
	return t, nil
}

// Order is the rank of a table, parents first.
func (u *UndoTx) Order(tbl string) int {
	return slices.IndexFunc(u.s.config, func(t *table) bool { return t.name == tbl })
}

// Current reads a row (nil when it does not exist).
func (u *UndoTx) Current(ctx context.Context, tbl, pk string) (Row, error) {
	t, err := u.table(tbl, pk)
	if err != nil {
		return nil, err
	}
	q := fmt.Sprintf(`SELECT %s FROM %s AS NEW WHERE %s = ?`, t.rowJSON("NEW"), t.name, t.pk)
	if t.filter != "" {
		q += " AND " + t.filter
	}
	var raw string
	err = u.QueryRowContext(ctx, q, pk).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeRow(raw)
}

// SameRow compares two versions of a row of the history: the derived
// columns are ignored, and the loose ones too unless strict. A column one
// of them does not have (added or dropped by an update) is ignored.
func SameRow(tbl string, a, b Row, strict bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	t := &table{name: tbl}
	for c, v := range a {
		w, ok := b[c]
		if !ok || t.derived(c) || (!strict && slices.Contains(historyTables[tbl].loose, c)) {
			continue
		}
		if !reflect.DeepEqual(v, w) {
			return false
		}
	}
	return true
}

// Holder returns the key of another row that holds a UNIQUE value of row,
// among those that ignore does not accept ("" = none).
func (u *UndoTx) Holder(ctx context.Context, tbl, pk string, row Row, ignore func(pk string) bool) (string, error) {
	t, err := u.table(tbl, pk)
	if err != nil {
		return "", err
	}
	for _, cols := range t.uniques {
		var conds []string
		var args []any
		for _, c := range cols {
			v, err := t.colArg(c, row[c])
			if err != nil {
				return "", err
			}
			conds, args = append(conds, c+" = ?"), append(args, v)
		}
		rows, err := u.QueryContext(ctx, fmt.Sprintf(`SELECT CAST(%s AS TEXT) FROM %s WHERE %s AND %s <> ?`, t.pk, t.name,
			strings.Join(conds, " AND "), t.pk), append(args, pk)...)
		if err != nil {
			return "", err
		}
		var found []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return "", err
			}
			found = append(found, k)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", err
		}
		for _, k := range found {
			if !ignore(k) {
				return k, nil
			}
		}
	}
	return "", nil
}

// Delete removes a row.
func (u *UndoTx) Delete(ctx context.Context, tbl, pk string) error {
	t, err := u.table(tbl, pk)
	if err != nil {
		return err
	}
	_, err = u.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), pk)
	return err
}

// StartPut begins a series of Put.
func (u *UndoTx) StartPut() { u.done = map[string]map[string]bool{} }

// Put writes a row back. On a row that exists the derived columns keep
// their value; extra gives them for a row created again. UNIQUE values that
// move between the rows of one series are freed first, as in a restore.
func (u *UndoTx) Put(ctx context.Context, tbl, pk string, row Row, exists bool, extra Row) error {
	t, err := u.table(tbl, pk)
	if err != nil {
		return err
	}
	if fmt.Sprint(row[t.pk]) != pk {
		return fmt.Errorf("history: %s %s: the row has another key", tbl, pk)
	}
	r := Row{}
	for c, v := range row {
		if !exists || !t.derived(c) {
			r[c] = v
		}
	}
	for c, v := range extra {
		if t.has(c) {
			r[c] = v
		}
	}
	done := u.done[tbl]
	if done == nil {
		done = map[string]bool{}
		u.done[tbl] = done
	}
	if err := u.s.freeUnique(ctx, u.Tx, t, r, done); err != nil {
		return err
	}
	done[pk] = true
	// The upsert starts as an insert: it needs the columns left out too.
	if exists {
		if cur, err := u.Current(ctx, tbl, pk); err != nil {
			return err
		} else if cur != nil {
			for c, v := range cur {
				if _, ok := r[c]; !ok {
					r[c] = v
				}
			}
		}
	}
	return u.s.upsert(ctx, u.Tx, t, r)
}
