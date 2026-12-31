// Package repl replicates the configuration and the state between nodes.
//
// Config tables are journaled by SQLite triggers into the changelog (one
// entry per row change, numbered by seq and tagged with the primary epoch).
// Followers apply the entries in order, or a full snapshot when they are too
// far behind or have diverged. Triggers are generated at startup from the
// live schema, so new columns are picked up without hand-written SQL.
//
// State tables (sessions, usage counters, audit...) are written on every
// node: their triggers fill state_outbox, shipped to the peer and merged
// with per-table rules.
package repl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// ConfigTables are replicated through the changelog, in dependency order
// (parents before children). The filter limits which rows are config.
var ConfigTables = []struct {
	Name   string
	Filter string // SQL on NEW/OLD, "" = all rows
}{
	{"settings", ""}, {"users", ""}, {"webauthn_credentials", ""}, {"totp", ""}, {"recovery_codes", ""}, {"sso_links", ""}, {"sso_refusals", ""},
	{"api_tokens", ""}, {"certificates", ""}, {"zones", ""}, {"dns_views", ""}, {"records", "source = 'manual'"}, {"secondary_zones", ""}, {"forwarders", ""},
	{"interface_settings", ""}, {"vlans", ""}, {"dhcp_scopes", ""}, {"dhcp_reservations", ""},
	{"dhcp6_scopes", ""}, {"dhcp6_reservations", ""}, {"devices", ""}, {"epochs", ""},
	{"block_lists", ""}, {"block_rules", ""}, {"block_policies", ""}, {"dnssec_keys", ""},
	{"tsig_keys", ""}, // zone ids are in a JSON column: no foreign key to order by
}

// localColumns are columns of config tables that each node writes for
// itself (usage marks): they are left out of the journal, the snapshots,
// the backups and the config hash, and shipped as state instead (op
// "touch", the larger value wins). Writing them on a secondary does not
// make its configuration differ, and on the primary does not journal a
// config change outside BeginWrite.
var localColumns = map[string][]string{"api_tokens": {"last_used_at"}}

// StateTables are merged between nodes (no single source of truth).
var StateTables = []string{"sessions", "webauthn_usage", "totp_usage", "recovery_usage", "login_guard", "audit_log", "user_activity", "history", "tsig_used"}

type column struct {
	name string
	blob bool
	// def is the SQL of the value of a row that does not give one ("" = it must).
	def string
}

type table struct {
	name   string
	pk     string
	cols   []column
	filter string
	// uniques lists the UNIQUE constraints other than the primary key
	// (column names of each).
	uniques [][]string
	// local: columns not replicated as config (localColumns).
	local map[string]bool
}

// Store manages replication tables and triggers.
type Store struct {
	db     *store.DB
	config []*table
	state  map[string]*table
	byName map[string]*table

	// Last result of Hashes and the revision (hashRev) it was read at.
	hashMu  sync.Mutex
	hashRev string
	hashes  map[string]string
	hashAll string
}

// revKey is the meta row the triggers increase at each change of a config
// row, journaled or not (changes received from the peer, writes made on a
// secondary): Hashes only reads the tables again when it moved.
const revKey = "config_rev"

// Open inspects the schema and (re)creates the triggers.
func Open(ctx context.Context, db *store.DB) (*Store, error) {
	s := &Store{db: db, state: map[string]*table{}, byName: map[string]*table{}}
	for _, ct := range ConfigTables {
		t, err := s.inspect(ctx, ct.Name)
		if err != nil {
			return nil, err
		}
		t.filter = ct.Filter
		for _, c := range localColumns[t.name] {
			if t.has(c) {
				if t.local == nil {
					t.local = map[string]bool{}
				}
				t.local[c] = true
			}
		}
		s.config = append(s.config, t)
		s.byName[t.name] = t
	}
	for _, name := range StateTables {
		t, err := s.inspect(ctx, name)
		if err != nil {
			return nil, err
		}
		s.state[name] = t
		s.byName[name] = t
	}
	// Deletions of state rows, so that a full exchange does not bring them
	// back (see FullState). Not part of the migrations: generated like the
	// triggers, harmless for an older version.
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS state_tombstones (
		tbl TEXT NOT NULL, pk TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (tbl, pk))`); err != nil {
		return nil, err
	}
	return s, s.installTriggers(ctx)
}

func (s *Store) inspect(ctx context.Context, name string) (*table, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, type, pk, "notnull", COALESCE(dflt_value, '') FROM pragma_table_info(?) ORDER BY cid`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	t := &table{name: name}
	for rows.Next() {
		var n, typ, def string
		var pk, notNull int
		if err := rows.Scan(&n, &typ, &pk, &notNull, &def); err != nil {
			return nil, err
		}
		if def == "" && notNull == 0 {
			def = "NULL"
		}
		t.cols = append(t.cols, column{name: n, blob: strings.EqualFold(typ, "BLOB"), def: def})
		if pk == 1 {
			t.pk = n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if len(t.cols) == 0 || t.pk == "" {
		return nil, fmt.Errorf("replication: table %s missing or without single-column primary key", name)
	}
	idx, err := s.db.QueryContext(ctx, `SELECT name FROM pragma_index_list(?) WHERE "unique" = 1 AND origin <> 'pk' AND partial = 0`, name)
	if err != nil {
		return nil, err
	}
	var names []string
	for idx.Next() {
		var n string
		if err := idx.Scan(&n); err != nil {
			idx.Close()
			return nil, err
		}
		names = append(names, n)
	}
	idx.Close()
	if err := idx.Err(); err != nil {
		return nil, err
	}
	for _, in := range names {
		ic, err := s.db.QueryContext(ctx, `SELECT name FROM pragma_index_info(?) ORDER BY seqno`, in)
		if err != nil {
			return nil, err
		}
		var cols []string
		for ic.Next() {
			var c sql.NullString
			if err := ic.Scan(&c); err != nil {
				ic.Close()
				return nil, err
			}
			cols = append(cols, c.String)
		}
		ic.Close()
		if err := ic.Err(); err != nil {
			return nil, err
		}
		if len(cols) > 0 && !slices.Contains(cols, "") {
			t.uniques = append(t.uniques, cols)
		}
	}
	return t, nil
}

func (t *table) has(col string) bool {
	for _, c := range t.cols {
		if c.name == col {
			return true
		}
	}
	return false
}

// rowJSON is a json_object() expression of the row (blobs in hex), without
// the local columns.
func (t *table) rowJSON(prefix string) string {
	parts := make([]string, 0, len(t.cols))
	for _, c := range t.cols {
		if t.local[c.name] {
			continue
		}
		v := prefix + "." + c.name
		if c.blob {
			v = "hex(" + v + ")"
		}
		parts = append(parts, fmt.Sprintf("'%s', %s", c.name, v))
	}
	return "json_object(" + strings.Join(parts, ", ") + ")"
}

// pkBlob reports whether the primary key column is a BLOB.
func (t *table) pkBlob() bool {
	for _, c := range t.cols {
		if c.name == t.pk {
			return c.blob
		}
	}
	return false
}

// pkExpr is the primary key of the row as a JSON-safe value (blobs in hex,
// as in rowJSON: JSON cannot hold BLOB values).
func (t *table) pkExpr(prefix string) string {
	if t.pkBlob() {
		return "hex(" + prefix + "." + t.pk + ")"
	}
	return prefix + "." + t.pk
}

// pkArg converts a primary key received in a row JSON back to the column
// type (blobs travel in hex).
func (t *table) pkArg(v any) (any, error) {
	if s, ok := v.(string); ok && t.pkBlob() {
		return hex.DecodeString(s)
	}
	return fmt.Sprint(v), nil
}

const nowMs = `CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)`

func (s *Store) installTriggers(ctx context.Context) error {
	var stmts []string
	for _, t := range s.config {
		guard := `(SELECT applying = 0 AND record = 1 FROM repl_state WHERE id = 1)`
		cond := func(p string) string {
			if t.filter == "" {
				return guard
			}
			return guard + " AND " + p + "." + t.filter
		}
		ins := func(op, p string) string {
			row := "NULL"
			if op == "upsert" {
				row = t.rowJSON(p)
			}
			return fmt.Sprintf(`INSERT INTO changelog(epoch, tbl, pk, op, row, ts) VALUES ((SELECT epoch FROM repl_state WHERE id = 1), '%s', %s.%s, '%s', %s, %s)`,
				t.name, p, t.pk, op, row, nowMs)
		}
		// Next to the journal entry: the row before and after, for the
		// history of the user actions ("" for the tables left out).
		hist := t.historySQL
		upd := ""
		if len(t.local) > 0 {
			// Not when only local columns are set.
			var cols []string
			for _, c := range t.cols {
				if !t.local[c.name] {
					cols = append(cols, c.name)
				}
			}
			upd = " OF " + strings.Join(cols, ", ")
			var parts []string
			for _, c := range t.cols {
				if t.local[c.name] {
					parts = append(parts, fmt.Sprintf("'%s', NEW.%s", c.name, c.name))
				}
			}
			var local []string
			for c := range t.local {
				local = append(local, c)
			}
			sort.Strings(local)
			stmts = append(stmts, fmt.Sprintf(`CREATE TRIGGER repl_%s_l AFTER UPDATE OF %s ON %s WHEN (SELECT applying = 0 FROM repl_state WHERE id = 1)
				BEGIN INSERT INTO state_outbox(tbl, op, row) VALUES ('%s', 'touch', json_object('%s', %s, %s)); END`,
				t.name, strings.Join(local, ", "), t.name, t.name, t.pk, t.pkExpr("NEW"), strings.Join(parts, ", ")))
		}
		// Every change of a hashed row moves the revision, whoever makes it.
		for _, ev := range [][3]string{{"i", "INSERT", "NEW"}, {"u", "UPDATE" + upd, "OLD"}, {"d", "DELETE", "OLD"}} {
			when := ""
			if t.filter != "" {
				when = " WHEN " + ev[2] + "." + t.filter
				if ev[0] == "u" {
					when += " OR NEW." + t.filter
				}
			}
			stmts = append(stmts, fmt.Sprintf(`CREATE TRIGGER repl_%s_r%s AFTER %s ON %s%s BEGIN UPDATE meta SET value = value + 1 WHERE key = '%s'; END`,
				t.name, ev[0], ev[1], t.name, when, revKey))
		}
		stmts = append(stmts,
			fmt.Sprintf(`CREATE TRIGGER repl_%s_i AFTER INSERT ON %s WHEN %s BEGIN %s; %s END`, t.name, t.name, cond("NEW"), ins("upsert", "NEW"), hist(false, true)),
			fmt.Sprintf(`CREATE TRIGGER repl_%s_u AFTER UPDATE%s ON %s WHEN %s BEGIN %s; %s END`, t.name, upd, t.name, cond("NEW"), ins("upsert", "NEW"), hist(true, true)),
			fmt.Sprintf(`CREATE TRIGGER repl_%s_d AFTER DELETE ON %s WHEN %s BEGIN %s; %s END`, t.name, t.name, cond("OLD"), ins("delete", "OLD"), hist(true, false)))
	}
	for _, t := range s.state {
		guard := `(SELECT applying = 0 FROM repl_state WHERE id = 1)`
		put := fmt.Sprintf(`INSERT INTO state_outbox(tbl, op, row) VALUES ('%s', 'upsert', %s)`, t.name, t.rowJSON("NEW"))
		del := fmt.Sprintf(`INSERT INTO state_outbox(tbl, op, row) VALUES ('%s', 'delete', json_object('%s', %s))`, t.name, t.pk, t.pkExpr("OLD"))
		if !unionTables[t.name] && !localDeletes[t.name] {
			// A local write of the key revives it; a local delete buries it.
			put += fmt.Sprintf(`; DELETE FROM state_tombstones WHERE tbl = '%s' AND pk = CAST(%s AS TEXT)`, t.name, t.pkExpr("NEW"))
			del += fmt.Sprintf(`; INSERT INTO state_tombstones(tbl, pk, at) VALUES ('%s', CAST(%s AS TEXT), %s)
				ON CONFLICT(tbl, pk) DO UPDATE SET at = excluded.at`, t.name, t.pkExpr("OLD"), nowMs)
		}
		stmts = append(stmts,
			fmt.Sprintf(`CREATE TRIGGER repl_%s_i AFTER INSERT ON %s WHEN %s BEGIN %s; END`, t.name, t.name, guard, put),
			fmt.Sprintf(`CREATE TRIGGER repl_%s_u AFTER UPDATE ON %s WHEN %s BEGIN %s; END`, t.name, t.name, guard, put))
		if !localDeletes[t.name] && !unionTables[t.name] {
			stmts = append(stmts, fmt.Sprintf(`CREATE TRIGGER repl_%s_d AFTER DELETE ON %s WHEN %s BEGIN %s; END`, t.name, t.name, guard, del))
		}
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'repl\_%' ESCAPE '\'`)
		if err != nil {
			return err
		}
		var old []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			old = append(old, n)
		}
		rows.Close()
		for _, n := range old {
			if _, err := tx.ExecContext(ctx, `DROP TRIGGER `+n); err != nil {
				return err
			}
		}
		for _, st := range stmts {
			if _, err := tx.ExecContext(ctx, st); err != nil {
				return fmt.Errorf("%w: %s", err, st)
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, '1') ON CONFLICT(key) DO NOTHING`, revKey)
		return err
	})
}

// SetRecording turns journaling of local config changes on (primary,
// single node) or off (secondary: config only comes from the primary).
func (s *Store) SetRecording(ctx context.Context, on bool, epoch uint64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE repl_state SET record = ?, epoch = ? WHERE id = 1`, b2i(on), epoch)
	return err
}

// Position returns the last journaled change (epoch, seq).
func (s *Store) Position(ctx context.Context) (epoch, seq uint64, err error) {
	var e, q sql.NullInt64
	err = s.db.QueryRowContext(ctx, `SELECT epoch, seq FROM changelog ORDER BY seq DESC LIMIT 1`).Scan(&e, &q)
	if errors.Is(err, sql.ErrNoRows) {
		be, _ := s.db.Meta(ctx, "repl_base_epoch")
		bs, _ := s.db.Meta(ctx, "repl_base_seq")
		var ue, us uint64
		fmt.Sscan(be, &ue)
		fmt.Sscan(bs, &us)
		return ue, us, nil
	}
	return uint64(e.Int64), uint64(q.Int64), err
}

// Has reports whether the journal holds (seq, epoch), or whether it is the
// snapshot base.
func (s *Store) Has(ctx context.Context, seq, epoch uint64) bool {
	if seq == 0 {
		return true
	}
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM changelog WHERE seq = ? AND epoch = ?`, seq, epoch).Scan(&n)
	if n > 0 {
		return true
	}
	be, _ := s.db.Meta(ctx, "repl_base_epoch")
	bs, _ := s.db.Meta(ctx, "repl_base_seq")
	return be == fmt.Sprint(epoch) && bs == fmt.Sprint(seq)
}

// EpochNode returns the node that opened epoch ("" when unknown, or for
// the single-node history, epoch 0).
func (s *Store) EpochNode(ctx context.Context, epoch uint64) string {
	var n string
	_ = s.db.QueryRowContext(ctx, `SELECT node_id FROM epochs WHERE epoch = ?`, epoch).Scan(&n)
	return n
}

// HasFrom is Has for an entry of an epoch opened by node: without a witness
// two nodes cut from each other may both open the same epoch number, and
// their entries (seq, epoch) then look alike although they differ. node ""
// (an older node, or unknown) compares the numbers only.
func (s *Store) HasFrom(ctx context.Context, seq, epoch uint64, node string) bool {
	if !s.Has(ctx, seq, epoch) {
		return false
	}
	if seq == 0 || node == "" {
		return true
	}
	mine := s.EpochNode(ctx, epoch)
	return mine == "" || mine == node
}

// Oldest returns the first seq still in the journal (0 when empty).
func (s *Store) Oldest(ctx context.Context) uint64 {
	var v sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT MIN(seq) FROM changelog`).Scan(&v)
	return uint64(v.Int64)
}

// Limits of one answer of ChangesAfter.
const (
	maxChanges      = 20000   // about what the journal keeps (Trim)
	maxChangesBytes = 8 << 20 // the follower waits 5 s, but 60 s for a snapshot
)

// ErrTooManyChanges: the changes asked for do not fit in one answer.
var ErrTooManyChanges = errors.New("replication: too many changes for one answer")

// ChangesAfter returns the journal entries after seq, all of them: the journal
// does not mark where a transaction ends, and one applied in two parts leaves
// a configuration that never existed (a zone deleted and created again loses
// its records in between). The caller sends a snapshot on ErrTooManyChanges.
func (s *Store) ChangesAfter(ctx context.Context, seq uint64) ([]proto.Change, error) {
	return s.changesAfter(ctx, seq, maxChanges, maxChangesBytes)
}

func (s *Store) changesAfter(ctx context.Context, seq uint64, limit, size int) ([]proto.Change, error) {
	// One statement: it sees whole transactions only.
	rows, err := s.db.QueryContext(ctx, `SELECT seq, epoch, tbl, pk, op, COALESCE(row, '') FROM changelog WHERE seq > ? ORDER BY seq LIMIT ?`, seq, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proto.Change
	for rows.Next() {
		var c proto.Change
		if err := rows.Scan(&c.Seq, &c.Epoch, &c.Table, &c.PK, &c.Op, &c.Row); err != nil {
			return nil, err
		}
		if size -= len(c.Row); size < 0 || len(out) == limit {
			return nil, ErrTooManyChanges
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// withApplying runs fn in a transaction on a dedicated connection with the
// triggers' "applying" switch on, optionally without foreign key checks.
func (s *Store) withApplying(ctx context.Context, noFK bool, fn func(*sql.Tx) error) error {
	return s.withConnTx(ctx, noFK, true, fn)
}

// withConnTx runs fn in a transaction on a dedicated connection, optionally
// without foreign key checks (see cleanOrphans) and with the triggers'
// "applying" switch on (changes received from the peer are not journaled).
func (s *Store) withConnTx(ctx context.Context, noFK, applying bool, fn func(*sql.Tx) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if noFK {
		defer conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return err
		}
	}
	// ctx stops the statements, not the transaction: database/sql would roll
	// it back in another goroutine, and SQLite ignores the PRAGMA above while
	// it is open (the connection would go back to the pool without checks).
	tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if applying {
		if _, err := tx.ExecContext(ctx, `UPDATE repl_state SET applying = 1 WHERE id = 1`); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	if applying {
		if _, err := tx.ExecContext(ctx, `UPDATE repl_state SET applying = 0 WHERE id = 1`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// cleanOrphans finishes a transaction run without foreign key checks: the
// rows whose parent is gone are deleted, as ON DELETE CASCADE (the only
// action of the schema) would have done, except config rows: an orphan
// config row is an error (as a failed foreign key check was).
func (s *Store) cleanOrphans(ctx context.Context, tx *sql.Tx) error {
	for range 16 { // cascades are a few levels deep at most
		rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
		if err != nil {
			return err
		}
		type orphan struct {
			table  string
			rowid  sql.NullInt64
			parent string
		}
		var list []orphan
		for rows.Next() {
			var o orphan
			var fkid int
			if err := rows.Scan(&o.table, &o.rowid, &o.parent, &fkid); err != nil {
				rows.Close()
				return err
			}
			list = append(list, o)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(list) == 0 {
			return nil
		}
		for _, o := range list {
			if !o.rowid.Valid {
				return fmt.Errorf("FOREIGN KEY constraint failed: %s -> %s", o.table, o.parent)
			}
			if t := s.byName[o.table]; t != nil && s.isConfig(t) {
				q := fmt.Sprintf(`SELECT COUNT(*) FROM %s AS NEW WHERE rowid = ?`, t.name)
				if t.filter != "" {
					q += " AND NEW." + t.filter
				}
				var n int
				if err := tx.QueryRowContext(ctx, q, o.rowid.Int64).Scan(&n); err != nil {
					return err
				}
				if n > 0 {
					return fmt.Errorf("FOREIGN KEY constraint failed: %s -> %s", o.table, o.parent)
				}
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE rowid = ?`, o.table), o.rowid.Int64); err != nil {
				return err
			}
		}
	}
	return errors.New("FOREIGN KEY constraint failed: cascade too deep")
}

func (s *Store) isConfig(t *table) bool {
	return slices.Contains(s.config, t)
}

// decodeRow parses a row JSON keeping integers exact.
func decodeRow(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// upsert writes a row (from the journal or a snapshot) into t.
func (s *Store) upsert(ctx context.Context, tx *sql.Tx, t *table, row map[string]any) error {
	var cols, marks, sets []string
	var args []any
	for _, c := range t.cols {
		v, ok := row[c.name]
		if !ok {
			continue // column unknown on the sender: keep the default
		}
		switch x := v.(type) {
		case json.Number:
			if i, err := x.Int64(); err == nil {
				v = i
			} else {
				f, _ := x.Float64()
				v = f
			}
		case string:
			if c.blob {
				b, err := hex.DecodeString(x)
				if err != nil {
					return err
				}
				v = b
			}
		}
		cols = append(cols, c.name)
		marks = append(marks, "?")
		args = append(args, v)
		if c.name != t.pk {
			sets = append(sets, c.name+" = excluded."+c.name)
		}
	}
	q := fmt.Sprintf(`INSERT INTO %s(%s) VALUES (%s) ON CONFLICT(%s) DO `, t.name, strings.Join(cols, ", "), strings.Join(marks, ", "), t.pk)
	if len(sets) == 0 {
		q += "NOTHING"
	} else {
		q += "UPDATE SET " + strings.Join(sets, ", ")
	}
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

// Apply applies journal entries received from the primary, in order, and
// records them in the local journal with the same numbers. Foreign keys are
// checked at the end of the batch (cleanOrphans): a row deleted then
// re-created (restore of a backup) keeps its children, as on the primary.
func (s *Store) Apply(ctx context.Context, changes []proto.Change) error {
	if len(changes) == 0 {
		return nil
	}
	return s.withApplying(ctx, true, func(tx *sql.Tx) error {
		for _, c := range changes {
			t := s.byName[c.Table]
			if t == nil {
				return fmt.Errorf("replication: unknown table %s", c.Table)
			}
			switch c.Op {
			case "upsert":
				row, err := decodeRow(c.Row)
				if err != nil {
					return err
				}
				if err := s.upsert(ctx, tx, t, row); err != nil {
					return fmt.Errorf("apply %s %s: %w", c.Table, c.PK, err)
				}
			case "delete":
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), c.PK); err != nil {
					return err
				}
			}
			var row any
			if c.Row != "" {
				row = c.Row
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO changelog(seq, epoch, tbl, pk, op, row, ts) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				c.Seq, c.Epoch, c.Table, c.PK, c.Op, row, time.Now().UnixMilli()); err != nil {
				return err
			}
		}
		return s.cleanOrphans(ctx, tx)
	})
}

// dump returns all config rows of t (as JSON objects), ordered by key.
func (s *Store) dump(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, t *table) ([]string, error) {
	where := ""
	if t.filter != "" {
		where = " WHERE " + t.filter
	}
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM %s AS NEW%s ORDER BY %s`, t.rowJSON("NEW"), t.name, where, t.pk))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Hashes fingerprints each config table, and all of them together. It is
// called at every heartbeat: the tables are read only when a config row
// changed since the last call (revKey), so the result is always the one of
// the current rows. The revision is read in the same transaction as they are.
func (s *Store) Hashes(ctx context.Context) (map[string]string, string, error) {
	s.hashMu.Lock()
	defer s.hashMu.Unlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	var rev string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, revKey).Scan(&rev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	if rev != "" && rev == s.hashRev {
		return maps.Clone(s.hashes), s.hashAll, nil
	}
	out := map[string]string{}
	all := sha256.New()
	for _, t := range s.config {
		rows, err := s.dump(ctx, tx, t)
		if err != nil {
			return nil, "", err
		}
		h := sha256.New()
		for _, r := range rows {
			h.Write([]byte(r))
			h.Write([]byte{'\n'})
		}
		sum := hex.EncodeToString(h.Sum(nil))[:16]
		out[t.name] = sum
		fmt.Fprintf(all, "%s=%s\n", t.name, sum)
	}
	s.hashRev, s.hashes, s.hashAll = rev, out, hex.EncodeToString(all.Sum(nil))[:16]
	return maps.Clone(out), s.hashAll, nil
}

// Snapshot captures the whole configuration (rows, position, epochs).
func (s *Store) Snapshot(ctx context.Context) (*proto.Snapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	snap := &proto.Snapshot{Tables: map[string][]map[string]any{}}
	var e, q sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT epoch, seq FROM changelog ORDER BY seq DESC LIMIT 1`).Scan(&e, &q); err == nil {
		snap.Epoch, snap.Seq = uint64(e.Int64), uint64(q.Int64)
	} else {
		snap.Epoch, snap.Seq, _ = s.Position(ctx)
	}
	for _, t := range s.config {
		rows, err := s.dump(ctx, tx, t)
		if err != nil {
			return nil, err
		}
		list := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			m, err := decodeRow(r)
			if err != nil {
				return nil, err
			}
			list = append(list, m)
		}
		snap.Tables[t.name] = list
	}
	return snap, nil
}

// ApplySnapshot replaces the local configuration with the snapshot. Local
// journal entries are dropped (call SaveConflicts first if needed). State
// tables are untouched; foreign keys are not checked during the swap so
// leases of unchanged scopes survive. UNIQUE values that moved between rows
// are freed first, as in Restore. extra runs last, in the same transaction
// (to store the data key).
func (s *Store) ApplySnapshot(ctx context.Context, snap *proto.Snapshot, extra ...func(*sql.Tx) error) error {
	return s.withApplying(ctx, true, func(tx *sql.Tx) error {
		// Children first for deletes.
		for i := len(s.config) - 1; i >= 0; i-- {
			t := s.config[i]
			keep := map[string]bool{}
			for _, r := range snap.Tables[t.name] {
				keep[fmt.Sprint(r[t.pk])] = true
			}
			where := ""
			if t.filter != "" {
				where = " WHERE " + t.filter
			}
			rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT CAST(%s AS TEXT) FROM %s%s`, t.pk, t.name, where))
			if err != nil {
				return err
			}
			var del []string
			for rows.Next() {
				var k string
				if err := rows.Scan(&k); err != nil {
					rows.Close()
					return err
				}
				if !keep[k] {
					del = append(del, k)
				}
			}
			rows.Close()
			for _, k := range del {
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), k); err != nil {
					return err
				}
			}
		}
		for _, t := range s.config {
			done := map[string]bool{}
			for _, r := range snap.Tables[t.name] {
				if err := s.freeUnique(ctx, tx, t, r, done); err != nil {
					return fmt.Errorf("snapshot %s: %w", t.name, err)
				}
				if err := s.upsert(ctx, tx, t, r); err != nil {
					return fmt.Errorf("snapshot %s: %w", t.name, err)
				}
				done[fmt.Sprint(r[t.pk])] = true
			}
		}
		// Leases and DHCP records of deleted scopes/zones go away too, and
		// the history of this node before it joined the cluster.
		for _, q := range []string{
			`DELETE FROM history WHERE epoch = 0 AND node_id <> (SELECT node_id FROM epochs ORDER BY epoch LIMIT 1)`,
			`DELETE FROM dhcp_leases WHERE scope_id NOT IN (SELECT id FROM dhcp_scopes)`,
			`DELETE FROM records WHERE zone_id NOT IN (SELECT id FROM zones)`,
			`DELETE FROM dhcp_reservations WHERE scope_id NOT IN (SELECT id FROM dhcp_scopes)`,
			`DELETE FROM dhcp6_leases WHERE scope_id NOT IN (SELECT id FROM dhcp6_scopes)`,
			`DELETE FROM dhcp6_reservations WHERE scope_id NOT IN (SELECT id FROM dhcp6_scopes)`,
			`DELETE FROM changelog`,
			`DELETE FROM meta WHERE key = '` + store.MetaResync + `'`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		for k, v := range map[string]uint64{"repl_base_epoch": snap.Epoch, "repl_base_seq": snap.Seq} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, fmt.Sprint(v)); err != nil {
				return err
			}
		}
		// New local entries (if this node becomes primary) continue after the base.
		if _, err := tx.ExecContext(ctx, `DELETE FROM sqlite_sequence WHERE name = 'changelog'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sqlite_sequence(name, seq) VALUES ('changelog', ?)`, snap.Seq); err != nil {
			return err
		}
		if err := s.cleanOrphans(ctx, tx); err != nil {
			return err
		}
		for _, fn := range extra {
			if err := fn(tx); err != nil {
				return err
			}
		}
		return nil
	})
}

// SaveConflicts copies the local journal entries that are not part of the
// primary's history (described by its epochs and its last seq) into the
// conflicts table. Every entry is checked, whatever its epoch: a former
// primary may hold divergent entries of several epochs. Saving is
// idempotent (an entry already saved, same epoch and seq, is skipped), so a
// snapshot attempt that fails afterwards can be retried. It returns the
// number of new conflicts.
func (s *Store) SaveConflicts(ctx context.Context, primaryEpochs []proto.EpochStart, primarySeq uint64) (int, error) {
	// The same epoch number opened by another node (no witness, split) is
	// another history.
	theirs := map[uint64]string{}
	for _, e := range primaryEpochs {
		theirs[e.Epoch] = e.NodeID
	}
	local, err := s.Epochs(ctx)
	if err != nil {
		return 0, err
	}
	mine := map[uint64]string{}
	for _, e := range local {
		mine[e.Epoch] = e.NodeID
	}
	sameOpener := func(epoch uint64) bool {
		a, b := theirs[epoch], mine[epoch]
		return a == "" || b == "" || a == b
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, epoch, tbl, pk, op, COALESCE(row, '') FROM changelog ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	var list []proto.Change
	for rows.Next() {
		var c proto.Change
		if err := rows.Scan(&c.Seq, &c.Epoch, &c.Table, &c.PK, &c.Op, &c.Row); err != nil {
			rows.Close()
			return 0, err
		}
		if c.Table != "epochs" && (!InHistory(primaryEpochs, primarySeq, c.Seq, c.Epoch) || !sameOpener(c.Epoch)) {
			list = append(list, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	now := time.Now().UnixMilli()
	saved := 0
	for _, c := range list {
		res, err := s.db.ExecContext(ctx, `INSERT INTO conflicts(id, epoch, seq, tbl, pk, op, row, detected_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM conflicts WHERE epoch = ? AND seq = ?)`,
			ids.New(), c.Epoch, c.Seq, c.Table, c.PK, c.Op, nullIfEmpty(c.Row), now, c.Epoch, c.Seq)
		if err != nil {
			return saved, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			saved++
		}
	}
	return saved, nil
}

// InHistory reports whether the journal entry (seq, epoch) belongs to the
// history described by epochs (each epoch starts at StartSeq) ending at
// last: the epoch in force at seq must be the entry's. Entries before the
// first epoch are the single-node history (epoch 0).
func InHistory(epochs []proto.EpochStart, last, seq, epoch uint64) bool {
	if seq > last {
		return false
	}
	found := false
	var at, start uint64
	for _, e := range epochs {
		if e.StartSeq <= seq && (!found || e.StartSeq > start || (e.StartSeq == start && e.Epoch > at)) {
			at, start, found = e.Epoch, e.StartSeq, true
		}
	}
	if !found {
		return epoch == 0
	}
	return at == epoch
}

// Conflict is a change lost by a former primary.
type Conflict struct {
	ID         string    `json:"id"`
	Epoch      uint64    `json:"epoch"`
	Seq        uint64    `json:"seq"`
	Table      string    `json:"table"`
	PK         string    `json:"pk"`
	Op         string    `json:"op"`
	Row        string    `json:"row"`
	DetectedAt time.Time `json:"detectedAt"`
	Status     string    `json:"status"`
}

// Conflicts lists the saved conflicts.
func (s *Store) Conflicts(ctx context.Context) ([]Conflict, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, epoch, seq, tbl, pk, op, COALESCE(row, ''), detected_at, status FROM conflicts ORDER BY detected_at DESC, seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Conflict{}
	for rows.Next() {
		var c Conflict
		var at int64
		if err := rows.Scan(&c.ID, &c.Epoch, &c.Seq, &c.Table, &c.PK, &c.Op, &c.Row, &at, &c.Status); err != nil {
			return nil, err
		}
		c.DetectedAt = time.UnixMilli(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// PendingConflicts returns the pending conflicts in the order they were
// made (epoch, then journal position).
func (s *Store) PendingConflicts(ctx context.Context) ([]Conflict, error) {
	all, err := s.Conflicts(ctx)
	if err != nil {
		return nil, err
	}
	out := []Conflict{}
	for _, c := range all {
		if c.Status == "pending" {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Epoch != out[j].Epoch {
			return out[i].Epoch < out[j].Epoch
		}
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

// MarkReapplied marks conflicts as re-applied (done on the primary).
func (s *Store) MarkReapplied(ctx context.Context, ids []string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE conflicts SET status = 'reapplied' WHERE id = ? AND status = 'pending'`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Dismiss marks a conflict as ignored.
func (s *Store) Dismiss(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE conflicts SET status = 'dismissed' WHERE id = ? AND status = 'pending'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DismissAll marks every pending conflict as ignored and returns how many.
func (s *Store) DismissAll(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE conflicts SET status = 'dismissed' WHERE status = 'pending'`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Epochs returns the epoch history (newest first).
func (s *Store) Epochs(ctx context.Context) ([]proto.EpochStart, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT epoch, start_seq, node_id, name, at, reason FROM epochs ORDER BY epoch DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proto.EpochStart{}
	for rows.Next() {
		var e proto.EpochStart
		var at int64
		if err := rows.Scan(&e.Epoch, &e.StartSeq, &e.NodeID, &e.Name, &at, &e.Reason); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ErrStaleEpoch is returned by BeginEpoch for an epoch that is not above
// every epoch this node knows.
var ErrStaleEpoch = errors.New("replication: epoch not above the current one")

// MaxEpoch returns the highest epoch this node knows: in the epoch history,
// the journal, the snapshot base or the journaling switch.
func (s *Store) MaxEpoch(ctx context.Context) (uint64, error) {
	return maxEpoch(ctx, s.db)
}

func maxEpoch(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (uint64, error) {
	var e int64
	err := q.QueryRowContext(ctx, `SELECT max(
		COALESCE((SELECT MAX(epoch) FROM epochs), 0),
		COALESCE((SELECT MAX(epoch) FROM changelog), 0),
		COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'repl_base_epoch'), 0),
		COALESCE((SELECT epoch FROM repl_state WHERE id = 1), 0))`).Scan(&e)
	return uint64(e), err
}

// BeginEpoch makes this node the journal writer for epoch: the epoch row is
// the first journaled change of the new term. The epoch must be above every
// epoch known here (ErrStaleEpoch): entries of a lower epoch written after
// those of a higher one would break the ordering of histories. Journaling
// is turned on in the same transaction as the epoch row.
func (s *Store) BeginEpoch(ctx context.Context, epoch uint64, nodeID, name, reason string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := maxEpoch(ctx, tx)
		if err != nil {
			return err
		}
		if epoch <= cur {
			return fmt.Errorf("%w (%d <= %d)", ErrStaleEpoch, epoch, cur)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repl_state SET record = 1, epoch = ? WHERE id = 1`, epoch); err != nil {
			return err
		}
		var seq uint64
		var q sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT seq FROM changelog ORDER BY seq DESC LIMIT 1`).Scan(&q)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			var bs string
			_ = tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'repl_base_seq'`).Scan(&bs)
			fmt.Sscan(bs, &seq)
		case err != nil:
			return err
		default:
			seq = uint64(q.Int64)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO epochs(epoch, start_seq, node_id, name, at, reason) VALUES (?, ?, ?, ?, ?, ?)`,
			epoch, seq+1, nodeID, name, time.Now().UnixMilli(), reason)
		return err
	})
}

// Trim keeps the journal below keep entries.
func (s *Store) Trim(ctx context.Context, keep int) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM changelog WHERE seq <= (SELECT MAX(seq) FROM changelog) - ?`, keep)
	return err
}

// ---- state ----

// Outbox returns pending state rows (with their outbox ids).
//
// A batch is also bounded in size (at least one row): a history entry may
// hold thousands of rows, and a shipment has a few seconds.
func (s *Store) Outbox(ctx context.Context, limit int) ([]int64, []proto.StateRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, tbl, op, row FROM state_outbox ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var idsOut []int64
	var out []proto.StateRow
	size := 0
	for rows.Next() {
		var id int64
		var r proto.StateRow
		if err := rows.Scan(&id, &r.Table, &r.Op, &r.Row); err != nil {
			return nil, nil, err
		}
		if size += len(r.Row); size > maxOutboxBatch && len(out) > 0 {
			break
		}
		idsOut = append(idsOut, id)
		out = append(out, r)
	}
	return idsOut, out, rows.Err()
}

const maxOutboxBatch = 4 << 20

// LastOutbox returns the id of the last pending state row, 0 if none.
func (s *Store) LastOutbox(ctx context.Context) (id int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM state_outbox`).Scan(&id)
	return id, err
}

// OutboxPending reports whether a state row up to id is still to be sent.
func (s *Store) OutboxPending(ctx context.Context, id int64) (pending bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM state_outbox WHERE id <= ?)`, id).Scan(&pending)
	return pending, err
}

// AckOutbox removes sent rows.
func (s *Store) AckOutbox(ctx context.Context, upTo int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM state_outbox WHERE id <= ?`, upTo)
	return err
}

// ClearOutbox drops pending rows (the peer will get a full state exchange).
func (s *Store) ClearOutbox(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM state_outbox`)
	return err
}

// TrimOutbox keeps at most keep pending state rows (the newest): while the
// peer is down the outbox grows; the full exchange at its return covers
// the rows dropped.
func (s *Store) TrimOutbox(ctx context.Context, keep int) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM state_outbox WHERE id <= (SELECT MAX(id) FROM state_outbox) - ?`, keep)
	return err
}

// unionTables keep every row ever seen on either node: a used TOTP
// counter, recovery code or signature of a DNS update must never become usable again, so their
// deletions are never carried (anti-replay): the reset that made one may be
// lost, and the code valid again on the other node.
var unionTables = map[string]bool{"totp_usage": true, "recovery_usage": true, "tsig_used": true}

// rowTime is the column that dates a state row, to order it against a
// deletion (a row written after the deletion wins). Tables without one:
// the deletion wins while it is remembered. The sessions have none: the use
// of a session on a node cut off does not bring it back.
var rowTime = map[string]string{"login_guard": "updated_at", "webauthn_usage": "last_used_at",
	"user_activity": "last_login_at"}

// tombstoneKeep is how long deletions are remembered for a full exchange;
// auditTombstoneKeep, those of the audit log (see audit.purgeNode): one that
// comes back breaks a chain for good.
const (
	tombstoneKeep      = 30 * 24 * time.Hour
	auditTombstoneKeep = 400 * 24 * time.Hour
)

// StatePage returns state rows for a full exchange (after a (re)join), of
// about size bytes at most once encoded (at least one row), from the cursor of
// the page before ("" for the first). The next cursor is empty at the end.
//
// The rows of the sessions and of the other small tables come first, then the
// deletions made here (op "delete" with the time "_deletedAt"), so that the
// peer drops the rows deleted while it was away, then the audit log and the
// history, whose size has no limit. The cursor is a table and a rowid: a row
// written meanwhile is after it, or shipped by the outbox.
func (s *Store) StatePage(ctx context.Context, cursor string, size int) (out []proto.StateRow, next string, err error) {
	var order []string
	for _, n := range StateTables {
		if !localDeletes[n] {
			order = append(order, n)
		}
	}
	order = append(order, tombstones, "audit_log", "history")
	from, at := 0, int64(0)
	if cursor == "" {
		now := time.Now()
		if _, err := s.db.ExecContext(ctx, `DELETE FROM state_tombstones WHERE at < CASE tbl WHEN 'audit_log' THEN ? ELSE ? END`,
			now.Add(-auditTombstoneKeep).UnixMilli(), now.Add(-tombstoneKeep).UnixMilli()); err != nil {
			return nil, "", err
		}
	} else {
		name, id, _ := strings.Cut(cursor, ":")
		if from = slices.Index(order, name); from < 0 {
			return nil, "", fmt.Errorf("unknown page %q", cursor)
		}
		if at, err = strconv.ParseInt(id, 10, 64); err != nil {
			return nil, "", fmt.Errorf("unknown page %q", cursor)
		}
	}
	out = []proto.StateRow{}
	left := size
	for ; from < len(order); from, at = from+1, 0 {
		full, last, err := s.statePart(ctx, order[from], at, &left, &out)
		if err != nil {
			return nil, "", err
		}
		if full {
			return out, fmt.Sprintf("%s:%d", order[from], last), nil
		}
	}
	return out, "", nil
}

const tombstones = "state_tombstones"

// statePart adds to out the rows of one table after the rowid at, while they
// fit in left bytes. When full, last is the rowid of the last row taken.
func (s *Store) statePart(ctx context.Context, name string, at int64, left *int, out *[]proto.StateRow) (full bool, last int64, err error) {
	// The rowid is an INTEGER PRIMARY KEY or stable while the database is open.
	q := `SELECT rowid, tbl, pk, at FROM state_tombstones WHERE rowid > ? ORDER BY rowid`
	if name != tombstones {
		q = fmt.Sprintf(`SELECT NEW.rowid, %s FROM %s AS NEW WHERE NEW.rowid > ? ORDER BY NEW.rowid`, s.state[name].rowJSON("NEW"), name)
	}
	last = at
	rows, err := s.db.QueryContext(ctx, q, at)
	if err != nil {
		return false, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		r := proto.StateRow{Table: name, Op: "upsert"}
		if name == tombstones {
			var pk string
			var del int64
			if err := rows.Scan(&id, &r.Table, &pk, &del); err != nil {
				return false, 0, err
			}
			t := s.state[r.Table]
			if t == nil || unionTables[r.Table] || localDeletes[r.Table] {
				continue
			}
			b, _ := json.Marshal(map[string]any{t.pk: pk, "_deletedAt": del})
			r.Op, r.Row = "delete", string(b)
		} else if err := rows.Scan(&id, &r.Row); err != nil {
			return false, 0, err
		}
		b, err := json.Marshal(r)
		if err != nil {
			return false, 0, err
		}
		if *left -= len(b) + 1; *left < 0 && len(*out) > 0 {
			return true, last, nil
		}
		*out, last = append(*out, r), id
	}
	return false, 0, rows.Err()
}

// maxFullState bounds a full state sent at once (an answer is read up to
// 256 MiB).
const maxFullState = 192 << 20

// FullState returns the state in one piece, for a peer of an older version
// that does not ask for pages. What is over maxFullState (end of the audit log
// and history) is left out: the peer would get nothing at all.
func (s *Store) FullState(ctx context.Context) ([]proto.StateRow, error) {
	rows, _, err := s.StatePage(ctx, "", maxFullState)
	return rows, err
}

// ApplyFullState merges the full state of the peer (FullState). Unlike
// ApplyState it compares rows with deletions: a row deleted here since it
// was last written is not brought back, and a deletion made on the peer
// removes the row here unless it was written again afterwards. The union
// tables (anti-replay) keep every row.
func (s *Store) ApplyFullState(ctx context.Context, rows []proto.StateRow) error {
	apply, err := s.FullStateMerger(ctx)
	if err != nil {
		return err
	}
	return apply(ctx, rows)
}

// FullStateMerger returns ApplyFullState for the pages of one exchange: what
// is already here is read once.
func (s *Store) FullStateMerger(ctx context.Context) (func(context.Context, []proto.StateRow) error, error) {
	known, err := s.knownRows(ctx)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, rows []proto.StateRow) error { return s.applyFullState(ctx, rows, known) }, nil
}

func (s *Store) applyFullState(ctx context.Context, rows []proto.StateRow, known func(proto.StateRow) bool) error {
	var keep []proto.StateRow
	err := func() error {
		for _, r := range rows {
			if known(r) {
				continue
			}
			t := s.state[r.Table]
			if t == nil || unionTables[t.name] || localDeletes[t.name] {
				if r.Op != "delete" {
					keep = append(keep, r)
				}
				continue
			}
			row, err := decodeRow(r.Row)
			if err != nil {
				return err
			}
			key := fmt.Sprint(row[t.pk])
			if r.Op == "delete" {
				at, ok := intOf(row["_deletedAt"])
				if !ok {
					continue
				}
				newer, err := s.writtenAfter(ctx, t, key, at)
				if err != nil {
					return err
				}
				if !newer {
					keep = append(keep, r)
				}
				continue
			}
			var at int64
			err = s.db.QueryRowContext(ctx, `SELECT at FROM state_tombstones WHERE tbl = ? AND pk = ?`, t.name, key).Scan(&at)
			if errors.Is(err, sql.ErrNoRows) {
				keep = append(keep, r)
				continue
			}
			if err != nil {
				return err
			}
			if v, ok := intOf(row[rowTime[t.name]]); ok && rowTime[t.name] != "" && v > at {
				keep = append(keep, r) // written on the peer after our deletion
			}
		}
		return nil
	}()
	if err != nil {
		return err
	}
	return s.ApplyState(ctx, keep)
}

// knownRows tells which rows of the audit log (append-only) and of the
// history (same content) are already here. A full exchange carries all of
// them: left out before ApplyState, they do not hold its write lock.
func (s *Store) knownRows(ctx context.Context) (func(proto.StateRow) bool, error) {
	audit, history := map[string]bool{}, map[[sha256.Size]byte]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM audit_log`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		audit[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	list, err := s.dump(ctx, s.db, s.state["history"])
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		history[sha256.Sum256([]byte(r))] = true
	}
	return func(r proto.StateRow) bool {
		switch {
		case r.Op == "delete":
			return false
		case r.Table == "audit_log": // seq is numbered by each node: by id
			var e struct {
				ID string `json:"id"`
			}
			return json.Unmarshal([]byte(r.Row), &e) == nil && audit[e.ID]
		case r.Table == "history":
			return history[sha256.Sum256([]byte(r.Row))]
		}
		return false
	}, nil
}

// writtenAfter reports whether the local row key of t was written after at
// (false when it does not exist or cannot be dated).
func (s *Store) writtenAfter(ctx context.Context, t *table, key string, at int64) (bool, error) {
	col := rowTime[t.name]
	if col == "" {
		return false, nil
	}
	pk, err := t.pkArg(key)
	if err != nil {
		return false, err
	}
	var v sql.NullInt64
	err = s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT %s FROM %s WHERE %s = ?`, col, t.name, t.pk), pk).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return v.Valid && v.Int64 > at, nil
}

func intOf(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		i, err := x.Int64()
		return i, err == nil
	case float64:
		return int64(x), true
	case int64:
		return x, true
	}
	return 0, false
}

// merge rules: column -> "max" (keep the larger), "keep" (never overwrite
// a non-null value), "first" (never overwrite a text: an empty one comes from
// a node that did not know the column), default: take the incoming value.
var mergeRules = map[string]map[string]string{
	"sessions":       {"last_seen_at": "max", "revoked_at": "keep", "elevated_until": "max", "user_gen": "first"},
	"webauthn_usage": {"sign_count": "max", "last_used_at": "max"},
	"totp_usage":     {"last_counter": "max"},
	"login_guard":    {"failures": "max", "locked_until": "max", "updated_at": "max"},
	"user_activity":  {"last_login_at": "max"},
	"tsig_used":      {"expires_at": "max"},
}

// localDeletes are the state tables whose deletions are not replicated.
// audit_log: each node numbers the entries itself (seq is local, the stable
// identity is id) and purges by its own retention, moving the anchor of each
// chain it verifies (see audit.purgeNode); a deletion copied from the peer
// would remove entries out of that order, or another entry altogether when
// it named a seq, and break the chain verification.
// history: each node purges by the same rule (see package history).
var localDeletes = map[string]bool{"audit_log": true, "history": true}

// ApplyState merges state rows received from the peer.
func (s *Store) ApplyState(ctx context.Context, rows []proto.StateRow) error {
	if len(rows) == 0 {
		return nil
	}
	return s.withApplying(ctx, true, func(tx *sql.Tx) error {
		var accept func(row map[string]any) bool
		for _, r := range rows {
			if r.Op == "touch" {
				if err := s.touch(ctx, tx, r); err != nil {
					return err
				}
				continue
			}
			t := s.state[r.Table]
			if t == nil {
				continue
			}
			row, err := decodeRow(r.Row)
			if err != nil {
				return err
			}
			if r.Op == "delete" {
				if localDeletes[t.name] || unionTables[t.name] {
					continue // sent by an older node
				}
				pk, err := t.pkArg(row[t.pk])
				if err != nil {
					return fmt.Errorf("state %s: %w", t.name, err)
				}
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), pk); err != nil {
					return err
				}
				continue
			}
			if t.name == "history" {
				if accept == nil {
					if accept, err = s.acceptHistory(ctx, tx); err != nil {
						return err
					}
				}
				if !accept(row) {
					continue
				}
			}
			if t.name == "audit_log" {
				// Append-only: keep the local numbering, ignore known entries
				// and those purged by their id.
				delete(row, "seq")
				var known bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit_log WHERE id = ?1)
					OR EXISTS (SELECT 1 FROM state_tombstones WHERE tbl = 'audit_log' AND pk = ?1)`, row["id"]).Scan(&known); err != nil {
					return err
				}
				if known {
					continue
				}
				if err := s.insertNoPK(ctx, tx, t, row); err != nil {
					return err
				}
				continue
			}
			if t.name == "sessions" {
				if ok, err := s.acceptSession(ctx, tx, row); err != nil {
					return fmt.Errorf("state %s: %w", t.name, err)
				} else if !ok {
					continue
				}
			}
			if err := s.mergeUpsert(ctx, tx, t, row); err != nil {
				return fmt.Errorf("state %s: %w", t.name, err)
			}
		}
		return nil
	})
}

// acceptSession checks a session sent by the peer. One deleted here never
// comes back. One unknown on the primary, opened on the peer without knowing
// the last reset of its account (password, role, second factors,
// deactivation), missed the revocation that came with it: it is kept revoked,
// and sent back so.
//
// Each reset numbers the account (users.sessions_gen) and a session carries
// the number its node knew (user_gen): the clocks do not matter. They are only
// compared for an account not reset since the numbers exist.
func (s *Store) acceptSession(ctx context.Context, tx *sql.Tx, row map[string]any) (bool, error) {
	var gone, known, primary bool
	id := row["id_hash"]
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM state_tombstones WHERE tbl = 'sessions' AND pk = ?1),
		EXISTS (SELECT 1 FROM sessions WHERE id_hash = ?1), record = 1 FROM repl_state WHERE id = 1`, id).Scan(&gone, &known, &primary); err != nil || gone {
		return false, err
	}
	if known || !primary || row["revoked_at"] != nil {
		return true, nil
	}
	var changed int64
	var gen, kept string
	err := tx.QueryRowContext(ctx, `SELECT sessions_gen, sessions_kept, max(password_changed_at, updated_at) FROM users WHERE id = ?`, row["user_id"]).
		Scan(&gen, &kept, &changed)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil // removed with the orphans
	}
	if err != nil {
		return false, err
	}
	opened, _ := row["user_gen"].(string) // absent: older version
	created, dated := intOf(row["created_at"])
	switch {
	case kept != "" && row["public_id"] == kept:
		return true, nil
	case opened != gen:
	case gen != "" || dated && created >= changed:
		return true, nil
	}
	row["revoked_at"] = time.Now().UnixMilli()
	b, err := json.Marshal(row)
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state_outbox(tbl, op, row) VALUES ('sessions', 'upsert', ?)`, string(b))
	return true, err
}

// touch merges the local columns of a config row (the larger value wins;
// a row unknown here is ignored).
func (s *Store) touch(ctx context.Context, tx *sql.Tx, r proto.StateRow) error {
	t := s.byName[r.Table]
	if t == nil || len(t.local) == 0 {
		return nil
	}
	row, err := decodeRow(r.Row)
	if err != nil {
		return err
	}
	pk, err := t.pkArg(row[t.pk])
	if err != nil {
		return err
	}
	for c := range t.local {
		v, ok := row[c]
		if !ok || v == nil {
			continue
		}
		v, err := t.colArg(c, v)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = CASE WHEN %s IS NULL OR %s < ? THEN ? ELSE %s END WHERE %s = ?`,
			t.name, c, c, c, c, t.pk), v, v, pk); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) insertNoPK(ctx context.Context, tx *sql.Tx, t *table, row map[string]any) error {
	var cols, marks []string
	var args []any
	for _, c := range t.cols {
		v, ok := row[c.name]
		if !ok {
			continue
		}
		if n, ok := v.(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				v = i
			}
		}
		cols, marks, args = append(cols, c.name), append(marks, "?"), append(args, v)
	}
	_, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s(%s) VALUES (%s)`, t.name, strings.Join(cols, ", "), strings.Join(marks, ", ")), args...)
	return err
}

func (s *Store) mergeUpsert(ctx context.Context, tx *sql.Tx, t *table, row map[string]any) error {
	var cols, marks, sets []string
	var args []any
	rules := mergeRules[t.name]
	for _, c := range t.cols {
		v, ok := row[c.name]
		if !ok {
			continue
		}
		if n, ok := v.(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				v = i
			}
		}
		if s, ok := v.(string); ok && c.blob {
			b, err := hex.DecodeString(s)
			if err != nil {
				return err
			}
			v = b
		}
		cols, marks, args = append(cols, c.name), append(marks, "?"), append(args, v)
		if c.name == t.pk {
			continue
		}
		switch rules[c.name] {
		case "max":
			sets = append(sets, fmt.Sprintf("%s = CASE WHEN excluded.%s IS NULL THEN %s.%s WHEN %s.%s IS NULL THEN excluded.%s ELSE max(%s.%s, excluded.%s) END",
				c.name, c.name, t.name, c.name, t.name, c.name, c.name, t.name, c.name, c.name))
		case "keep":
			sets = append(sets, fmt.Sprintf("%s = COALESCE(%s.%s, excluded.%s)", c.name, t.name, c.name, c.name))
		case "first":
			sets = append(sets, fmt.Sprintf("%s = CASE WHEN %s.%s = '' THEN excluded.%s ELSE %s.%s END", c.name, t.name, c.name, c.name, t.name, c.name))
		default:
			sets = append(sets, c.name+" = excluded."+c.name)
		}
	}
	q := fmt.Sprintf(`INSERT INTO %s(%s) VALUES (%s) ON CONFLICT(%s) DO UPDATE SET %s`, t.name, strings.Join(cols, ", "),
		strings.Join(marks, ", "), t.pk, strings.Join(sets, ", "))
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Equal compares two snapshots' rows (tests).
func Equal(a, b *proto.Snapshot) bool {
	ja, _ := json.Marshal(a.Tables)
	jb, _ := json.Marshal(b.Tables)
	return bytes.Equal(ja, jb)
}

// Export returns all configuration rows by table (for backups). The
// cluster history (epochs) is left out.
func (s *Store) Export(ctx context.Context) (map[string][]map[string]any, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	delete(snap.Tables, "epochs")
	return snap.Tables, nil
}

// ConfigTableNames lists the restorable tables, parents first.
func (s *Store) ConfigTableNames() []string {
	var out []string
	for _, t := range s.config {
		if t.name != "epochs" {
			out = append(out, t.name)
		}
	}
	return out
}

// Restore replaces the configuration with tables (from a backup) in one
// transaction. Changes are journaled like any local write, so a secondary
// follows. Unknown columns are ignored, missing ones keep their default.
// extra runs inside the same transaction (to store the data key).
//
// A row kept in place may hold a UNIQUE value (address of a reservation,
// user name...) that the backup gives to another row: it is deleted first
// and re-created from the backup with its own values. Foreign keys are not
// checked during the swap, so such a row keeps its children (leases of a
// scope...); rows whose parent is really gone are deleted at the end, as
// the cascade would have done.
func (s *Store) Restore(ctx context.Context, tables map[string][]map[string]any, extra func(*sql.Tx) error) error {
	return s.restore(ctx, tables, extra, true)
}

// CheckRestore runs Restore and rolls it back: the dry run of a restore
// fails exactly when the restore would.
func (s *Store) CheckRestore(ctx context.Context, tables map[string][]map[string]any, extra func(*sql.Tx) error) error {
	return s.restore(ctx, tables, extra, false)
}

var errRollback = errors.New("rollback")

func (s *Store) restore(ctx context.Context, tables map[string][]map[string]any, extra func(*sql.Tx) error, commit bool) error {
	err := s.withConnTx(ctx, true, false, func(tx *sql.Tx) error {
		for i := len(s.config) - 1; i >= 0; i-- {
			t := s.config[i]
			if t.name == "epochs" {
				continue
			}
			keep := map[string]bool{}
			for _, r := range tables[t.name] {
				keep[fmt.Sprint(r[t.pk])] = true
			}
			where := ""
			if t.filter != "" {
				where = " WHERE " + t.filter
			}
			rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT CAST(%s AS TEXT) FROM %s%s`, t.pk, t.name, where))
			if err != nil {
				return err
			}
			var del []string
			for rows.Next() {
				var k string
				if err := rows.Scan(&k); err != nil {
					rows.Close()
					return err
				}
				if !keep[k] {
					del = append(del, k)
				}
			}
			rows.Close()
			for _, k := range del {
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), k); err != nil {
					return fmt.Errorf("%s: %w", t.name, err)
				}
			}
		}
		for _, t := range s.config {
			if t.name == "epochs" {
				continue
			}
			done := map[string]bool{}
			for _, r := range tables[t.name] {
				if err := s.freeUnique(ctx, tx, t, r, done); err != nil {
					return fmt.Errorf("%s: %w", t.name, err)
				}
				if err := resetMissing(ctx, tx, t, r); err != nil {
					return fmt.Errorf("%s: %w", t.name, err)
				}
				if err := s.upsert(ctx, tx, t, r); err != nil {
					return fmt.Errorf("%s: %w", t.name, err)
				}
				done[fmt.Sprint(r[t.pk])] = true
			}
		}
		if extra != nil {
			if err := extra(tx); err != nil {
				return err
			}
		}
		if err := s.cleanOrphans(ctx, tx); err != nil {
			return err
		}
		if !commit {
			return errRollback
		}
		return nil
	})
	if errors.Is(err, errRollback) {
		return nil
	}
	return err
}

// keptByRestore are the columns that keep their current value when the backup,
// made by an earlier version, does not have them: their default would widen an
// access, or let sessions ended since come back.
var keptByRestore = map[string][]string{
	"users":      {"sessions_gen", "sessions_kept"},
	"api_tokens": {"zones", "created_via", "limits"},
	"zones":      {"transfer"},
	"tsig_keys":  {"usage"},
}

// resetMissing gives their default to the columns of a row kept in place that
// the backup does not have. Left as they are, they would mix two
// configurations: a record of the backup limited to a view created since, that
// the restore removes, would be given to nobody.
func resetMissing(ctx context.Context, tx *sql.Tx, t *table, row map[string]any) error {
	var sets []string
	for _, c := range t.cols {
		if _, ok := row[c.name]; !ok && c.def != "" && !t.local[c.name] && !slices.Contains(keptByRestore[t.name], c.name) {
			sets = append(sets, c.name+" = "+c.def)
		}
	}
	if len(sets) == 0 {
		return nil
	}
	pk, err := t.pkArg(row[t.pk])
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s WHERE %s = ?`, t.name, strings.Join(sets, ", "), t.pk), pk)
	return err
}

// freeUnique deletes the rows of t, other than r, that hold one of r's
// UNIQUE values. A deleted row that the backup also has is re-created when
// its turn comes; one already restored means the backup (or snapshot) has a
// duplicate.
func (s *Store) freeUnique(ctx context.Context, tx *sql.Tx, t *table, r map[string]any, done map[string]bool) error {
	pk := fmt.Sprint(r[t.pk])
	for _, cols := range t.uniques {
		var conds []string
		var args []any
		for _, c := range cols {
			v, ok := r[c]
			if !ok || v == nil {
				conds = nil
				break
			}
			v, err := t.colArg(c, v)
			if err != nil {
				return err
			}
			conds = append(conds, c+" = ?")
			args = append(args, v)
		}
		if conds == nil {
			continue // NULLs never conflict; unknown column keeps its default
		}
		where := strings.Join(conds, " AND ") + fmt.Sprintf(" AND CAST(%s AS TEXT) <> ?", t.pk)
		args = append(args, pk)
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT CAST(%s AS TEXT) FROM %s WHERE %s`, t.pk, t.name, where), args...)
		if err != nil {
			return err
		}
		var other []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return err
			}
			other = append(other, k)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, k := range other {
			if done[k] {
				return fmt.Errorf("UNIQUE constraint failed: %s.%s (rows %s and %s of the received data)", t.name, strings.Join(cols, ", "), k, pk)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, t.name, t.pk), k); err != nil {
				return err
			}
		}
	}
	return nil
}

// colArg converts a value of a row JSON to the type of column c.
func (t *table) colArg(c string, v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		return x.Float64()
	case string:
		for _, col := range t.cols {
			if col.name == c && col.blob {
				return hex.DecodeString(x)
			}
		}
	}
	return v, nil
}
