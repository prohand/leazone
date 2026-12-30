package repl

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/store"
)

func node(t *testing.T) (*store.DB, *Store) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func exec(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func sameConfig(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := context.Background()
	ha, ta, _ := a.Hashes(ctx)
	hb, tb, _ := b.Hashes(ctx)
	if ta != tb {
		for k := range ha {
			if ha[k] != hb[k] {
				t.Errorf("table %s differs", k)
			}
		}
		t.Fatal("configs differ")
	}
}

// seed writes a few config rows on db (as the primary would through the API).
func seed(t *testing.T, db *store.DB) {
	exec(t, db, `INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at)
		VALUES ('u1', 'admin', 'admin', 'h', X'00FF10', 0, 1, 1, 1)`)
	exec(t, db, `INSERT INTO zones(id, name, kind, ttl, soa_primary_ns, soa_admin_email, soa_refresh, soa_retry, soa_expire, soa_minimum, serial, created_at, updated_at)
		VALUES ('z1', 'maison.lan', 'primary', 3600, 'ns.maison.lan.', 'a@maison.lan', 1, 1, 1, 1, 1, 1, 1)`)
	exec(t, db, `INSERT INTO records(id, zone_id, name, type, data, created_at, updated_at) VALUES ('r1', 'z1', 'nas', 'A', '{"ip":"10.0.0.1"}', 1, 1)`)
	exec(t, db, `INSERT INTO records(id, zone_id, name, type, data, source, dhcp_owner, created_at, updated_at) VALUES ('r2', 'z1', 'pc', 'A', '{"ip":"10.0.0.2"}', 'dhcp', 'x', 1, 1)`)
	exec(t, db, `INSERT INTO settings(key, value, updated_at) VALUES ('dns', '{"cacheSize":100}', 1)`)
}

func TestIncrementalReplication(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	if err := b.SetRecording(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap"); err != nil {
		t.Fatal(err)
	}
	seed(t, adb)
	ch, _ := a.ChangesAfter(ctx, 0)
	for _, c := range ch {
		if c.Table == "records" && c.PK == "r2" {
			t.Fatal("DHCP record journaled as config")
		}
	}
	if err := b.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	// The blob column survived the round trip.
	var h []byte
	bdb.QueryRow(`SELECT webauthn_handle FROM users WHERE id = 'u1'`).Scan(&h)
	if len(h) != 3 || h[1] != 0xFF {
		t.Fatalf("blob: %x", h)
	}
	ea, sa, _ := a.Position(ctx)
	eb, sb, _ := b.Position(ctx)
	if ea != eb || sa != sb || ea != 1 {
		t.Fatalf("positions %d/%d vs %d/%d", ea, sa, eb, sb)
	}
	// Update + cascaded delete.
	exec(t, adb, `UPDATE settings SET value = '{"cacheSize":200}' WHERE key = 'dns'`)
	exec(t, adb, `DELETE FROM zones WHERE id = 'z1'`)
	ch, _ = a.ChangesAfter(ctx, sb)
	if err := b.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	var n int
	bdb.QueryRow(`SELECT COUNT(*) FROM records WHERE source = 'manual'`).Scan(&n)
	if n != 0 {
		t.Fatal("cascaded delete not replicated")
	}
	// Local writes on a follower are not journaled.
	exec(t, bdb, `INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('v1', 20, 'x', 1, 1)`)
	_, saNow, _ := a.Position(ctx)
	if _, sb2, _ := b.Position(ctx); sb2 != saNow {
		t.Fatalf("follower journaled a local write: %d", sb2)
	}
}

// A transaction is never sent in two parts: a follower would show a
// configuration that never existed, and may lose rows for good.
func TestChangesInWholeTransactions(t *testing.T) {
	ctx := context.Background()
	db, s := node(t)
	if err := s.BeginEpoch(ctx, 1, "A", "node1", "bootstrap"); err != nil {
		t.Fatal(err)
	}
	_, start, _ := s.Position(ctx)
	const count = 1200
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		for i := range count {
			if _, err := tx.Exec(`INSERT INTO settings(key, value, updated_at) VALUES (?, '"0123456789"', 1)`, fmt.Sprint("k", i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ch, err := s.ChangesAfter(ctx, start); err != nil || len(ch) != count {
		t.Fatalf("%d changes, %v", len(ch), err)
	}
	if ch, err := s.changesAfter(ctx, start, count, 1<<20); err != nil || len(ch) != count {
		t.Fatalf("at the limit: %d changes, %v", len(ch), err)
	}
	if _, err := s.changesAfter(ctx, start, count-1, 1<<20); !errors.Is(err, ErrTooManyChanges) {
		t.Fatalf("over the number: %v", err)
	}
	if _, err := s.changesAfter(ctx, start, count, 10*count); !errors.Is(err, ErrTooManyChanges) {
		t.Fatalf("over the size: %v", err)
	}
}

func TestSnapshotAndDivergence(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap")
	seed(t, adb)
	// B joins with a snapshot.
	snap, err := a.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b.SetRecording(ctx, false, 0)
	if err := b.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	_, sa, _ := a.Position(ctx)
	if _, sb, _ := b.Position(ctx); sb != sa {
		t.Fatalf("snapshot position %d, want %d", sb, sa)
	}
	if !b.Has(ctx, sa, 1) {
		t.Fatal("snapshot base not recognised")
	}

	// A writes one change that never reaches B, then dies; B becomes primary (epoch 2).
	exec(t, adb, `INSERT INTO forwarders(id, domain, position, protocol, address, port, created_at, updated_at) VALUES ('f-lost', '', 0, 'udp', '1.1.1.1', 53, 1, 1)`)
	if err := b.BeginEpoch(ctx, 2, "B", "node2", "failover"); err != nil {
		t.Fatal(err)
	}
	exec(t, bdb, `INSERT INTO forwarders(id, domain, position, protocol, address, port, created_at, updated_at) VALUES ('f-new', '', 0, 'udp', '9.9.9.9', 53, 1, 1)`)
	// A comes back: its last entry is not on B -> conflicts + snapshot.
	ea, saLast, _ := a.Position(ctx)
	if b.Has(ctx, saLast, ea) {
		t.Fatal("divergent entry reported as known")
	}
	ep, _ := b.Epochs(ctx)
	_, sbLast, _ := b.Position(ctx)
	if n, err := a.SaveConflicts(ctx, ep, sbLast); err != nil || n != 1 {
		t.Fatalf("conflicts: %d %v", n, err)
	}
	// A retry (snapshot download failed) does not duplicate them.
	if n, err := a.SaveConflicts(ctx, ep, sbLast); err != nil || n != 0 {
		t.Fatalf("conflicts saved twice: %d %v", n, err)
	}
	snap2, _ := b.Snapshot(ctx)
	a.SetRecording(ctx, false, 0)
	if err := a.ApplySnapshot(ctx, snap2); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	cs, _ := a.Conflicts(ctx)
	if len(cs) != 1 || cs[0].PK != "f-lost" {
		t.Fatalf("conflicts: %+v", cs)
	}
}

func TestStateMerge(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	for _, db := range []*store.DB{adb, bdb} {
		exec(t, db, `INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at)
			VALUES ('u1', 'admin', 'admin', 'h', X'01', 0, 1, 1, 1)`)
	}
	b.ClearOutbox(ctx)
	a.ClearOutbox(ctx)
	exec(t, adb, `INSERT INTO sessions(id_hash, public_id, user_id, auth_level, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent)
		VALUES ('s1', 'p1', 'u1', 'full', 'c', 1, 500, 9999, '1.2.3.4', 'ua')`)
	exec(t, adb, `INSERT INTO totp_usage(user_id, last_counter) VALUES ('u1', 42)`)
	exec(t, bdb, `INSERT INTO totp_usage(user_id, last_counter) VALUES ('u1', 50)`)
	_, rows, _ := a.Outbox(ctx, 100)
	if len(rows) != 2 {
		t.Fatalf("outbox: %+v", rows)
	}
	if err := b.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	var seen, counter int64
	bdb.QueryRow(`SELECT last_seen_at FROM sessions WHERE id_hash = 's1'`).Scan(&seen)
	bdb.QueryRow(`SELECT last_counter FROM totp_usage WHERE user_id = 'u1'`).Scan(&counter)
	if seen != 500 || counter != 50 {
		t.Fatalf("merge: seen=%d counter=%d (TOTP counter must keep the max: anti-replay)", seen, counter)
	}
	// Applied rows are not echoed back.
	if _, rows, _ := b.Outbox(ctx, 100); len(rows) != 1 { // only B's own totp insert
		t.Fatalf("echo: %+v", rows)
	}
}

// The signatures of the DNS updates reach the other node, which keeps them
// whatever is purged here. A node of an older version ignores them.
func TestUsedSignaturesShared(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	_, old := node(t)
	delete(old.state, "tsig_used")
	a.ClearOutbox(ctx)
	exec(t, adb, `INSERT INTO tsig_used(id, expires_at) VALUES ('h1', 1000), ('h2', 2000)`)
	exec(t, bdb, `INSERT INTO tsig_used(id, expires_at) VALUES ('h2', 3000)`)
	exec(t, adb, `DELETE FROM tsig_used WHERE id = 'h1'`)
	last, err := a.LastOutbox(ctx)
	if err != nil || last == 0 {
		t.Fatalf("last row: %d %v", last, err)
	}
	upTo, rows, _ := a.Outbox(ctx, 100)
	if len(rows) != 2 {
		t.Fatalf("outbox: %+v", rows)
	}
	for _, s := range []*Store{old, b} {
		if err := s.ApplyState(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}
	if count(bdb, `SELECT COUNT(*) FROM tsig_used WHERE id = 'h1' AND expires_at = 1000 OR id = 'h2' AND expires_at = 3000`) != 2 {
		t.Fatal("signatures not merged")
	}
	if p, err := a.OutboxPending(ctx, last); err != nil || !p {
		t.Fatalf("not sent yet: %v %v", p, err)
	}
	_ = a.AckOutbox(ctx, upTo[len(upTo)-1])
	if p, err := a.OutboxPending(ctx, last); err != nil || p {
		t.Fatalf("sent: %v %v", p, err)
	}
	// Full exchange, both ways.
	full, err := b.FullState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{old, a} {
		if err := s.ApplyFullState(ctx, full); err != nil {
			t.Fatal(err)
		}
	}
	if count(adb, `SELECT COUNT(*) FROM tsig_used`) != 2 {
		t.Fatal("signature lost by the full exchange")
	}
}

// Downgrading the schema must not leave replication triggers that name
// dropped tables or columns (every later write would fail).
func TestMigrateDownWithTriggers(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, _ := node(t) // migrated, triggers installed
	seed(t, db)
	if err := db.MigrateDown(ctx, 3, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	exec(t, db, `INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at, last_login_at)
		VALUES ('u2', 'bob', 'admin', 'h', X'02', 0, 1, 1, 1, 5)`)
	exec(t, db, `UPDATE records SET name = 'nas2' WHERE id = 'r1'`)
	if err := db.MigrateDown(ctx, 0, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, db); err != nil {
		t.Fatal(err)
	}
}

func TestInHistory(t *testing.T) {
	// Primary: single-node history (epoch 0) up to 10, epoch 3 from 11,
	// epoch 5 from 101, last seq 120.
	eps := []proto.EpochStart{{Epoch: 5, StartSeq: 101}, {Epoch: 3, StartSeq: 11}}
	cases := []struct {
		seq, epoch uint64
		in         bool
	}{
		{5, 0, true}, {5, 2, false}, {11, 3, true}, {100, 3, true},
		{96, 4, false},  // written alone in epoch 4, before the primary's next epoch
		{101, 3, false}, // past the point where the primary moved to epoch 5
		{120, 5, true}, {121, 5, false},
	}
	for _, c := range cases {
		if got := InHistory(eps, 120, c.seq, c.epoch); got != c.in {
			t.Errorf("seq %d epoch %d: %v, want %v", c.seq, c.epoch, got, c.in)
		}
	}
}

// Deleting a state row whose key is a BLOB (webauthn_usage) must work and
// be replicated: JSON cannot hold BLOB values, the key travels in hex.
func TestStateDeleteBlobKey(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	for _, db := range []*store.DB{adb, bdb} {
		exec(t, db, `INSERT INTO webauthn_usage(credential_id, sign_count, last_used_at) VALUES (X'00FF10', 3, 1)`)
	}
	a.ClearOutbox(ctx)
	exec(t, adb, `DELETE FROM webauthn_usage WHERE credential_id = X'00FF10'`)
	_, rows, _ := a.Outbox(ctx, 100)
	if len(rows) != 1 || rows[0].Op != "delete" {
		t.Fatalf("outbox: %+v", rows)
	}
	if err := b.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	var n int
	bdb.QueryRow(`SELECT COUNT(*) FROM webauthn_usage`).Scan(&n)
	if n != 0 {
		t.Fatal("blob-keyed delete not applied on the peer")
	}
}

func scope(t *testing.T, db *store.DB, id, name string) {
	exec(t, db, `INSERT INTO dhcp_scopes(id, name, network, range_start, range_end, lease_time, created_at, updated_at)
		VALUES (?, ?, '10.0.0.0/24', '10.0.0.100', '10.0.0.200', 3600, 1, 1)`, id, name)
}

func lease(t *testing.T, db *store.DB, scopeID, ip string) {
	exec(t, db, `INSERT INTO dhcp_leases(scope_id, ip, state, starts, ends) VALUES (?, ?, 'bound', 1, 9999999999999)`, scopeID, ip)
}

func count(db *store.DB, q string, args ...any) int {
	var n int
	db.QueryRow(q, args...).Scan(&n)
	return n
}

// A UNIQUE value that moved to another row since the backup (reservation
// addresses, scope names swapped) does not make the restore fail, and the
// dry run fails exactly when the restore would.
func TestRestoreUniqueMoved(t *testing.T) {
	ctx := context.Background()
	db, s := node(t)
	if err := s.BeginEpoch(ctx, 1, "A", "node1", "bootstrap"); err != nil {
		t.Fatal(err)
	}
	seed(t, db)
	scope(t, db, "s1", "lan")
	scope(t, db, "s2", "iot")
	lease(t, db, "s1", "10.0.0.150")
	lease(t, db, "s2", "10.0.0.151")
	exec(t, db, `INSERT INTO dhcp_reservations(id, scope_id, ip, created_at, updated_at) VALUES ('a', 's1', '10.0.0.10', 1, 1), ('b', 's1', '10.0.0.30', 1, 1)`)
	backup, err := s.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE dhcp_reservations SET ip = '10.0.0.20' WHERE id = 'a'`)
	exec(t, db, `UPDATE dhcp_reservations SET ip = '10.0.0.10' WHERE id = 'b'`)
	exec(t, db, `UPDATE dhcp_scopes SET name = 'tmp' WHERE id = 's1'`)
	exec(t, db, `UPDATE dhcp_scopes SET name = 'lan' WHERE id = 's2'`)
	exec(t, db, `UPDATE dhcp_scopes SET name = 'iot' WHERE id = 's1'`)
	exec(t, db, `UPDATE users SET username = 'old' WHERE id = 'u1'`)
	exec(t, db, `INSERT INTO users(id, username, role, password_hash, webauthn_handle, disabled, created_at, updated_at, password_changed_at)
		VALUES ('u2', 'admin', 'admin', 'h', X'02', 0, 1, 1, 1)`)
	// A follower in sync before the restore, with the same leases.
	fdb, f := node(t)
	f.SetRecording(ctx, false, 0)
	ch, _ := s.ChangesAfter(ctx, 0)
	if err := f.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	_, before, _ := s.Position(ctx)
	lease(t, fdb, "s1", "10.0.0.150")
	lease(t, fdb, "s2", "10.0.0.151")
	if err := s.CheckRestore(ctx, backup, nil); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if got := count(db, `SELECT COUNT(*) FROM dhcp_reservations WHERE id = 'a' AND ip = '10.0.0.20'`); got != 1 {
		t.Fatal("dry run changed the data")
	}
	if err := s.Restore(ctx, backup, nil); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if count(db, `SELECT COUNT(*) FROM dhcp_reservations WHERE (id = 'a' AND ip = '10.0.0.10') OR (id = 'b' AND ip = '10.0.0.30')`) != 2 ||
		count(db, `SELECT COUNT(*) FROM dhcp_scopes WHERE (id = 's1' AND name = 'lan') OR (id = 's2' AND name = 'iot')`) != 2 ||
		count(db, `SELECT COUNT(*) FROM users WHERE id = 'u1' AND username = 'admin'`) != 1 ||
		count(db, `SELECT COUNT(*) FROM users`) != 1 {
		t.Fatal("configuration not restored")
	}
	// Leases of the scopes kept in place survive (no cascade on the swap).
	if count(db, `SELECT COUNT(*) FROM dhcp_leases`) != 2 {
		t.Fatal("leases of the restored scopes lost")
	}
	// The follower applying the journal ends with the same configuration,
	// and keeps the leases too.
	ch, _ = s.ChangesAfter(ctx, before)
	if err := f.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, s, f)
	if count(fdb, `SELECT COUNT(*) FROM dhcp_leases`) != 2 {
		t.Fatal("follower lost the leases of the restored scopes")
	}
	// A scope removed by the restore takes its leases with it.
	scope(t, db, "s3", "guest")
	lease(t, db, "s3", "10.0.0.152")
	if err := s.Restore(ctx, backup, nil); err != nil {
		t.Fatal(err)
	}
	if count(db, `SELECT COUNT(*) FROM dhcp_leases WHERE scope_id = 's3'`) != 0 {
		t.Fatal("orphan leases left")
	}
	// A backup holding the same address twice fails in the dry run too.
	bad, _ := s.Export(ctx)
	for _, r := range bad["dhcp_reservations"] {
		r["ip"] = "10.0.0.99"
	}
	if err := s.CheckRestore(ctx, bad, nil); err == nil {
		t.Fatal("dry run accepted a backup that cannot be restored")
	}
	if err := s.Restore(ctx, bad, nil); err == nil {
		t.Fatal("restore of a duplicate accepted")
	}
	// A child whose parent is not in the backup is refused.
	bad, _ = s.Export(ctx)
	bad["dhcp_reservations"][0]["scope_id"] = "nope"
	if err := s.CheckRestore(ctx, bad, nil); err == nil {
		t.Fatal("dry run accepted an orphan reservation")
	}
}

// A new term never starts with an epoch at or below one already known: its
// entries would look older than the previous ones.
func TestBeginEpochRefusesStaleEpoch(t *testing.T) {
	ctx := context.Background()
	db, s := node(t)
	if err := s.BeginEpoch(ctx, 7, "A", "node1", "x"); err != nil {
		t.Fatal(err)
	}
	seed(t, db)
	for _, e := range []uint64{1, 7} {
		if err := s.BeginEpoch(ctx, e, "A", "node1", "x"); !errors.Is(err, ErrStaleEpoch) {
			t.Fatalf("epoch %d: %v", e, err)
		}
	}
	if e, _, _ := s.Position(ctx); e != 7 {
		t.Fatalf("journaling epoch changed by a refused term: %d", e)
	}
	var rec, ep int
	db.QueryRow(`SELECT record, epoch FROM repl_state`).Scan(&rec, &ep)
	if ep != 7 {
		t.Fatalf("repl_state epoch %d", ep)
	}
	if err := s.BeginEpoch(ctx, 8, "A", "node1", "x"); err != nil {
		t.Fatal(err)
	}
}

func auditRow(t *testing.T, db *store.DB, id string) {
	exec(t, db, `INSERT INTO audit_log(id, ts, node_id, actor, ip, action, target, result, details, prev_hash, hash)
		VALUES (?, 1, 'n', 'a', '', 'x', '', 'ok', '{}', '', ?)`, id, "h"+id)
}

// Audit entries are numbered locally (seq): a deletion is never replicated
// (each node purges by its own retention), and a deletion sent by an older
// node, naming a seq, does not remove another entry.
func TestAuditDeleteNotReplicated(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	auditRow(t, bdb, "local") // seq 1 on b
	auditRow(t, adb, "e1")
	auditRow(t, adb, "e2")
	_, rows, _ := a.Outbox(ctx, 100)
	if err := b.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	a.ClearOutbox(ctx)
	exec(t, adb, `DELETE FROM audit_log WHERE id = 'e1'`) // seq 1 on a
	if _, rows, _ := a.Outbox(ctx, 100); len(rows) != 0 {
		t.Fatalf("audit deletion queued for the peer: %+v", rows)
	}
	if err := b.ApplyState(ctx, []proto.StateRow{{Table: "audit_log", Op: "delete", Row: `{"seq":1}`}}); err != nil {
		t.Fatal(err)
	}
	if n := count(bdb, `SELECT COUNT(*) FROM audit_log`); n != 3 {
		t.Fatalf("audit entries on the peer: %d", n)
	}
}

// History entries may be large: a batch for the peer stays small, but always
// moves forward.
func TestOutboxBatchSize(t *testing.T) {
	ctx := context.Background()
	db, a := node(t)
	big := strings.Repeat("x", 3<<20)
	for _, id := range []string{"h1", "h2", "h3"} {
		exec(t, db, `INSERT INTO history(id, epoch, pos, ts, node_id, actor, ip, action, target, tables, rows, changes)
			VALUES('`+id+`', 0, 1, 1, 'n', 'a', '', 'x', '', '', 1, '`+big+`')`)
	}
	for i := range 3 {
		ids, rows, err := a.Outbox(ctx, 100)
		if err != nil || len(rows) != 1 {
			t.Fatalf("batch %d: %d rows, %v", i, len(rows), err)
		}
		if err := a.AckOutbox(ctx, ids[0]); err != nil {
			t.Fatal(err)
		}
	}
}

// Without a witness, two nodes cut from each other may both open epoch 5:
// their entries (seq, 5) differ although the numbers match. The opener of
// the epoch tells them apart, and the follower's entries become conflicts.
func TestSameEpochOtherNode(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	a.BeginEpoch(ctx, 4, "A", "node1", "bootstrap")
	seed(t, adb)
	snap, _ := a.Snapshot(ctx)
	b.SetRecording(ctx, false, 0)
	if err := b.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	// Split: both promote to epoch 5 and write one change each.
	if err := a.BeginEpoch(ctx, 5, "A", "node1", "split"); err != nil {
		t.Fatal(err)
	}
	if err := b.BeginEpoch(ctx, 5, "B", "node2", "split"); err != nil {
		t.Fatal(err)
	}
	exec(t, adb, `INSERT INTO forwarders(id, domain, position, protocol, address, port, created_at, updated_at) VALUES ('fa', '', 0, 'udp', '1.1.1.1', 53, 1, 1)`)
	exec(t, bdb, `INSERT INTO forwarders(id, domain, position, protocol, address, port, created_at, updated_at) VALUES ('fb', '', 0, 'udp', '9.9.9.9', 53, 1, 1)`)
	eb, sb, _ := b.Position(ctx)
	if !a.Has(ctx, sb, eb) {
		t.Fatal("test setup: same (seq, epoch) expected on both nodes")
	}
	if a.HasFrom(ctx, sb, eb, b.EpochNode(ctx, eb)) {
		t.Fatal("divergent entry of the same epoch number reported as known")
	}
	if !a.HasFrom(ctx, sb, eb, "A") || !a.HasFrom(ctx, sb, eb, "") {
		t.Fatal("own entry not recognised")
	}
	// b gives in: its change is kept as a conflict before the snapshot.
	ep, _ := a.Epochs(ctx)
	_, sa, _ := a.Position(ctx)
	if n, err := b.SaveConflicts(ctx, ep, sa); err != nil || n != 1 {
		t.Fatalf("conflicts: %d %v", n, err)
	}
	cs, _ := b.Conflicts(ctx)
	if len(cs) != 1 || cs[0].PK != "fb" {
		t.Fatalf("conflicts: %+v", cs)
	}
}

// Using an API token marks it (last_used_at) on the node that served the
// request: not a config change (no journal entry, same config hash, so a
// secondary stays "in sync"), but shipped to the peer as state.
func TestTokenUseIsNotConfig(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap")
	seed(t, adb)
	exec(t, adb, `INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at) VALUES ('t1', 'u1', 't', 'p', 'h', 'read', 1)`)
	b.SetRecording(ctx, false, 0)
	ch, _ := a.ChangesAfter(ctx, 0)
	if err := b.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	_, before, _ := a.Position(ctx)
	a.ClearOutbox(ctx)
	exec(t, adb, `UPDATE api_tokens SET last_used_at = 500 WHERE id = 't1'`)
	exec(t, bdb, `UPDATE api_tokens SET last_used_at = 400 WHERE id = 't1'`)
	if _, after, _ := a.Position(ctx); after != before {
		t.Fatal("token use journaled as a config change")
	}
	sameConfig(t, a, b)
	_, rows, _ := a.Outbox(ctx, 100)
	if len(rows) != 1 || rows[0].Op != "touch" {
		t.Fatalf("outbox: %+v", rows)
	}
	if err := b.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if n := count(bdb, `SELECT last_used_at FROM api_tokens WHERE id = 't1'`); n != 500 {
		t.Fatalf("last use on the peer: %d", n)
	}
	// Older value: the latest use is kept.
	if err := b.ApplyState(ctx, []proto.StateRow{{Table: "api_tokens", Op: "touch", Row: `{"id":"t1","last_used_at":100}`}}); err != nil {
		t.Fatal(err)
	}
	if n := count(bdb, `SELECT last_used_at FROM api_tokens WHERE id = 't1'`); n != 500 {
		t.Fatalf("last use went back: %d", n)
	}
	// Other changes of the token are still config.
	exec(t, adb, `UPDATE api_tokens SET revoked_at = 9 WHERE id = 't1'`)
	if _, after, _ := a.Position(ctx); after != before+1 {
		t.Fatal("token revocation not journaled")
	}
}

// State deleted on one node while the other was away (login guard reset,
// passkey removed...) does not come back with the full exchange, and is
// deleted on the other node, unless written there afterwards. Used TOTP
// counters and recovery codes are kept on both (anti-replay).
func TestFullExchangeKeepsDeletions(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	for _, db := range []*store.DB{adb, bdb} {
		exec(t, db, `INSERT INTO login_guard(key, failures, locked_until, updated_at) VALUES ('ip:1', 5, 9999, 100), ('ip:2', 5, 9999, 100)`)
		exec(t, db, `INSERT INTO webauthn_usage(credential_id, sign_count, last_used_at) VALUES (X'0A0B', 3, 100)`)
		exec(t, db, `INSERT INTO totp_usage(user_id, last_counter) VALUES ('u1', 42)`)
	}
	// b is away: a resets the guards, forgets the passkey and the TOTP.
	exec(t, adb, `DELETE FROM login_guard`)
	exec(t, adb, `DELETE FROM webauthn_usage`)
	exec(t, adb, `DELETE FROM totp_usage`)
	// Meanwhile b records a new failure for ip:2 (after the deletion).
	exec(t, bdb, `UPDATE login_guard SET failures = 6, updated_at = ? WHERE key = 'ip:2'`, time.Now().Add(time.Hour).UnixMilli())
	fa, err := a.FullState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := b.FullState(ctx)
	if err := a.ApplyFullState(ctx, fb); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyFullState(ctx, fa); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*store.DB{adb, bdb} {
		if count(db, `SELECT COUNT(*) FROM login_guard WHERE key = 'ip:1'`) != 0 {
			t.Fatal("login guard reset came back")
		}
		if count(db, `SELECT COUNT(*) FROM login_guard WHERE key = 'ip:2' AND failures = 6`) != 1 {
			t.Fatal("failure recorded after the reset lost")
		}
		if count(db, `SELECT COUNT(*) FROM webauthn_usage`) != 0 {
			t.Fatal("deleted passkey usage came back")
		}
		if count(db, `SELECT COUNT(*) FROM totp_usage WHERE last_counter = 42`) != 1 {
			t.Fatal("used TOTP counter forgotten (replay)")
		}
	}
}

func TestDismissAll(t *testing.T) {
	db, s := node(t)
	ctx := context.Background()
	for i, st := range []string{"pending", "pending", "reapplied", "pending"} {
		exec(t, db, `INSERT INTO conflicts(id, epoch, seq, tbl, pk, op, row, detected_at, status) VALUES (?, 1, ?, 'zones', 'z', 'upsert', NULL, 1, ?)`,
			fmt.Sprint("c", i), i+1, st)
	}
	n, err := s.DismissAll(ctx)
	if err != nil || n != 3 {
		t.Fatalf("DismissAll: %d %v", n, err)
	}
	var pending, reapplied int
	_ = db.QueryRow(`SELECT COUNT(*) FROM conflicts WHERE status = 'pending'`).Scan(&pending)
	_ = db.QueryRow(`SELECT COUNT(*) FROM conflicts WHERE status = 'reapplied'`).Scan(&reapplied)
	if pending != 0 || reapplied != 1 {
		t.Fatalf("pending %d, reapplied %d", pending, reapplied)
	}
	if n, _ := s.DismissAll(ctx); n != 0 {
		t.Fatalf("second DismissAll: %d", n)
	}
}

// All or none: a change that cannot be applied leaves everything pending.
func TestReapplyAllIsAtomic(t *testing.T) {
	db, s := node(t)
	ctx := context.Background()
	exec(t, db, `INSERT INTO conflicts(id, epoch, seq, tbl, pk, op, row, detected_at) VALUES ('a', 1, 1, 'vlans', 'v1', 'upsert', ?, 1)`,
		`{"id":"v1","vlan_id":3001,"name":"v1","created_at":1,"updated_at":1}`)
	exec(t, db, `INSERT INTO conflicts(id, epoch, seq, tbl, pk, op, row, detected_at) VALUES ('b', 1, 2, 'nosuchtable', 'x', 'upsert', '{}', 1)`)
	if _, err := s.ReapplyAll(ctx); err == nil || !strings.Contains(err.Error(), "nosuchtable") {
		t.Fatalf("want an error naming the failing change, got %v", err)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM vlans WHERE id = 'v1'`).Scan(&n)
	if n != 0 {
		t.Fatal("partial re-apply")
	}
	exec(t, db, `UPDATE conflicts SET status = 'dismissed' WHERE id = 'b'`)
	if k, err := s.ReapplyAll(ctx); err != nil || k != 1 {
		t.Fatalf("ReapplyAll: %d %v", k, err)
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM vlans WHERE id = 'v1'`).Scan(&n)
	if n != 1 {
		t.Fatal("not applied")
	}
}

// DHCP classes, boot settings, "known clients only" and per-reservation
// options (migration 0007) are config: journaled and in snapshots.
func TestDHCPClassesReplicate(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	if err := b.SetRecording(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap"); err != nil {
		t.Fatal(err)
	}
	scope(t, adb, "s1", "LAN")
	exec(t, adb, `UPDATE dhcp_scopes SET classes = '[{"name":"UEFI","arch":[7]}]', known_clients_only = 1, boot_file = 'pxelinux.0',
		next_server = '10.0.0.5' WHERE id = 's1'`)
	exec(t, adb, `INSERT INTO dhcp_reservations(id, scope_id, mac, ip, boot_file, options, created_at, updated_at)
		VALUES ('r1', 's1', '02:00:00:00:00:01', '10.0.0.10', 'x.efi', '[{"code":150,"type":"ip","value":"10.0.0.6"}]', 1, 1)`)
	exec(t, adb, `INSERT INTO dhcp6_scopes(id, name, network, range_start, range_end, preferred, valid, created_at, updated_at)
		VALUES ('v6', 'LAN6', 'fd00::/64', 'fd00::100', 'fd00::1ff', 100, 200, 1, 1)`)
	exec(t, adb, `INSERT INTO dhcp6_reservations(id, scope_id, ip, duid, created_at, updated_at) VALUES ('r6', 'v6', 'fd00::10', '00:04:01', 1, 1)`)
	ch, _ := a.ChangesAfter(ctx, 0)
	if err := b.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	if count(bdb, `SELECT COUNT(*) FROM dhcp6_reservations r JOIN dhcp6_scopes s ON s.id = r.scope_id WHERE r.duid = '00:04:01'`) != 1 {
		t.Fatal("DHCPv6 configuration not replicated")
	}
	if count(bdb, `SELECT COUNT(*) FROM dhcp_scopes WHERE known_clients_only = 1 AND classes LIKE '%UEFI%' AND next_server = '10.0.0.5'`) != 1 ||
		count(bdb, `SELECT COUNT(*) FROM dhcp_reservations WHERE boot_file = 'x.efi' AND options LIKE '%150%'`) != 1 {
		t.Fatal("new DHCP columns not replicated")
	}
	snap, err := a.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rows := snap.Tables["dhcp_scopes"]
	if len(rows) != 1 || rows[0]["classes"] == nil || rows[0]["known_clients_only"] == nil {
		t.Fatal("classes missing from the snapshot")
	}
}

// A UNIQUE value that moved to another row on the primary (reservation
// addresses) does not make the snapshot fail on a secondary that still has
// the old rows; extra shares the transaction.
func TestSnapshotUniqueMoved(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	a.BeginEpoch(ctx, 1, "A", "node1", "bootstrap")
	b.SetRecording(ctx, false, 0)
	seed(t, adb)
	scope(t, adb, "s1", "lan")
	exec(t, adb, `INSERT INTO dhcp_reservations(id, scope_id, ip, created_at, updated_at) VALUES ('a', 's1', '10.0.0.10', 1, 1), ('b', 's1', '10.0.0.11', 1, 1)`)
	snap, _ := a.Snapshot(ctx)
	if err := b.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	lease(t, bdb, "s1", "10.0.0.150")
	exec(t, adb, `UPDATE dhcp_reservations SET ip = '10.0.0.12' WHERE id = 'b'`)
	exec(t, adb, `UPDATE dhcp_reservations SET ip = '10.0.0.11' WHERE id = 'a'`)
	snap, _ = a.Snapshot(ctx)
	_, before, _ := b.Hashes(ctx)
	if err := b.ApplySnapshot(ctx, snap, func(*sql.Tx) error { return errors.New("no") }); err == nil {
		t.Fatal("error of extra ignored")
	}
	if _, after, _ := b.Hashes(ctx); after != before {
		t.Fatal("snapshot not rolled back")
	}
	if err := b.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	sameConfig(t, a, b)
	if count(bdb, `SELECT COUNT(*) FROM dhcp_leases`) != 1 {
		t.Fatal("lease of an unchanged scope lost")
	}
}

// A transaction without foreign key checks that is cancelled gives its
// connection back with the checks on: otherwise a later delete on that
// connection does not cascade.
func TestCancelledApplyKeepsForeignKeys(t *testing.T) {
	db, s := node(t)
	bg := context.Background()
	db.SetMaxOpenConns(1) // the connection checked is the one used
	for i := range 60 {
		ctx, cancel := context.WithCancel(bg)
		time.AfterFunc(time.Duration(200+i*20)*time.Microsecond, cancel)
		err := s.withApplying(ctx, true, func(tx *sql.Tx) error {
			for {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
					return err
				}
			}
		})
		cancel()
		if err == nil {
			t.Fatal("cancelled transaction committed")
		}
		if count(db, `PRAGMA foreign_keys`) != 1 {
			t.Fatalf("round %d: foreign key checks left off", i)
		}
	}
	if count(db, `SELECT applying FROM repl_state`) != 0 {
		t.Fatal("cancelled transaction not rolled back")
	}
}

// Hashes reads the tables again after any change of a config row, journaled
// or not: a hash kept too long could hand the primary role to a node whose
// configuration differs.
func TestHashesNeverStale(t *testing.T) {
	ctx := context.Background()
	db, s := node(t)
	pdb, primary := node(t)
	primary.BeginEpoch(ctx, 1, "A", "node1", "bootstrap")
	seed(t, pdb)
	last := ""
	check := func(what string, changed bool) {
		t.Helper()
		tables, all, err := s.Hashes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fresh := &Store{db: db, config: s.config} // nothing kept
		ft, fa, err := fresh.Hashes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if all != fa || !maps.Equal(tables, ft) {
			t.Fatalf("%s: stale hash", what)
		}
		if changed != (all != last) {
			t.Fatalf("%s: hash changed: %v", what, all != last)
		}
		last = all
	}
	check("empty", true)
	seed(t, db)
	check("journaled writes", true)
	s.SetRecording(ctx, false, 0)
	exec(t, db, `UPDATE zones SET ttl = 7 WHERE id = 'z1'`)
	check("write on a secondary", true)
	other, err := store.Open(db.Path)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, other, `UPDATE settings SET value = '{}' WHERE key = 'dns'`)
	other.Close()
	check("write of another process", true)
	exec(t, db, `UPDATE records SET source = 'dhcp' WHERE id = 'r1'`)
	check("row out of the filter", true)
	exec(t, db, `UPDATE records SET source = 'manual' WHERE id = 'r1'`)
	check("row back in the filter", true)
	exec(t, db, `DELETE FROM zones WHERE id = 'z1'`)
	check("delete, with cascade", true)
	ch, _ := primary.ChangesAfter(ctx, 0)
	if err := s.ApplySnapshot(ctx, &proto.Snapshot{}); err != nil {
		t.Fatal(err)
	}
	check("empty snapshot", true)
	if err := s.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
	check("changes of the primary", true)
	sameConfig(t, primary, s)
	snap, _ := primary.Snapshot(ctx)
	snap.Tables["zones"][0]["ttl"] = 8 // same position, other content
	if err := s.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	check("snapshot at the same position", true)
	tables, _ := s.Export(ctx)
	tables["zones"][0]["ttl"] = 9
	if err := s.CheckRestore(ctx, tables, nil); err != nil {
		t.Fatal(err)
	}
	check("dry run of a restore", false)
	if err := s.Restore(ctx, tables, nil); err != nil {
		t.Fatal(err)
	}
	check("restore", true)

	// What is not config does not make it read again.
	rev := s.hashRev
	exec(t, db, `UPDATE records SET data = '{"ip":"10.0.0.3"}' WHERE id = 'r2'`)
	auditRow(t, db, "a1")
	check("state", false)
	if s.hashRev != rev {
		t.Fatal("tables read again without a config change")
	}
}

// A full exchange leaves out the audit and history entries already here,
// and only those.
func TestFullExchangeSkipsKnownEntries(t *testing.T) {
	ctx := context.Background()
	adb, a := node(t)
	bdb, b := node(t)
	b.SetRecording(ctx, false, 0) // secondary
	entry := func(db *store.DB, id, target string) {
		exec(t, db, `INSERT INTO history(id, epoch, pos, ts, node_id, actor, ip, action, target, tables, rows, changes)
			VALUES (?, 1, 1, 1, 'A', 'a', '', 'x', ?, ',zones,', 1, '[]')`, id, target)
	}
	for _, id := range []string{"x1", "x2"} {
		auditRow(t, adb, id)
		entry(adb, id, "t")
	}
	auditRow(t, bdb, "own") // the same entries have another seq on b
	auditRow(t, bdb, "x1")
	entry(bdb, "x1", "t")
	entry(bdb, "x2", "old") // same entry, other content: taken from a
	rows, err := a.FullState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	known, err := b.knownRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	left := 0
	for _, r := range rows {
		if !known(r) {
			left++
		}
	}
	if len(rows) != 4 || left != 2 {
		t.Fatalf("%d rows of %d to apply", left, len(rows))
	}
	if err := b.ApplyFullState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if count(bdb, `SELECT COUNT(*) FROM audit_log`) != 3 || count(bdb, `SELECT COUNT(*) FROM history WHERE target = 't'`) != 2 {
		t.Fatal("entries of the peer missing")
	}
}

// A backup of an earlier version does not have the columns added since: they
// go back to their default, except those that limit an access.
func TestRestoreOlderBackupResetsNewColumns(t *testing.T) {
	ctx := context.Background()
	db, s := node(t)
	exec(t, db, insZone, 1, 0)
	exec(t, db, insRecord)
	scope(t, db, "s1", "lan")
	backup, err := s.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for table, cols := range map[string][]string{"zones": {"dnssec_enabled", "transfer"}, "records": {"view_id"}, "dhcp_scopes": {"boot_file"}} {
		for _, c := range cols {
			if _, ok := backup[table][0][c]; !ok {
				t.Fatalf("no column %s.%s", table, c)
			}
			delete(backup[table][0], c)
		}
	}
	exec(t, db, `INSERT INTO dns_views(id, name, networks, created_at, updated_at) VALUES ('v1', 'VPN', '["10.8.0.0/24"]', 1, 1)`)
	exec(t, db, `UPDATE records SET view_id = 'v1'`)
	exec(t, db, `UPDATE dhcp_scopes SET boot_file = 'new.0'`)
	exec(t, db, `UPDATE zones SET dnssec_enabled = 1, transfer = '{"networks":["10.0.0.1/32"]}'`)
	if err := s.Restore(ctx, backup, nil); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM dns_views`:                         0,
		`SELECT COUNT(*) FROM records WHERE view_id = ''`:        1, // else given to nobody
		`SELECT COUNT(*) FROM dhcp_scopes WHERE boot_file = ''`:  1,
		`SELECT dnssec_enabled FROM zones`:                       0,
		`SELECT COUNT(*) FROM zones WHERE transfer LIKE '%/32%'`: 1,
	} {
		if n := count(db, q); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
	}
}
