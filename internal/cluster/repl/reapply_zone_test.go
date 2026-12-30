package repl

import (
	"context"
	"errors"
	"testing"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/store"
)

const (
	insZone = `INSERT INTO zones(id, name, kind, ttl, soa_primary_ns, soa_admin_email, soa_refresh, soa_retry, soa_expire, soa_minimum, serial, created_at, updated_at, dnssec_enabled)
		VALUES ('z1', 'a.lan', 'primary', 77, 'ns', 'a', 1, 1, 1, 1, ?, 1, 1, ?)`
	insRecord = `INSERT INTO records(id, zone_id, name, type, data, created_at, updated_at) VALUES ('r1', 'z1', 'x', 'A', '{"ip":"10.0.0.1"}', 1, 1)`
	insKey    = `INSERT INTO dnssec_keys(id, zone_id, role, algorithm, key_tag, public, private_enc, state, created_at, active_at)
		VALUES ('k1', 'z1', 'ksk', 13, 1, 'p', 'x', 'active', 1, 1)`
)

// lostSince returns what stmts wrote on a former primary that had the zone.
func lostSince(t *testing.T, signed int, stmts ...string) []proto.Change {
	t.Helper()
	ctx := context.Background()
	db, s := node(t)
	exec(t, db, insZone, 2026122701, signed)
	if signed == 1 {
		exec(t, db, insKey)
	}
	base, err := s.ChangesAfter(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range stmts {
		exec(t, db, q)
	}
	lost, err := s.ChangesAfter(ctx, base[len(base)-1].Seq)
	if err != nil || len(lost) != len(stmts) {
		t.Fatal(lost, err)
	}
	return lost
}

// reapplyWays are the two ways to apply everything: on the primary itself, or
// on the primary for the other node.
var reapplyWays = map[string]func(t *testing.T, s *Store, db *store.DB, lost []proto.Change) error{
	"here": func(t *testing.T, s *Store, db *store.DB, lost []proto.Change) error {
		lose(t, s, db, lost)
		_, err := s.ReapplyAll(context.Background())
		return err
	},
	"for the other node": func(_ *testing.T, s *Store, _ *store.DB, lost []proto.Change) error {
		return s.ApplyLocalBatch(context.Background(), lost)
	},
}

// A lost record brings the row of its zone: what the primary did with the zone
// since then stays.
func TestReapplyKeepsZoneSerialAndDNSSEC(t *testing.T) {
	lost := lostSince(t, 0, insRecord, `UPDATE zones SET serial = 2026122702 WHERE id = 'z1'`)
	for name, reapply := range reapplyWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			exec(t, db, insZone, 2026122709, 1)
			exec(t, db, insKey)
			if err := reapply(t, s, db, lost); err != nil {
				t.Fatal(err)
			}
			if n := count(db, `SELECT COUNT(*) FROM records WHERE id = 'r1'`); n != 1 {
				t.Error("record not applied again")
			}
			if n := count(db, `SELECT serial FROM zones WHERE id = 'z1'`); n <= 2026122709 {
				t.Errorf("serial went back: %d after 2026122709", n)
			}
			if n := count(db, `SELECT dnssec_enabled FROM zones WHERE id = 'z1'`); n != 1 {
				t.Error("the zone is no longer signed")
			}
		})
	}
}

// A lost "stop signing" still goes to its end: no signed zone without a key.
func TestReapplyStopSigning(t *testing.T) {
	lost := lostSince(t, 1, `DELETE FROM dnssec_keys WHERE zone_id = 'z1'`, `UPDATE zones SET dnssec_enabled = 0 WHERE id = 'z1'`)
	db, s := node(t)
	exec(t, db, insZone, 2026122701, 1)
	exec(t, db, insKey)
	if err := reapplyWays["here"](t, s, db, lost); err != nil {
		t.Fatal(err)
	}
	if n := count(db, `SELECT dnssec_enabled + (SELECT COUNT(*) FROM dnssec_keys) FROM zones WHERE id = 'z1'`); n != 0 {
		t.Error("the zone is still signed, or still has its key")
	}
}

// The zone was deleted since: the journal has the record before the zone.
func TestReapplyRecordOfDeletedZone(t *testing.T) {
	lost := lostSince(t, 0, insRecord, `UPDATE zones SET serial = 2026122702 WHERE id = 'z1'`,
		`INSERT INTO settings(key, value, updated_at) VALUES ('dns', '{"cacheSize":7}', 1)`)
	for name, reapply := range reapplyWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			if err := reapply(t, s, db, lost); err != nil {
				t.Fatal(err)
			}
			if n := count(db, `SELECT (SELECT COUNT(*) FROM records) + (SELECT COUNT(*) FROM zones) + (SELECT COUNT(*) FROM settings WHERE key = 'dns')`); n != 3 {
				t.Errorf("%d rows of 3 applied", n)
			}
			// Without the zone, nothing is applied and the error says why.
			db, s = node(t)
			if err := reapply(t, s, db, lost[:1]); !errors.Is(err, ErrNoParent) {
				t.Errorf("record without its zone: %v", err)
			}
			if n := count(db, `SELECT COUNT(*) FROM records`); n != 0 {
				t.Error("record kept without its zone")
			}
			exec(t, db, `INSERT INTO settings(key, value, updated_at) VALUES ('after', '{}', 1)`) // the connection is still usable
		})
	}
}
