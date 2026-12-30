package repl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

// oneWays are the two ways to apply one change: on the primary itself, or on
// the primary for the other node.
var oneWays = map[string]func(t *testing.T, s *Store, db *store.DB, c proto.Change) error{
	"here": func(t *testing.T, s *Store, db *store.DB, c proto.Change) error {
		lose(t, s, db, []proto.Change{c})
		return s.Reapply(context.Background(), "c00")
	},
	"for the other node": func(_ *testing.T, s *Store, _ *store.DB, c proto.Change) error {
		return s.ApplyLocal(context.Background(), c)
	},
}

func addRecord(t *testing.T, db *store.DB, id, typ, data string) {
	t.Helper()
	exec(t, db, `INSERT INTO records(id, zone_id, name, type, data, created_at, updated_at) VALUES (?, 'z1', 'x', ?, ?, 1, 1)`, id, typ, data)
}

// all returns every change of a node.
func all(t *testing.T, s *Store) []proto.Change {
	t.Helper()
	ch, err := s.ChangesAfter(context.Background(), 0)
	if err != nil || len(ch) == 0 {
		t.Fatal(ch, err)
	}
	return ch
}

// A lost record follows the rules of a normal one, and the serial of its zone
// goes on: the servers that copy the zone look at nothing else.
func TestReapplyOneRecord(t *testing.T) {
	lost := lostSince(t, 0, insRecord)[0]
	for name, reapply := range oneWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			if err := reapply(t, s, db, lost); !errors.Is(err, ErrNoParent) || strings.Contains(err.Error(), "records") {
				t.Errorf("zone gone: %v", err)
			}

			db, s = node(t)
			exec(t, db, insZone, 2026122705, 0)
			if err := reapply(t, s, db, lost); err != nil {
				t.Fatal(err)
			}
			if n := count(db, `SELECT serial FROM zones`); n <= 2026122705 {
				t.Errorf("serial still %d", n)
			}

			db, s = node(t)
			exec(t, db, insZone, 2026122705, 0)
			addRecord(t, db, "r2", "CNAME", `{"target":"b.lan."}`)
			var c dnsconf.ErrConflict
			var v dnsconf.Validation
			if err := reapply(t, s, db, lost); !errors.As(err, &c) && !errors.As(err, &v) {
				t.Errorf("next to a CNAME: %v", err)
			}
			if n := count(db, `SELECT COUNT(*) FROM records`); n != 1 {
				t.Errorf("%d records on the name of a CNAME", n)
			}

			// Made again by hand since: nothing to add.
			db, s = node(t)
			exec(t, db, insZone, 2026122705, 0)
			addRecord(t, db, "r2", "A", `{"ip":"10.0.0.1"}`)
			if err := reapply(t, s, db, lost); err != nil {
				t.Fatal(err)
			}
			if n := count(db, `SELECT COUNT(*) FROM records`); n != 1 {
				t.Errorf("%d times the same record", n)
			}
		})
	}
}

// A deletion changes the zone too.
func TestReapplyDeletedRecordTouchesZone(t *testing.T) {
	db, s := node(t)
	exec(t, db, insZone, 2026122705, 0)
	exec(t, db, insRecord)
	if err := s.ApplyLocal(context.Background(), proto.Change{Table: "records", PK: "r1", Op: "delete"}); err != nil {
		t.Fatal(err)
	}
	if n := count(db, `SELECT COUNT(*) FROM records`); n != 0 {
		t.Error("record still there")
	}
	if n := count(db, `SELECT serial FROM zones`); n <= 2026122705 {
		t.Errorf("serial still %d", n)
	}
}

// Lost scopes do not overlap those of the primary, and a name already taken is
// said so, not as an error of the database.
func TestReapplyScope(t *testing.T) {
	fdb, former := node(t)
	scope(t, fdb, "s1", "LAN A")
	lost := all(t, former)
	for name, reapply := range reapplyWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			scope(t, db, "s2", "LAN B")
			var c dnsconf.ErrConflict
			if err := reapply(t, s, db, lost); !errors.As(err, &c) {
				t.Errorf("same network: %v", err)
			}
			db, s = node(t)
			scope(t, db, "s2", "LAN A")
			if err := reapply(t, s, db, lost); !errors.Is(err, ErrTaken) || strings.Contains(err.Error(), "UNIQUE") {
				t.Errorf("same name: %v", err)
			}
			if n := count(db, `SELECT COUNT(*) FROM dhcp_scopes`); n != 1 {
				t.Errorf("%d scopes", n)
			}
		})
	}
}

// A view still used by a record of the primary is not deleted.
func TestReapplyDeletedView(t *testing.T) {
	db, s := node(t)
	exec(t, db, insZone, 1, 0)
	exec(t, db, `INSERT INTO dns_views(id, name, networks, created_at, updated_at) VALUES ('v1', 'VPN', '["10.8.0.0/24"]', 1, 1)`)
	exec(t, db, insRecord)
	exec(t, db, `UPDATE records SET view_id = 'v1'`)
	del := proto.Change{Table: "dns_views", PK: "v1", Op: "delete"}
	var c dnsconf.ErrConflict
	if err := s.ApplyLocal(context.Background(), del); !errors.As(err, &c) {
		t.Errorf("view in use deleted: %v", err)
	}
	exec(t, db, `UPDATE records SET view_id = ''`)
	if err := s.ApplyLocal(context.Background(), del); err != nil {
		t.Error(err)
	}
}

// Only one certificate is in service, the one re-applied.
func TestReapplyCertificate(t *testing.T) {
	const ins = `INSERT INTO certificates(id, source, active, cert_pem, key_enc, not_after, created_at) VALUES (?, 'import', 1, ?, 'k', 1, 1)`
	fdb, former := node(t)
	exec(t, fdb, ins, "new", "NEW")
	lost := all(t, former)[0]
	for name, reapply := range oneWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			exec(t, db, ins, "old", "OLD")
			if err := reapply(t, s, db, lost); err != nil {
				t.Fatal(err)
			}
			if n := count(db, `SELECT COUNT(*) FROM certificates WHERE active = 1`); n != 1 {
				t.Errorf("%d certificates in service", n)
			}
			if n := count(db, `SELECT active FROM certificates WHERE id = 'new'`); n != 1 {
				t.Error("the certificate re-applied is not in service")
			}
		})
	}
}

// A deletion lost by the former primary follows the rules of one made by hand:
// what it deletes may be in use since.
func TestReapplyDeletionInUse(t *testing.T) {
	for name, reapply := range oneWays {
		t.Run(name, func(t *testing.T) {
			db, s := node(t)
			exec(t, db, `INSERT INTO tsig_keys(id, name, algorithm, secret_enc, usage, created_at, updated_at) VALUES ('k', 'k', 'hmac-sha256', 'x', 'transfer', 1, 1)`)
			exec(t, db, `INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('v', 20, 'IoT', 1, 1)`)
			exec(t, db, `INSERT INTO secondary_zones(id, name, primaries, tsig_key_id, created_at, updated_at) VALUES ('s', 'b.lan', '["10.0.0.1:53"]', 'k', 1, 1)`)
			scope(t, db, "s1", "LAN")
			exec(t, db, `UPDATE dhcp_scopes SET vlan_id = 20`)
			key, vlan := proto.Change{Table: "tsig_keys", PK: "k", Op: "delete"}, proto.Change{Table: "vlans", PK: "v", Op: "delete"}
			for _, c := range []proto.Change{key, vlan} {
				if err := reapply(t, s, db, c); err == nil || count(db, `SELECT COUNT(*) FROM `+c.Table) != 1 {
					t.Errorf("%s in use deleted: %v", c.Table, err)
				}
				exec(t, db, `DELETE FROM conflicts`)
			}
			exec(t, db, `DELETE FROM secondary_zones`)
			exec(t, db, `UPDATE dhcp_scopes SET vlan_id = NULL`)
			for _, c := range []proto.Change{key, vlan} {
				if err := reapply(t, s, db, c); err != nil || count(db, `SELECT COUNT(*) FROM `+c.Table) != 0 {
					t.Errorf("%s no longer used: %v", c.Table, err)
				}
				exec(t, db, `DELETE FROM conflicts`)
			}
		})
	}
}

// A replaced certificate makes two changes: the first one alone would leave
// none in service at the next start.
func TestReapplyHalfCertificate(t *testing.T) {
	const ins = `INSERT INTO certificates(id, source, active, cert_pem, key_enc, not_after, created_at) VALUES (?, 'import', 1, ?, 'k', 1, 1)`
	ctx := context.Background()
	fdb, former := node(t)
	exec(t, fdb, ins, "old", "OLD")
	base := all(t, former)
	exec(t, fdb, `UPDATE certificates SET active = 0`)
	exec(t, fdb, ins, "new", "NEW")
	lost, err := former.ChangesAfter(ctx, base[len(base)-1].Seq)
	if err != nil || len(lost) != 2 {
		t.Fatal(lost, err)
	}
	gone := proto.Change{Table: "certificates", PK: "old", Op: "delete"}
	for name, reapply := range oneWays {
		for _, c := range []proto.Change{lost[0], gone} {
			db, s := node(t)
			exec(t, db, ins, "old", "OLD")
			if err := reapply(t, s, db, c); !errors.Is(err, ErrNoCertificate) {
				t.Errorf("%s, %s: %v", name, c.Op, err)
			}
			if n := count(db, `SELECT COUNT(*) FROM certificates WHERE active = 1`); n != 1 {
				t.Errorf("%s, %s: %d certificates in service", name, c.Op, n)
			}
		}
	}
	db, s := node(t)
	exec(t, db, ins, "old", "OLD")
	if err := s.ApplyLocalBatch(ctx, lost); err != nil || count(db, `SELECT COUNT(*) FROM certificates WHERE active = 1 AND id = 'new'`) != 1 {
		t.Errorf("both: %v", err)
	}
}

// Over the limit, an expression would be listed but have no effect.
func TestReapplyExpressionOverLimit(t *testing.T) {
	const ins = `INSERT INTO block_rules(id, domain, kind, comment, created_at) VALUES (?, ?, 'deny', '', 1)`
	lost := lostSince(t, 0, `INSERT INTO block_rules(id, domain, kind, comment, created_at) VALUES ('lost', '/lost/', 'deny', '', 1)`)[0]
	for name, reapply := range oneWays {
		db, s := node(t)
		for i := range 99 {
			exec(t, db, ins, fmt.Sprint(i), fmt.Sprintf("/r%d/", i))
		}
		exec(t, db, ins, "plain", "plain.example")
		if err := reapply(t, s, db, lost); err != nil {
			t.Errorf("%s: the last place: %v", name, err)
		}
		exec(t, db, `UPDATE block_rules SET id = 'x', domain = '/x/' WHERE id = 'lost'`)
		exec(t, db, `DELETE FROM conflicts`)
		var c dnsconf.ErrConflict
		if err := reapply(t, s, db, lost); !errors.As(err, &c) {
			t.Errorf("%s: over the limit: %v", name, err)
		}
	}
}
