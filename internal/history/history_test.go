package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/devices"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

type env struct {
	t    *testing.T
	db   *store.DB
	repl *repl.Store
	h    *Store
	dns  *dnsconf.Store
	dhcp *dhcpconf.Store
}

func newEnv(t *testing.T, node string) *env {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, dir, log); err != nil {
		t.Fatal(err)
	}
	r, err := repl.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, db: db, repl: r, h: New(db, r, node, log), dns: dnsconf.New(db), dhcp: dhcpconf.New(db)}
}

// act runs fn as one user action and returns the id of its entry.
func (e *env) act(action string, fn func(ctx context.Context) error) string {
	e.t.Helper()
	ctx := Begin(context.Background(), "alice", "10.0.0.1")
	if err := fn(ctx); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.h.Record(ctx, action, action)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) undo(req Request) (*Result, error) {
	return e.h.Undo(Begin(context.Background(), "bob", "10.0.0.2"), req)
}

func (e *env) mustUndo(req Request) *Result {
	e.t.Helper()
	req.Elevated = true
	res, err := e.undo(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *env) refused(req Request, want ...string) {
	e.t.Helper()
	req.Elevated = true
	_, err := e.undo(req)
	var c dnsconf.ErrConflict
	if !errors.As(err, &c) {
		e.t.Fatalf("got %v, want a conflict", err)
	}
	for _, w := range want {
		if !strings.Contains(c.Msg, w) {
			e.t.Errorf("message %q does not name %q", c.Msg, w)
		}
	}
}

func (e *env) zone(name string) *dnsconf.Zone {
	z, err := e.dns.ZoneByName(context.Background(), name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		e.t.Fatal(err)
	}
	return z
}

func (e *env) records(z *dnsconf.Zone) string {
	e.t.Helper()
	list, err := e.dns.Records(context.Background(), z.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, r := range list {
		out = append(out, r.Name+" "+r.Type+" "+r.Value)
	}
	return strings.Join(out, "|")
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) addZone(name string) (z *dnsconf.Zone, id string) {
	e.t.Helper()
	id = e.act("dns.zone.create", func(ctx context.Context) (err error) {
		z, err = e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: name})
		return err
	})
	return z, id
}

func (e *env) addA(z *dnsconf.Zone, name, ip string) (r *dnsconf.Record, id string) {
	e.t.Helper()
	id = e.act("dns.record.create", func(ctx context.Context) (err error) {
		r, err = e.dns.CreateRecord(ctx, z.ID, a(name, ip))
		return err
	})
	return r, id
}

func a(name, ip string) dnsconf.RecordInput {
	return dnsconf.RecordInput{Name: name, Type: "A", Data: dnsconf.RecordData{IP: ip}}
}

func scope(name, network, start, end string) dhcpconf.ScopeInput {
	off, vlan := false, 20
	return dhcpconf.ScopeInput{Name: name, Network: network, RangeStart: start, RangeEnd: end, DDNSEnabled: &off, VLANID: &vlan}
}

func TestUndoOneRecordAndRedo(t *testing.T) {
	e := newEnv(t, "n1")
	z, _ := e.addZone("lan.test")
	r, _ := e.addA(z, "www", "192.0.2.1")
	upd := e.act("dns.record.update", func(ctx context.Context) error {
		_, err := e.dns.UpdateRecord(ctx, z.ID, r.ID, a("www", "192.0.2.9"))
		return err
	})
	serial := e.zone("lan.test").Serial

	// The preview shows the change and makes none.
	prev, err := e.undo(Request{ID: upd, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(prev.Changes)
	if want := `[{"table":"records","label":"www.lan.test A","op":"update","fields":[{"name":"ip","before":"192.0.2.9","after":"192.0.2.1"}]}]`; string(b) != want {
		t.Errorf("preview %s", b)
	}
	if got := e.records(z); got != "www A 192.0.2.9" || e.count(`SELECT COUNT(*) FROM history_pending`) != 0 {
		t.Fatalf("the dry run changed something: %s", got)
	}

	res := e.mustUndo(Request{ID: upd})
	if got := e.records(z); got != "www A 192.0.2.1" {
		t.Errorf("after undo: %s", got)
	}
	if s := e.zone("lan.test").Serial; s <= serial {
		t.Errorf("serial %d did not move forward from %d", s, serial)
	}
	e.refused(Request{ID: upd}, "déjà annulée")

	// The undo is an entry: undone, it brings the change back and frees it.
	e.mustUndo(Request{ID: res.ID})
	if got := e.records(z); got != "www A 192.0.2.9" {
		t.Errorf("after redo: %s", got)
	}
	en, _, err := e.h.Get(context.Background(), upd)
	if err != nil || !en.Undoable || en.UndoneBy != nil {
		t.Errorf("entry after redo: %+v %v", en, err)
	}
	if u, _, _ := e.h.Get(context.Background(), res.ID); u.UndoneBy == nil || u.Undid == nil || u.Undid.Action != "dns.record.update" {
		t.Errorf("undone undo: %+v", u)
	}
}

func TestZoneDeletionRestoresRecords(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, _ := e.addZone("lan.test")
	e.addA(z, "www", "192.0.2.1")
	e.addA(z, "mail", "192.0.2.2")
	// Signed, with a key: the key goes with the zone and must not be missed silently.
	if _, err := e.db.ExecContext(ctx, `UPDATE zones SET dnssec_enabled = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `INSERT INTO dnssec_keys(id, zone_id, role, algorithm, key_tag, public, private_enc, state, created_at)
		VALUES ('k', ?, 'ksk', 13, 1, 'p', 'SECRETKEY', 'active', 1)`, z.ID); err != nil {
		t.Fatal(err)
	}
	// A record of the DHCP is derived from the leases: not in the history.
	if err := e.dns.PutDHCPRecord(ctx, z.ID, "pc", "A", 300, dnsconf.RecordData{IP: "192.0.2.50"}, "o"); err != nil {
		t.Fatal(err)
	}
	before, serial := e.records(z), e.zone("lan.test").Serial
	del := e.act("dns.zone.delete", func(ctx context.Context) error { return e.dns.DeleteZone(ctx, z.ID) })
	en, _, _ := e.h.Get(ctx, del)
	if en.Rows != 3 {
		t.Errorf("%d rows in the entry, want 3", en.Rows)
	}
	res := e.mustUndo(Request{ID: del})
	back := e.zone("lan.test")
	if back == nil || back.ID != z.ID || back.Serial <= serial {
		t.Fatalf("zone %+v (serial was %d)", back, serial)
	}
	if got := e.records(back); got != strings.Replace(before, "|pc A 192.0.2.50", "", 1) {
		t.Errorf("records %q, before %q", got, before)
	}
	if e.count(`SELECT dnssec_enabled FROM zones`) != 0 {
		t.Error("the zone claims to be signed without keys")
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "DNSSEC") {
		t.Errorf("warnings %q", res.Warnings)
	}
	// Undoing the undo deletes the zone: confirmation of identity, as by hand.
	if _, err := e.undo(Request{ID: res.ID}); !errors.Is(err, ErrStepUp) || e.zone("lan.test") == nil {
		t.Errorf("deleted a zone without step-up: %v", err)
	}
	if p, err := e.undo(Request{ID: res.ID, DryRun: true}); err != nil || !p.StepUp {
		t.Errorf("preview %+v %v", p, err)
	}
}

func TestConflictsAreRefused(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, zid := e.addZone("lan.test")
	r, rid := e.addA(z, "www", "192.0.2.1")
	// The row changed since.
	upd := e.act("dns.record.update", func(ctx context.Context) error {
		_, err := e.dns.UpdateRecord(ctx, z.ID, r.ID, a("www", "192.0.2.2"))
		return err
	})
	e.refused(Request{ID: rid}, "www.lan.test A", "modifié depuis par alice")
	// The zone got records since.
	e.refused(Request{ID: zid}, "zone lan.test")
	if e.records(z) != "www A 192.0.2.2" {
		t.Error("a refused undo changed something")
	}
	// A deleted record cannot live with a CNAME added since.
	del := e.act("dns.record.delete", func(ctx context.Context) error { return e.dns.DeleteRecord(ctx, z.ID, r.ID) })
	e.refused(Request{ID: upd}, "supprimé depuis par alice")
	cname := dnsconf.RecordInput{Name: "www", Type: "CNAME", Data: dnsconf.RecordData{Target: "other.test."}}
	if _, err := e.dns.CreateRecord(ctx, z.ID, cname); err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: del}, "CNAME")
	// Its zone is gone.
	if err := e.dns.DeleteZone(ctx, z.ID); err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: del}, "sa zone n'existe plus")
	// The name of a deleted zone was taken by another one.
	z2, _ := e.addZone("lan.test")
	del2 := e.act("dns.zone.delete", func(ctx context.Context) error { return e.dns.DeleteZone(ctx, z2.ID) })
	e.addZone("lan.test")
	e.refused(Request{ID: del2}, "lan.test")
	// A zone signed since is not dropped with its keys.
	z3, id3 := e.addZone("signed.test")
	if _, err := e.db.ExecContext(ctx, `INSERT INTO dnssec_keys(id, zone_id, role, algorithm, key_tag, public, private_enc, state, created_at)
		VALUES ('k', ?, 'ksk', 13, 1, 'p', 's', 'active', 1)`, z3.ID); err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: id3}, "DNSSEC")
}

func TestScopeWithReservations(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	var sc *dhcpconf.Scope
	created := e.act("dhcp.scope.create", func(ctx context.Context) (err error) {
		if sc, err = e.dhcp.CreateScope(ctx, scope("20 - Invités", "192.168.20.0/24", "192.168.20.10", "192.168.20.99")); err != nil {
			return err
		}
		// Several transactions of one request make one entry.
		_, err = e.dns.EnsureReverseZones(ctx, netip.MustParsePrefix(sc.Network))
		return err
	})
	en, ch, _ := e.h.Get(ctx, created)
	if en.Rows != 3 || len(ch) != 3 { // scope, VLAN name, reverse zone
		t.Fatalf("%+v %+v", en, ch)
	}
	e.act("dhcp.reservation.create", func(ctx context.Context) error {
		_, err := e.dhcp.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:01", IP: "192.168.20.5"})
		return err
	})
	e.refused(Request{ID: created}, "1 réservation(s)")
	if _, err := e.db.ExecContext(ctx, `INSERT INTO dhcp_leases(scope_id, ip, state, starts, ends) VALUES (?, '192.168.20.10', 'bound', 1, 9999999999999)`, sc.ID); err != nil {
		t.Fatal(err)
	}
	del := e.act("dhcp.scope.delete", func(ctx context.Context) error { return e.dhcp.DeleteScope(ctx, sc.ID) })
	other, err := e.dhcp.CreateScope(ctx, scope("autre", "192.168.0.0/16", "192.168.50.10", "192.168.50.99"))
	if err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: del}, "chevauche")
	if err := e.dhcp.DeleteScope(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	res := e.mustUndo(Request{ID: del})
	if e.count(`SELECT COUNT(*) FROM dhcp_reservations WHERE scope_id = ?`, sc.ID) != 1 || len(res.Warnings) != 1 {
		t.Errorf("reservation not back, or no warning about the leases: %q", res.Warnings)
	}
}

// Values that move between rows of one entry, forwarders renumbered.
func TestMultiRowAndUnique(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	sc, err := e.dhcp.CreateScope(ctx, scope("lan", "192.168.20.0/24", "192.168.20.10", "192.168.20.99"))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for i, ip := range []string{"192.168.20.1", "192.168.20.2"} {
		r, err := e.dhcp.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: fmt.Sprintf("02:00:00:00:00:0%d", i), IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		ids[ip] = r.ID
	}
	swap := e.act("dhcp.reservation.update", func(ctx context.Context) error {
		return e.db.Tx(ctx, func(tx *sql.Tx) error {
			for _, p := range [][2]string{{"192.168.20.1", "x"}, {"192.168.20.2", "192.168.20.1"}, {"192.168.20.1", "192.168.20.2"}} {
				if _, err := tx.ExecContext(ctx, `UPDATE dhcp_reservations SET ip = ? WHERE id = ?`, p[1], ids[p[0]]); err != nil {
					return err
				}
			}
			return nil
		})
	})
	e.mustUndo(Request{ID: swap})
	for ip, id := range ids {
		if e.count(`SELECT COUNT(*) FROM dhcp_reservations WHERE id = ? AND ip = ?`, id, ip) != 1 {
			t.Errorf("%s not back", ip)
		}
	}

	var fw []*dnsconf.Forwarder
	add := func(addr string) string {
		return e.act("dns.forwarder.create", func(ctx context.Context) error {
			f, err := e.dns.CreateForwarder(ctx, dnsconf.ForwarderInput{Protocol: "udp", Address: addr})
			fw = append(fw, f)
			return err
		})
	}
	add("9.9.9.9")
	second := add("1.1.1.1")
	del := e.act("dns.forwarder.delete", func(ctx context.Context) error { return e.dns.DeleteForwarder(ctx, fw[0].ID) })
	add("8.8.8.8")
	list := func() string {
		l, _ := e.dns.Forwarders(ctx)
		var out []string
		for _, f := range l {
			out = append(out, fmt.Sprintf("%d %s", f.Position, f.Address))
		}
		return strings.Join(out, ", ")
	}
	e.mustUndo(Request{ID: del})
	if got := list(); got != "0 9.9.9.9, 1 1.1.1.1, 2 8.8.8.8" {
		t.Errorf("forwarders %s", got)
	}
	e.mustUndo(Request{ID: second}) // its position moved meanwhile: not a conflict
	if got := list(); got != "0 9.9.9.9, 1 8.8.8.8" {
		t.Errorf("forwarders %s", got)
	}
}

func TestRevert(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, _ := e.addZone("lan.test")
	r, point := e.addA(z, "www", "192.0.2.1")
	want := e.records(z)
	upd := e.act("dns.record.update", func(ctx context.Context) error {
		_, err := e.dns.UpdateRecord(ctx, z.ID, r.ID, a("www", "192.0.2.2"))
		return err
	})
	undo := e.mustUndo(Request{ID: upd})
	e.act("dns.settings.update", func(ctx context.Context) error {
		st := dnsconf.DefaultSettings()
		st.CacheSize = 5
		_, err := e.dns.SetSettings(ctx, st)
		return err
	})
	e.addA(z, "new", "192.0.2.3")
	e.act("dns.zone.delete", func(ctx context.Context) error { return e.dns.DeleteZone(ctx, z.ID) })
	z2, last := e.addZone("lan.test") // the same name, another zone
	serial := z2.Serial

	prev, err := e.undo(Request{ID: point, Revert: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if prev.Count != 6 || prev.Last != last || !prev.StepUp {
		t.Errorf("preview %+v", prev)
	}
	// Something changed since the preview: check it again.
	_, extra := e.addZone("autre.test")
	e.refused(Request{ID: point, Revert: true, Last: last}, "aperçu")

	res := e.mustUndo(Request{ID: point, Revert: true, Last: extra})
	back := e.zone("lan.test")
	if back == nil || back.ID != z.ID || e.records(back) != want || e.zone("autre.test") != nil || e.count(`SELECT COUNT(*) FROM settings`) != 0 {
		t.Fatalf("zone %+v, records %q", back, e.records(back))
	}
	if back.Serial <= serial {
		t.Errorf("serial %d, the name was served with %d", back.Serial, serial)
	}
	if u, _, _ := e.h.Get(ctx, extra); u.UndoneBy == nil || u.UndoneBy.ID != res.ID {
		t.Errorf("entry not marked as undone: %+v", u)
	}
	// The return itself can be undone; the first undo is in force again.
	e.mustUndo(Request{ID: res.ID})
	if b := e.zone("lan.test"); b == nil || b.ID != z2.ID || e.zone("autre.test") == nil {
		t.Errorf("not back to the last state: %+v", b)
	}
	if u, _, _ := e.h.Get(ctx, upd); u.UndoneBy == nil || u.UndoneBy.ID != undo.ID {
		t.Errorf("first undo forgotten: %+v", u.UndoneBy)
	}

	// All or nothing: a row changed outside of the history stops it.
	if _, err := e.db.ExecContext(ctx, `DELETE FROM zones WHERE name = 'autre.test'`); err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: point, Revert: true}, "autre.test (supprimé depuis)")
	if b := e.zone("lan.test"); b == nil || b.ID != z2.ID {
		t.Error("a refused return changed something")
	}
}

// A zone signed again after its deletion was undone keeps its keys when a
// return goes through that deletion.
func TestRevertKeepsDNSSEC(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, point := e.addZone("lan.test")
	del := e.act("dns.zone.delete", func(ctx context.Context) error { return e.dns.DeleteZone(ctx, z.ID) })
	e.mustUndo(Request{ID: del})
	for _, q := range []string{`UPDATE zones SET dnssec_enabled = 1, dnssec_algorithm = 15`,
		`INSERT INTO dnssec_keys(id, zone_id, role, algorithm, key_tag, public, private_enc, state, created_at)
			SELECT 'k', id, 'ksk', 15, 1, 'p', 's', 'active', 1 FROM zones`} {
		if _, err := e.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	e.mustUndo(Request{ID: point, Revert: true})
	if e.count(`SELECT dnssec_enabled * dnssec_algorithm FROM zones`) != 15 || e.count(`SELECT COUNT(*) FROM dnssec_keys`) != 1 {
		t.Error("DNSSEC state lost")
	}
}

// Every table that is not on the allow list, whatever is written in it.
func TestAccessAndSecretsNeverCaptured(t *testing.T) {
	e := newEnv(t, "n1")
	const s = "TOPSECRET"
	id := e.act("everything", func(ctx context.Context) error {
		for _, q := range []string{
			`INSERT INTO users(id, username, role, password_hash, webauthn_handle, created_at, updated_at, password_changed_at) VALUES ('u', 'eve', 'admin', '` + s + `', x'01', 1, 1, 1)`,
			`INSERT INTO webauthn_credentials(id, user_id, name, credential_id, data, created_at) VALUES ('w', 'u', 'k', x'02', '` + s + `', 1)`,
			`INSERT INTO totp(user_id, secret_enc, created_at) VALUES ('u', '` + s + `', 1)`,
			`INSERT INTO recovery_codes(id, user_id, code_hash, created_at) VALUES ('r', 'u', '` + s + `', 1)`,
			`INSERT INTO api_tokens(id, user_id, name, prefix, secret_hash, scope, created_at) VALUES ('t', 'u', 'n', 'p', '` + s + `', 'write', 1)`,
			`INSERT INTO certificates(id, source, cert_pem, key_enc, not_after, created_at) VALUES ('c', 'import', 'x', '` + s + `', 1, 1)`,
			`INSERT INTO tsig_keys(id, name, algorithm, secret_enc, created_at, updated_at) VALUES ('k', 'k', 'hmac-sha256', '` + s + `', 1, 1)`,
			`INSERT INTO epochs(epoch, start_seq, node_id, name, at, reason) VALUES (0, 1, 'n1', '` + s + `', 1, '')`,
			`UPDATE users SET role = 'operator'`,
			`DELETE FROM api_tokens`,
		} {
			if _, err := e.db.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		for _, k := range []string{"general", "security", "notify", "tls.acme", "tls.acme.status", "cluster", "blocking_pause", "sso", "backup_destinations", "unknown"} {
			if err := e.db.PutSetting(ctx, k, map[string]string{"v": s}); err != nil {
				return err
			}
		}
		return e.db.PutSetting(ctx, "blocking", map[string]int{"refreshHours": 1})
	})
	en, ch, err := e.h.Get(context.Background(), id)
	if err != nil || en.Rows != 1 || ch[0].Table != "settings" || ch[0].Label != "blocking" {
		t.Fatalf("%+v %+v %v", en, ch, err)
	}
	if e.count(`SELECT COUNT(*) FROM history WHERE changes LIKE '%`+s+`%'`)+e.count(`SELECT COUNT(*) FROM history_pending`) != 0 {
		t.Error("secret in the history")
	}
	// Nor put back, should an entry name such a table.
	for _, c := range []string{`{"t":"users","k":"u","l":"u","o":{"id":"u","role":"admin"},"n":{"id":"u","role":"operator"}}`,
		`{"t":"settings","k":"security","l":"s","n":{"key":"security"}}`} {
		if _, err := e.db.ExecContext(context.Background(), `UPDATE history SET changes = ? WHERE id = ?`, "["+c+"]", id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.undo(Request{ID: id, Elevated: true}); err == nil {
			t.Errorf("undo wrote %s", c)
		}
	}
	if e.count(`SELECT COUNT(*) FROM users WHERE role = 'admin'`) != 0 {
		t.Error("role given back")
	}
}

// Requests running at the same time, of several transactions each, next to
// writes of nobody (DHCP, maintenance).
func TestConcurrentActionsAreNotMixed(t *testing.T) {
	e := newEnv(t, "n1")
	const actions, writes = 6, 8
	stop := make(chan struct{})
	var bg, wg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				_, _ = e.dns.CreateZone(context.Background(), dnsconf.ZoneInput{Name: fmt.Sprintf("bg%d.test", i)})
			}
		}
	}()
	ids := make([]string, actions)
	for i := range actions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := Begin(context.Background(), fmt.Sprintf("user%d", i), "")
			for j := range writes {
				if _, err := e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: fmt.Sprintf("z%d.user%d.test", j, i)}); err != nil {
					t.Error(err)
				}
			}
			var err error
			if ids[i], err = e.h.Record(ctx, "x", ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	bg.Wait()
	for i, id := range ids {
		en, ch, err := e.h.Get(context.Background(), id)
		if err != nil || en.Rows != writes || en.Actor != fmt.Sprintf("user%d", i) {
			t.Fatalf("entry %d: %+v %v", i, en, err)
		}
		for _, c := range ch {
			if !strings.HasSuffix(c.Label, fmt.Sprintf(".user%d.test", i)) {
				t.Errorf("entry %d holds %s", i, c.Label)
			}
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM history`); n != actions {
		t.Errorf("%d entries", n)
	}
}

func TestInterruptedActionIsKept(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := Begin(context.Background(), "alice", "10.0.0.1")
	if _, err := e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: "lan.test"}); err != nil {
		t.Fatal(err)
	}
	// The server stops here; at the next start:
	if err := e.h.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	list, _, err := e.h.List(context.Background(), Query{})
	if err != nil || len(list) != 1 || list[0].Actor != "alice" || list[0].Action != ActionPartial || !list[0].Undoable {
		t.Fatalf("%+v %v", list, err)
	}
	// A failed transaction leaves nothing.
	ctx = Begin(context.Background(), "alice", "")
	if _, err := e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: "lan.test"}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if id, err := e.h.Record(ctx, "x", ""); id != "" || err != nil {
		t.Errorf("entry %q %v for nothing", id, err)
	}
	if e.count(`SELECT COUNT(*) FROM repl_state WHERE op <> ''`) != 0 {
		t.Error("mark left behind")
	}
}

func TestHugeActionAndRetention(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, point := e.addZone("lan.test")
	imp := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "h%d IN A 10.%d.%d.1\n", i, i/250, i%250)
		}
		return e.act("dns.zone.import", func(ctx context.Context) error {
			_, err := e.dns.Import(ctx, z.ID, b.String(), true)
			return err
		})
	}
	id := imp(2000)
	if en, ch, _ := e.h.Get(ctx, id); en.Rows != 2000 || !en.Undoable || len(ch) != maxShown {
		t.Fatalf("%+v, %d changes", en, len(ch))
	}
	e.mustUndo(Request{ID: id})
	if e.records(z) != "" {
		t.Error("import not undone")
	}
	id = imp(MaxRows + 1)
	en, _, _ := e.h.Get(ctx, id)
	if en.Undoable || en.Reason != "size" || en.Rows != MaxRows+1 {
		t.Fatalf("%+v", en)
	}
	e.refused(Request{ID: id}, "trop volumineuse")
	e.refused(Request{ID: point, Revert: true}, "trop volumineuse", "dns.zone.import")

	// Age, then size.
	e.h.Now = func() time.Time { return time.Now().AddDate(0, 0, 91) }
	if n, err := e.h.Purge(ctx, 90); err != nil || n != 4 {
		t.Errorf("purged %d %v", n, err)
	}
	for i := range 4 {
		if _, err := e.db.ExecContext(ctx, `INSERT INTO history(id, epoch, pos, ts, node_id, actor, ip, action, target, tables, rows, changes)
			VALUES (?, 0, ?, ?, 'n1', '', '', '', '', '', 1, ?)`, fmt.Sprint(i), i, e.h.Now().UnixMilli(), strings.Repeat("x", 12<<20)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.h.Purge(ctx, 90); err != nil || n != 2 || e.count(`SELECT MIN(pos) FROM history`) != 2 {
		t.Errorf("purged %d %v, want the two oldest", n, err)
	}
}

// Changes of DNS records, that an operator or a token limited to a zone can
// make, do not push the rest of the configuration out of the history.
func TestRecordsDoNotEvictConfig(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, conf := e.addZone("lan.test")
	_, rec := e.addA(z, "www", "192.0.2.1")
	var last int64
	fill := func(n, size int) {
		t.Helper()
		if err := e.db.QueryRowContext(ctx, `SELECT MAX(pos) FROM history`).Scan(&last); err != nil {
			t.Fatal(err)
		}
		for i := range n {
			if _, err := e.db.ExecContext(ctx, `INSERT INTO history(id, epoch, pos, ts, node_id, actor, ip, action, target, tables, rows, changes)
				VALUES (?, 0, ?, ?, 'n1', '', '', 'dns.zone.import', '', ',records,', 1, ?)`, fmt.Sprintf("%d-%d", last, i), last+1+int64(i), e.h.Now().UnixMilli(),
				"["+strings.Repeat(" ", size)+"]"); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Large imports lose their detail before anything else.
	fill(20, 4<<20-2)
	if n, err := e.h.Purge(ctx, 90); err != nil || n != 0 {
		t.Fatalf("purged %d %v", n, err)
	}
	if n := e.count(`SELECT SUM(LENGTH(changes)) FROM history`); n > MaxBytes {
		t.Fatalf("history of %d bytes", n)
	}
	for _, id := range []string{conf, rec} {
		if en, ch, err := e.h.Get(ctx, id); err != nil || !en.Undoable || len(ch) == 0 {
			t.Fatalf("%+v %v", en, err)
		}
	}
	if en, _, _ := e.h.Get(ctx, fmt.Sprintf("%d-19", last)); !en.Undoable {
		t.Fatal("last import without its detail")
	}
	// Many small changes: the oldest records go, the configuration stays.
	fill(MaxEntries+10, 0)
	for range 2 {
		if _, err := e.h.Purge(ctx, 90); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM history`); n > MaxEntries+1 {
		t.Fatalf("%d entries", n)
	}
	if _, _, err := e.h.Get(ctx, rec); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old change of records kept: %v", err)
	}
	if en, _, err := e.h.Get(ctx, conf); err != nil || !en.Undoable {
		t.Fatalf("%+v %v", en, err)
	}
	// The changes removed since are not forgotten by a return to that point.
	e.refused(Request{ID: conf, Revert: true}, "l'historique est plein")
}

func TestRestoreIsABarrier(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	_, id := e.addZone("lan.test")
	tables, err := e.repl.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.addZone("later.test")
	act := Begin(ctx, "admin", "")
	if err := e.repl.Restore(act, tables, func(tx *sql.Tx) error { return e.h.Barrier(act, tx) }); err != nil {
		t.Fatal(err)
	}
	bar, err := e.h.Record(act, ActionRestore, "node")
	if err != nil {
		t.Fatal(err)
	}
	_, after := e.addZone("after.test")
	e.refused(Request{ID: id}, "sauvegarde a été restaurée")
	e.refused(Request{ID: id, Revert: true}, "restauration de sauvegarde")
	if en, _, _ := e.h.Get(ctx, bar); en.Reason != "restore" || en.Target != "node" || en.Actor != "admin" {
		t.Errorf("%+v", en)
	}
	// Back to just after the restore is fine.
	e.mustUndo(Request{ID: bar, Revert: true})
	if e.zone("after.test") != nil || e.zone("lan.test") == nil {
		t.Error("return after the restore")
	}
	e.refused(Request{ID: after}, "déjà annulée")
	if _, ok := tables["history"]; ok {
		t.Error("history in the backups")
	}
}

// ship copies the state and the configuration of a to b, as the cluster does.
func ship(t *testing.T, a, b *env) {
	t.Helper()
	ctx := context.Background()
	ids, rows, err := a.repl.Outbox(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.repl.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if len(ids) > 0 {
		_ = a.repl.AckOutbox(ctx, ids[len(ids)-1])
	}
	_, seq, _ := b.repl.Position(ctx)
	ch, err := a.repl.ChangesAfter(ctx, seq)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.repl.Apply(ctx, ch); err != nil {
		t.Fatal(err)
	}
}

func TestFailover(t *testing.T) {
	ctx := context.Background()
	n1, n2 := newEnv(t, "n1"), newEnv(t, "n2")
	// n2 had its own history before it joined.
	_, own := n2.addZone("ancien.test")
	z, before := n1.addZone("lan.test") // before the cluster
	if err := n2.repl.SetRecording(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := n1.repl.BeginEpoch(ctx, 1, "n1", "n1", ""); err != nil {
		t.Fatal(err)
	}
	snap, err := n1.repl.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := n2.repl.ApplySnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n2.h.Get(ctx, own); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("history of another configuration kept: %v", err)
	}
	full, err := n1.repl.FullState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := n2.repl.ApplyFullState(ctx, full); err != nil {
		t.Fatal(err)
	}
	_ = n1.repl.ClearOutbox(ctx)
	r, add := n1.addA(z, "www", "192.0.2.1")
	ship(t, n1, n2)
	// n1 changes something more, that n2 gets as state but not as configuration.
	lost := n1.act("dns.record.delete", func(ctx context.Context) error { return n1.dns.DeleteRecord(ctx, z.ID, r.ID) })
	_, rows, _ := n1.repl.Outbox(ctx, 1000)
	if err := n2.repl.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}

	if err := n2.repl.BeginEpoch(ctx, 2, "n2", "n2", ""); err != nil {
		t.Fatal(err)
	}
	list, _, err := n2.h.List(ctx, Query{})
	if err != nil || len(list) != 3 {
		t.Fatalf("%d entries on the new primary, %v", len(list), err)
	}
	if list[0].ID != lost || list[0].Reason != "lost" || !list[1].Undoable || !list[2].Undoable {
		t.Errorf("%+v %+v %+v", list[0], list[1], list[2])
	}
	n2.refused(Request{ID: lost}, "changement de primaire")
	n2.mustUndo(Request{ID: add})
	if n2.records(n2.zone("lan.test")) != "" {
		t.Error("record of the former primary not undone")
	}
	// The return goes past the lost entry, and through both epochs.
	n2.addZone("nouveau.test")
	n2.mustUndo(Request{ID: before, Revert: true})
	if n2.zone("nouveau.test") != nil || n2.zone("lan.test") == nil {
		t.Error("return across the failover")
	}
	// The new primary does not take back what its history does not have.
	if _, err := n2.db.ExecContext(ctx, `DELETE FROM history WHERE id = ?`, lost); err != nil {
		t.Fatal(err)
	}
	if err := n2.repl.ApplyState(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n2.h.Get(ctx, lost); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("lost entry accepted by the primary: %v", err)
	}
}

func TestListFilters(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, _ := e.addZone("lan.test")
	e.addA(z, "www", "192.0.2.77")
	e.act("dns.settings.update", func(ctx context.Context) error {
		_, err := e.dns.SetSettings(ctx, dnsconf.DefaultSettings())
		return err
	})
	page, next, err := e.h.List(ctx, Query{Limit: 2})
	if err != nil || len(page) != 2 || next == "" {
		t.Fatal(page, next, err)
	}
	if page, next, err = e.h.List(ctx, Query{Limit: 2, Cursor: next}); err != nil || len(page) != 1 || next != "" {
		t.Fatal(page, next, err)
	}
	for q, want := range map[Query]int{{Q: "192.0.2.77"}: 1, {Q: "alice"}: 3, {Q: "100%"}: 0, {Kind: "dns"}: 2, {Kind: "settings"}: 1, {Kind: "dhcp"}: 0} {
		if l, _, err := e.h.List(ctx, q); err != nil || len(l) != want {
			t.Errorf("%+v: %d entries, want %d (%v)", q, len(l), want, err)
		}
	}
	if _, _, err := e.h.List(ctx, Query{Cursor: "x"}); !errors.Is(err, ErrBadCursor) {
		t.Error(err)
	}
}

// A view and its records depend on each other without a foreign key.
func TestUndoViews(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	z, _ := e.addZone("lan.test")
	newView := func(name, network string) (v *dnsconf.View, id string) {
		id = e.act("dns.view.create", func(ctx context.Context) (err error) {
			v, err = e.dns.CreateView(ctx, dnsconf.ViewInput{Name: name, Networks: []string{network}})
			return err
		})
		return v, id
	}
	v, vid := newView("VPN", "10.8.0.0/24")
	var r *dnsconf.Record
	rid := e.act("dns.record.create", func(ctx context.Context) (err error) {
		in := a("nas", "10.8.0.1")
		in.ViewID = &v.ID
		r, err = e.dns.CreateRecord(ctx, z.ID, in)
		return err
	})
	if _, list, err := e.h.Get(ctx, rid); err != nil || len(list) != 1 || list[0].Label != "nas.lan.test A (VPN)" {
		t.Errorf("entry %+v %v", list, err)
	}
	e.refused(Request{ID: vid}, "vue VPN", "1 enregistrement")

	del := e.act("dns.record.delete", func(ctx context.Context) error { return e.dns.DeleteRecord(ctx, z.ID, r.ID) })
	gone := e.act("dns.view.delete", func(ctx context.Context) error { return e.dns.DeleteView(ctx, v.ID) })
	e.refused(Request{ID: del}, "nas.lan.test", "sa vue n'existe plus")

	// Its network went to another view.
	_, other := newView("Bureau", "10.8.0.0/24")
	e.refused(Request{ID: gone}, "10.8.0.0/24")
	e.mustUndo(Request{ID: other})
	if res := e.mustUndo(Request{ID: gone}); !res.Tables["dns_views"][v.ID] {
		t.Errorf("tables %v", res.Tables)
	}
	e.mustUndo(Request{ID: del})
	if list, err := e.dns.Records(ctx, z.ID); err != nil || len(list) != 1 || list[0].ViewID != v.ID {
		t.Errorf("records %+v %v", list, err)
	}
}

// The name of a device and its removal from the list can be undone.
func TestUndoDevice(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	st := &devices.Store{DB: e.db}
	const mac = "02:00:00:00:00:01"
	label := func(name string) string {
		return e.act("dhcp.device.update", func(ctx context.Context) error {
			_, err := st.SetLabel(ctx, mac, devices.Label{Name: name, Tags: []string{"salon"}})
			return err
		})
	}
	label("Télé")
	id := label("Radio")
	if _, list, err := e.h.Get(ctx, id); err != nil || len(list) != 1 || list[0].Label != mac+" (Radio)" || len(list[0].Fields) != 1 {
		t.Errorf("entry %+v %v", list, err)
	}
	forget := e.act("dhcp.device.forget", func(ctx context.Context) error { return st.Forget(ctx, mac) })
	e.refused(Request{ID: id}, mac)
	e.mustUndo(Request{ID: forget})
	e.mustUndo(Request{ID: id})
	got, err := st.Labels(ctx)
	if l := got[mac]; err != nil || l.Name != "Télé" || len(l.Tags) != 1 || !l.ForgottenAt.IsZero() {
		t.Errorf("labels %+v %v", got, err)
	}
}

// The IPv6 scopes and reservations follow the rules of the IPv4 ones.
func TestUndoDHCP6(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	st := &dhcp6.ConfStore{DB: e.db}
	off := false
	newScope := func(name, network, start, end string) (sc *dhcp6.Scope, id string) {
		id = e.act("dhcp.v6.scope.create", func(ctx context.Context) (err error) {
			sc, err = st.SaveScope(ctx, "", dhcp6.ScopeInput{Name: name, Network: network, RangeStart: start, RangeEnd: end, DDNSEnabled: &off})
			return err
		})
		return sc, id
	}
	reserve := func(sc *dhcp6.Scope, ip, mac string) (r *dhcp6.Reservation, id string) {
		id = e.act("dhcp.v6.reservation.create", func(ctx context.Context) (err error) {
			r, err = st.SaveReservation(ctx, "", dhcp6.ReservationInput{ScopeID: sc.ID, IP: ip, MAC: mac, Hostname: "nas"})
			return err
		})
		return r, id
	}
	sc, sid := newScope("Bureau", "fd00:20::/64", "fd00:20::100", "fd00:20::1ff")
	r, rid := reserve(sc, "fd00:20::10", "02:00:00:00:00:01")
	if _, list, err := e.h.Get(ctx, rid); err != nil || len(list) != 1 || list[0].Label != "fd00:20::10 (nas)" {
		t.Errorf("entry %+v %v", list, err)
	}
	e.refused(Request{ID: sid}, "étendue Bureau", "1 réservation")

	// The device got another reservation since.
	del := e.act("dhcp.v6.reservation.delete", func(ctx context.Context) error { return st.DeleteReservation(ctx, r.ID) })
	_, again := reserve(sc, "fd00:20::11", "02:00:00:00:00:01")
	e.refused(Request{ID: del}, "deux réservations")
	e.mustUndo(Request{ID: again})
	e.mustUndo(Request{ID: del})

	// Deleted with its reservation, both come back, unless its network is used.
	gone := e.act("dhcp.v6.scope.delete", func(ctx context.Context) error { return st.DeleteScope(ctx, sc.ID) })
	_, other := newScope("Autre", "fd00:20::/80", "fd00:20::100", "fd00:20::1ff")
	e.refused(Request{ID: gone}, "chevaucherait")
	if _, err := e.undo(Request{ID: other}); !errors.Is(err, ErrStepUp) {
		t.Errorf("removing a scope without step-up: %v", err)
	}
	e.mustUndo(Request{ID: other})
	e.mustUndo(Request{ID: gone})
	if list, err := st.Reservations(ctx, sc.ID); err != nil || len(list) != 1 || list[0].IP != "fd00:20::10" {
		t.Errorf("reservations %+v %v", list, err)
	}
}

// A secondary zone comes back only with its key and a free name. Who may copy
// a zone is an access rule: an undo never gives it back.
func TestUndoTransfers(t *testing.T) {
	e := newEnv(t, "n1")
	ctx := context.Background()
	addKey := func() {
		if _, err := e.db.ExecContext(ctx, `INSERT INTO tsig_keys(id, name, algorithm, secret_enc, zones, names, types, usage, created_at, updated_at)
			VALUES ('k1', 'copie.', 'hmac-sha256', 'x', '[]', '[]', '[]', 'transfer', 1, 1)`); err != nil {
			t.Fatal(err)
		}
	}
	addKey()
	var sz *dnsconf.SecondaryZone
	cid := e.act("dns.secondary.create", func(ctx context.Context) (err error) {
		sz, err = e.dns.CreateSecondaryZone(ctx, dnsconf.SecondaryInput{Name: "copie.test", Primaries: []string{"192.0.2.1"}, TSIGKeyID: "k1"})
		return err
	})
	_, list, err := e.h.Get(ctx, cid)
	if err != nil || len(list) != 1 || list[0].Label != "copie.test" {
		t.Fatalf("entry %+v %v", list, err)
	}
	for _, f := range list[0].Fields {
		if f.Name == "tsig_key_id" && f.After != "copie." {
			t.Errorf("key shown as %v", f.After)
		}
	}
	if _, err := e.undo(Request{ID: cid}); !errors.Is(err, ErrStepUp) {
		t.Errorf("removing a secondary zone without step-up: %v", err)
	}
	del := e.act("dns.secondary.delete", func(ctx context.Context) error { return e.dns.DeleteSecondaryZone(ctx, sz.ID) })
	if _, err := e.db.ExecContext(ctx, `DELETE FROM tsig_keys`); err != nil {
		t.Fatal(err)
	}
	e.refused(Request{ID: del}, "copie.test", "clé TSIG")
	addKey()
	z, zid := e.addZone("copie.test")
	e.refused(Request{ID: del}, "existe déjà")
	e.mustUndo(Request{ID: zid})
	e.mustUndo(Request{ID: del})
	if got, err := e.dns.SecondaryZone(ctx, sz.ID); err != nil || got.TSIGKeyID != "k1" {
		t.Errorf("secondary %+v %v", got, err)
	}

	// The transfer rule alone makes no entry, and does not come back.
	z, _ = e.addZone("lan.test")
	if id := e.act("dns.zone.transfer", func(ctx context.Context) error {
		_, err := e.dns.SetZoneTransfer(ctx, z.ID, dnsconf.Transfer{Networks: []string{"192.0.2.0/24"}})
		return err
	}); id != "" {
		t.Errorf("entry %q for a transfer rule", id)
	}
	gone := e.act("dns.zone.delete", func(ctx context.Context) error { return e.dns.DeleteZone(ctx, z.ID) })
	if res := e.mustUndo(Request{ID: gone}); len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "copier la zone") {
		t.Errorf("warnings %v", res.Warnings)
	}
	if got, err := e.dns.Zone(ctx, z.ID); err != nil || got.Transfer.Enabled() {
		t.Errorf("zone %+v %v", got, err)
	}
}

// Over the limit, an expression brought back by an undo would have no effect.
func TestUndoExpressionOverLimit(t *testing.T) {
	e := newEnv(t, "n1")
	bl := blocking.NewStore(e.db)
	add := func(rule string) (id, entry string) {
		entry = e.act("blocking.rule.create", func(ctx context.Context) error {
			r, err := bl.AddRule(ctx, rule, "deny", "")
			if err == nil {
				id = r.ID
			}
			return err
		})
		return id, entry
	}
	first, _ := add("/r0/")
	for i := 1; i < 100; i++ {
		add(fmt.Sprintf("/r%d/", i))
	}
	del := e.act("blocking.rule.delete", func(ctx context.Context) error { return bl.DeleteRule(ctx, first) })
	_, last := add("/last/")
	e.refused(Request{ID: del}, "100 expressions")
	e.mustUndo(Request{ID: last})
	e.mustUndo(Request{ID: del})
}
