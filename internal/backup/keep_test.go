package backup

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/store"
)

func addZone(t *testing.T, s *Service, id, name, transfer string) {
	t.Helper()
	if _, err := s.DB.Exec(`INSERT INTO zones(id, name, kind, ttl, soa_primary_ns, soa_admin_email, soa_refresh, soa_retry, soa_expire,
		soa_minimum, serial, created_at, updated_at, transfer) VALUES (?, ?, 'primary', 60, 'ns', 'a', 1, 1, 1, 1, 1, 1, 1, ?)`, id, name, transfer); err != nil {
		t.Fatal(err)
	}
}

func setting(t *testing.T, s *Service, key string) map[string]any {
	t.Helper()
	var v map[string]any
	if _, err := s.DB.GetSetting(context.Background(), key, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func putSetting(t *testing.T, s *Service, key string, v map[string]any) {
	t.Helper()
	if err := s.DB.PutSetting(context.Background(), key, v); err != nil {
		t.Fatal(err)
	}
}

func one(t *testing.T, db *store.DB, query string, args ...any) string {
	t.Helper()
	var v string
	if err := db.QueryRow(query, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return v
}

// The settings that decide who may log in and where the backups go keep their
// current value on the same installation, one that is absent included; the
// others are restored. Elsewhere all of them come from the backup.
func TestRestoreKeepsAccessSettings(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "hash", 100, 0)
	putSetting(t, s, "sso", map[string]any{"enabled": true, "autoCreate": true})
	putSetting(t, s, "security", map[string]any{"mfaRequiredFor": "none"})
	putSetting(t, s, "general", map[string]any{"backupPasswordSealed": "old", "trustedProxies": []string{"10.0.0.0/8"}})
	putSetting(t, s, "backup_destinations", map[string]any{"items": []any{map[string]any{"id": "contractor"}}})
	putSetting(t, s, "dns", map[string]any{"v": "old"})
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	putSetting(t, s, "sso", map[string]any{"enabled": false})
	putSetting(t, s, "security", map[string]any{"mfaRequiredFor": "all"})
	putSetting(t, s, "general", map[string]any{"backupPasswordSealed": "new"})
	s.DB.Exec(`DELETE FROM settings WHERE key = 'backup_destinations'`)
	putSetting(t, s, "dns", map[string]any{"v": "new"})
	for _, dry := range []bool{true, false} {
		res, err := s.Restore(ctx, file, testPassword, dry)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(res.Settings, ","); got != "sso,security,general,backup_destinations" || !strings.Contains(res.Summary(), "connexion SSO") {
			t.Fatalf("dry=%v: %q %q", dry, got, res.Summary())
		}
	}
	if v := setting(t, s, "sso"); v["enabled"] != false || v["autoCreate"] != nil {
		t.Fatalf("sso: %v", v)
	}
	if v := setting(t, s, "security"); v["mfaRequiredFor"] != "all" {
		t.Fatalf("security: %v", v)
	}
	if v := setting(t, s, "general"); v["backupPasswordSealed"] != "new" || v["trustedProxies"] != nil {
		t.Fatalf("general: %v", v)
	}
	if v := setting(t, s, "backup_destinations"); v != nil {
		t.Fatalf("destinations: %v", v)
	}
	if v := setting(t, s, "dns"); v["v"] != "old" {
		t.Fatalf("dns not restored: %v", v)
	}

	dst := newService(t)
	addUser(t, dst, "fresh", "admin", "h", 500, 0)
	putSetting(t, dst, "security", map[string]any{"mfaRequiredFor": "all"})
	res, err := dst.Restore(ctx, file, testPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Settings) != 0 || setting(t, dst, "sso")["autoCreate"] != true || setting(t, dst, "security")["mfaRequiredFor"] != "none" ||
		setting(t, dst, "general")["backupPasswordSealed"] != "old" || setting(t, dst, "backup_destinations") == nil {
		t.Fatalf("new installation: %+v", res)
	}
}

// An account whose second factor was replaced since the backup keeps the
// current one: neither the old factor, nor none.
func TestRestoreKeepsCurrentFactors(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"admin", "phone", "added", "removed", "gone"} {
		addUser(t, s, u, "admin", "h", 100, 0)
	}
	totp := func(user, secret string, at int) {
		exec(`INSERT INTO totp(user_id, secret_enc, confirmed_at, created_at) VALUES (?, ?, ?, ?)`, user, secret, at, at)
	}
	passkey := func(id, user, cred string) {
		exec(`INSERT INTO webauthn_credentials(id, user_id, name, credential_id, data, created_at) VALUES (?, ?, 'n', ?, '{}', 1)`, id, user, []byte(cred))
	}
	code := func(id, user string, at int) {
		exec(`INSERT INTO recovery_codes(id, user_id, code_hash, created_at) VALUES (?, ?, 'h', ?)`, id, user, at)
	}
	totp("admin", "same", 1)
	code("admin-1", "admin", 1)
	code("admin-2", "admin", 1)
	totp("phone", "lost phone", 1)
	code("phone-old", "phone", 1)
	passkey("pk-removed", "removed", "stolen")
	totp("gone", "of gone", 1)
	passkey("pk-gone", "gone", "shared")
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO recovery_usage(code_id, used_at) VALUES ('admin-1', 5)`)
	exec(`DELETE FROM totp WHERE user_id = 'phone'`)
	exec(`DELETE FROM recovery_codes WHERE user_id = 'phone'`)
	totp("phone", "new phone", 9)
	code("phone-new", "phone", 9)
	exec(`DELETE FROM webauthn_credentials WHERE user_id = 'removed'`)
	exec(`DELETE FROM users WHERE id = 'gone'`)
	passkey("pk-added", "added", "shared") // the key of the deleted account, registered again

	for _, dry := range []bool{true, false} {
		res, err := s.Restore(ctx, file, testPassword, dry)
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, u := range res.Users {
			if slices.Contains(u.Kept, "factors") {
				kept = append(kept, u.ID)
			}
		}
		slices.Sort(kept)
		if strings.Join(kept, ",") != "added,phone,removed" {
			t.Fatalf("dry=%v: factors kept: %v", dry, kept)
		}
	}
	for q, want := range map[string]string{
		`SELECT group_concat(user_id || '=' || secret_enc, ',') FROM (SELECT * FROM totp ORDER BY user_id)`: "admin=same,gone=of gone,phone=new phone",
		`SELECT group_concat(id, ',') FROM (SELECT id FROM recovery_codes ORDER BY id)`:                     "admin-2,phone-new",
		`SELECT group_concat(id, ',') FROM webauthn_credentials`:                                            "pk-added",
	} {
		if got := one(t, s.DB, q); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
}

// Rights of a TSIG key and transfer rule of a zone reduced since the backup
// stay reduced; the zone itself is restored.
func TestRestoreKeepsReducedDNSRights(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	for _, id := range []string{"k1", "k2"} {
		if _, err := s.DB.Exec(`INSERT INTO tsig_keys(id, name, algorithm, secret_enc, zones, names, types, created_at, updated_at)
			VALUES (?, ?, 'hmac-sha256', 'x', '["z1"]', '[]', '[]', 1, 1)`, id, id); err != nil {
			t.Fatal(err)
		}
	}
	const open = `{"networks":["10.20.0.0/16"]}`
	addZone(t, s, "z1", "corp.lan", open)
	addZone(t, s, "z2", "gone.lan", open)
	addZone(t, s, "z3", "same.lan", open)
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	s.DB.Exec(`UPDATE tsig_keys SET names = '["_acme-challenge*"]', types = '["TXT"]' WHERE id = 'k1'`)
	s.DB.Exec(`UPDATE zones SET transfer = '', ttl = 999 WHERE id = 'z1'`)
	s.DB.Exec(`DELETE FROM zones WHERE id = 'z2'`)
	res, err := s.Restore(ctx, file, testPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(res.Transfers)
	if strings.Join(res.TSIGScopes, ",") != "k1" || strings.Join(res.Transfers, ",") != "corp.lan,gone.lan" || len(res.TSIGKeys) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if got := one(t, s.DB, `SELECT group_concat(id || names || types, ' ') FROM (SELECT * FROM tsig_keys ORDER BY id)`); got != `k1["_acme-challenge*"]["TXT"] k2[][]` {
		t.Fatalf("keys: %s", got)
	}
	if got := one(t, s.DB, `SELECT group_concat(id || transfer || ttl, ' ') FROM (SELECT * FROM zones ORDER BY id)`); got != "z160 z260 z3"+open+"60" {
		t.Fatalf("zones: %s", got)
	}
	// Elsewhere the rights are those of the backup.
	dst := newService(t)
	if res, err = dst.Restore(ctx, file, testPassword, false); err != nil || len(res.TSIGScopes)+len(res.Transfers) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := one(t, dst.DB, `SELECT COUNT(*) FROM zones WHERE transfer = ?`, open); got != "3" {
		t.Fatalf("%s zones may be copied", got)
	}
}

// On a new installation the active tokens of the backup are revoked, unless
// they are kept: the result lists them in both cases.
func TestRestoreRevokesTokensOfAnotherInstallation(t *testing.T) {
	ctx := context.Background()
	src := newService(t)
	addUser(t, src, "admin", "admin", "h", 100, 0)
	addUser(t, src, "off", "operator", "h", 100, 1)
	for _, id := range []string{"active", "revoked", "expired"} {
		addToken(t, src, id, "admin")
	}
	addToken(t, src, "disabled", "off")
	src.DB.Exec(`UPDATE api_tokens SET revoked_at = 5 WHERE id = 'revoked'`)
	src.DB.Exec(`UPDATE api_tokens SET expires_at = 5 WHERE id = 'expired'`)
	file, err := src.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []bool{false, true} {
		dst := newService(t)
		for _, dry := range []bool{true, false} {
			res, err := dst.RestoreWith(ctx, file, testPassword, RestoreOptions{DryRun: dry, KeepTokens: keep})
			if err != nil {
				t.Fatal(err)
			}
			list, other := res.RevokedTokens, res.Tokens
			if keep {
				list, other = other, list
			}
			if len(other) != 0 || len(list) != 1 || list[0].ID != "active" || list[0].Username != "admin" || list[0].Scope != "write" ||
				!strings.Contains(res.Summary(), "jetons d'API") {
				t.Fatalf("keep=%v dry=%v: %+v %q", keep, dry, res, res.Summary())
			}
		}
		// "disabled" would work again with its account enabled.
		want := map[bool]string{false: "", true: "active disabled expired"}[keep]
		if got := one(t, dst.DB, `SELECT COALESCE(group_concat(id, ' '), '') FROM (SELECT id FROM api_tokens WHERE revoked_at IS NULL ORDER BY id)`); got != want {
			t.Fatalf("keep=%v: active tokens %q, want %q", keep, got, want)
		}
	}
	// On the installation of the backup, those still active stay so.
	if res, err := src.Restore(ctx, file, testPassword, false); err != nil || len(res.Tokens)+len(res.RevokedTokens) != 0 {
		t.Fatalf("same installation: %+v %v", res, err)
	}
	if got := one(t, src.DB, `SELECT revoked_at IS NULL FROM api_tokens WHERE id = 'active'`); got != "1" {
		t.Fatal("token of this installation revoked")
	}
}

// Accounts shared but another data key (the node joined a cluster since the
// backup): the current secrets kept are sealed again with the key restored.
func TestRestoreReencryptsKeptSecrets(t *testing.T) {
	ctx := context.Background()
	old := newService(t)
	addUser(t, old, "admin", "admin", "h", 100, 0)
	file, err := old.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	s := newService(t)
	addUser(t, s, "admin", "admin", "h", 100, 0)
	if _, err := s.DB.Exec(`INSERT INTO totp(user_id, secret_enc, confirmed_at, created_at) VALUES ('admin', ?, 1, 1)`, s.Box.Seal([]byte("otp"), "totp:admin")); err != nil {
		t.Fatal(err)
	}
	putSetting(t, s, "general", map[string]any{"backupPasswordSealed": s.Box.Seal([]byte("pw"), "settings:backup-password")})
	putSetting(t, s, "sso", map[string]any{"issuer": "https://idp", "secretSealed": s.Box.Seal([]byte("sso"), "settings:sso-secret:https://idp")})
	putSetting(t, s, "backup_destinations", map[string]any{"items": []any{map[string]any{"id": "d1", "secretEnc": s.Box.Seal([]byte("s3"), "backup-destination:d1")}}})
	if res, err := s.Restore(ctx, file, testPassword, false); err != nil || !res.KeyChanged {
		t.Fatalf("%+v %v", res, err)
	}
	dest, _ := json.Marshal(setting(t, s, "backup_destinations")["items"])
	var items []struct{ SecretEnc string }
	_ = json.Unmarshal(dest, &items)
	for _, c := range []struct {
		sealed any
		aad    string
		want   string
	}{
		{one(t, s.DB, `SELECT secret_enc FROM totp`), "totp:admin", "otp"},
		{setting(t, s, "general")["backupPasswordSealed"], "settings:backup-password", "pw"},
		{setting(t, s, "sso")["secretSealed"], "settings:sso-secret:https://idp", "sso"},
		{items[0].SecretEnc, "backup-destination:d1", "s3"},
	} {
		str, _ := c.sealed.(string)
		if pt, err := s.Box.Open(str, c.aad); err != nil || string(pt) != c.want {
			t.Errorf("%s: %q %v", c.aad, pt, err)
		}
	}
}

// An account created since the backup goes away with its second factors: they
// must not make the restore fail.
func TestRestoreDropsFactorsOfNewAccounts(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	addUser(t, s, "admin", "admin", "h", 100, 0)
	exec(`INSERT INTO totp(user_id, secret_enc, confirmed_at, created_at) VALUES ('admin', 'old', 1, 1)`)
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE totp SET secret_enc = 'new', created_at = 9`)
	addUser(t, s, "late", "operator", "h", 200, 0)
	addToken(t, s, "late-token", "late")
	exec(`INSERT INTO totp(user_id, secret_enc, confirmed_at, created_at) VALUES ('late', 'x', 1, 1)`)
	exec(`INSERT INTO webauthn_credentials(id, user_id, name, credential_id, data, created_at) VALUES ('pk', 'late', 'n', ?, '{}', 1)`, []byte("c"))
	exec(`INSERT INTO recovery_codes(id, user_id, code_hash, created_at) VALUES ('rc', 'late', 'h', 1)`)
	exec(`INSERT INTO sso_links(id, user_id, issuer, subject, created_at) VALUES ('l', 'late', 'i', 's', 1)`)
	for _, dry := range []bool{true, false} {
		if _, err := s.Restore(ctx, file, testPassword, dry); err != nil {
			t.Fatalf("dry=%v: %v", dry, err)
		}
	}
	for q, want := range map[string]string{
		`SELECT group_concat(id, ',') FROM users`:                          "admin",
		`SELECT group_concat(user_id || '=' || secret_enc, ',') FROM totp`: "admin=new",
		`SELECT (SELECT COUNT(*) FROM webauthn_credentials) + (SELECT COUNT(*) FROM recovery_codes) + (SELECT COUNT(*) FROM sso_links) + (SELECT COUNT(*) FROM api_tokens)`: "0",
	} {
		if got := one(t, s.DB, q); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
}

// A restored zone has a serial after the one served before, even when the
// zone was created again: the servers that copy it would ignore it otherwise.
func TestRestoreRaisesSerials(t *testing.T) {
	ctx := context.Background()
	s := newService(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	addUser(t, s, "admin", "admin", "h", 100, 0)
	for _, z := range []string{"kept", "again", "gone", "wrap"} {
		addZone(t, s, z, z+".lan", "")
	}
	set := func(q string) {
		t.Helper()
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE zones SET serial = 2026050100`)
	set(`UPDATE zones SET serial = 4294967290 WHERE id = 'wrap'`)
	file, err := s.Create(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	set(`UPDATE zones SET serial = 2026060107 WHERE id = 'kept'`)
	set(`UPDATE zones SET serial = 4294967295 WHERE id = 'wrap'`)
	set(`DELETE FROM zones WHERE id IN ('again', 'gone')`)
	addZone(t, s, "again-2", "again.lan", "")
	set(`UPDATE zones SET serial = 2026060155 WHERE id = 'again-2'`)
	if _, err := s.Restore(ctx, file, testPassword, false); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"kept": "2026060108", "again": "2026060156", "gone": "2026050100", "wrap": "0"} {
		if got := one(t, s.DB, `SELECT CAST(serial AS TEXT) FROM zones WHERE id = ?`, id); got != want {
			t.Errorf("%s: serial %s, want %s", id, got, want)
		}
	}
}
