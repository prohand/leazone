// Package backup writes the whole configuration to one file and restores it.
// The tables and the data key are encrypted together with a random key, which
// is encrypted with a key derived from the backup password (Argon2id). The
// secret columns (TOTP secrets, DNSSEC and TLS private keys) are also sealed
// with the data key inside. See format.go.
package backup

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/version"
)

// MinPassword is the minimum password length.
const MinPassword = 12

// Errors shown to users.
var (
	ErrPassword    = errors.New("mot de passe incorrect (ou fichier modifié)")
	ErrFormat      = errors.New("ce fichier n'est pas une sauvegarde Leazone")
	ErrNewerSchema = errors.New("sauvegarde faite par une version plus récente de Leazone : mettez Leazone à jour d'abord")
	ErrShort       = fmt.Errorf("mot de passe trop court (%d caractères minimum)", MinPassword)
	ErrNoAdmin     = errors.New("la sauvegarde ne contient aucun administrateur actif : restauration refusée")
	ErrOldFormat   = errors.New("fichier de l'ancien format (Leazone 1.7.1 ou avant) : quelqu'un qui a déjà eu une sauvegarde de cette installation et " +
		"son mot de passe a pu en modifier le contenu (comptes, mots de passe) sans que cela se voie. Restauration refusée, sauf si vous " +
		"êtes sûr de la provenance de ce fichier et l'acceptez : case à cocher de la page Sauvegarde, acceptOldFormat (API) ou --accept-old-format (ligne de commande)")
)

// Service makes and restores backups.
type Service struct {
	DB   *store.DB
	Repl *repl.Store
	Box  *secrets.Box
	Node string
	// WrapDEK seals the data key for storage in meta (local master key).
	WrapDEK func(dek []byte) string
	// OnRestore, when set, runs in the transaction of a restore (the
	// configuration history notes it).
	OnRestore func(ctx context.Context, tx *sql.Tx) error
	// Argon2 cost (tests lower it).
	Time      uint32
	MemoryKiB uint32
	Now       func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Create returns the backup file of the current configuration.
func (s *Service) Create(ctx context.Context, password string) ([]byte, error) {
	if len([]rune(password)) < MinPassword {
		return nil, ErrShort
	}
	tables, err := s.Repl.Export(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.dropUsedCodes(ctx, tables); err != nil {
		return nil, err
	}
	schema, err := s.DB.SchemaVersion(ctx)
	if err != nil {
		return nil, err
	}
	t, m := s.Time, s.MemoryKiB
	if t == 0 {
		t, m = 3, 64*1024
	}
	h := header{Format: Format, Version: version.Version, Schema: schema, CreatedAt: s.now().UTC().Truncate(time.Second),
		Node: s.Node, KDF: KDF{Name: "argon2id", Time: t, MemoryKiB: m, Threads: 4}}
	return encode(h, password, s.Box.Key(), tables)
}

// dropUsedCodes removes the recovery codes already used from an export: their
// usage is state, not in the backup, and a restore on a new install would make
// them valid again.
func (s *Service) dropUsedCodes(ctx context.Context, tables map[string][]map[string]any) error {
	used, err := idSet(ctx, s.DB, `SELECT code_id FROM recovery_usage`)
	if err != nil {
		return err
	}
	tables["recovery_codes"] = slices.DeleteFunc(tables["recovery_codes"], func(r map[string]any) bool {
		return used[fmt.Sprint(r["id"])]
	})
	return nil
}

// Result describes a (checked or applied) restore.
type Result struct {
	DryRun    bool           `json:"dryRun"`
	CreatedAt time.Time      `json:"createdAt"`
	Version   string         `json:"version"`
	Node      string         `json:"node"`
	Tables    map[string]int `json:"tables"`
	// Users lists the accounts not restored as they are in the backup, so
	// that no access removed since the backup comes back.
	Users []UserChange `json:"users"`
	// TSIGKeys names the TSIG keys of the backup not restored: deleted here
	// since.
	TSIGKeys []string `json:"tsigKeys"`
	// TSIGScopes names the TSIG keys that keep their current zones, names
	// and types, which differ from those of the backup.
	TSIGScopes []string `json:"tsigScopes"`
	// Settings lists the access settings (repl.AccessSettings) that keep
	// their current value, which differs from the one of the backup.
	Settings []string `json:"settings"`
	// Transfers names the zones whose right to be copied is not the one of
	// the backup: the current one, or none for a zone deleted since.
	Transfers []string `json:"transfers"`
	// RevokedTokens lists the API tokens of the backup that were active and
	// that the restore revokes: on another installation than the one of the
	// backup, nothing tells whether they were revoked since.
	RevokedTokens []Token `json:"revokedTokens"`
	// Tokens lists them instead when they are kept (RestoreOptions.KeepTokens):
	// they work again here.
	Tokens []Token `json:"tokens"`
	// OldFormat: the date, node and version come from a file whose header is
	// not protected (made by Leazone 1.7.1 or before).
	OldFormat bool `json:"oldFormat"`
	// KeyChanged: the data key of the backup replaced the current one.
	KeyChanged bool `json:"-"`
}

// Token is an API token that was active in a backup.
type Token struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Name      string    `json:"name"`
	Scope     string    `json:"scope"`
	CreatedAt time.Time `json:"createdAt"`
}

// UserChange is an account the restore did not copy as is from the backup.
type UserChange struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	// Disabled: the account was deleted here since the backup. It is
	// restored disabled, without API tokens (sessions are always revoked).
	Disabled bool `json:"disabled"`
	// Kept lists the local values kept because they are more recent or more
	// restrictive than the backup: "password", "disabled", "role", "factors"
	// (TOTP, passkeys and recovery codes).
	Kept []string `json:"kept"`
}

// settingLabels name the access settings in Summary.
var settingLabels = map[string]string{
	"sso": "connexion SSO", "security": "sécurité", "backup_destinations": "destinations des sauvegardes",
	"general": "général (adresse publique, proxys de confiance, mot de passe des sauvegardes)",
}

// Summary describes in one sentence what is not restored as it is in the
// backup, and what deserves a check (empty: nothing).
func (r *Result) Summary() string {
	var gone, kept []string
	for _, u := range r.Users {
		if u.Disabled {
			gone = append(gone, u.Username)
		} else {
			kept = append(kept, u.Username+" ("+strings.Join(u.Kept, ", ")+")")
		}
	}
	var out []string
	if len(gone) > 0 {
		out = append(out, "comptes supprimés depuis la sauvegarde, restaurés désactivés et sans jeton d'API : "+strings.Join(gone, ", "))
	}
	if len(kept) > 0 {
		out = append(out, "valeurs locales gardées (plus récentes ou plus restrictives) : "+strings.Join(kept, ", "))
	}
	if len(r.TSIGKeys) > 0 {
		out = append(out, "clés TSIG supprimées depuis la sauvegarde, non restaurées : "+strings.Join(r.TSIGKeys, ", "))
	}
	if len(r.TSIGScopes) > 0 {
		out = append(out, "clés TSIG dont les droits actuels sont gardés : "+strings.Join(r.TSIGScopes, ", "))
	}
	if len(r.Settings) > 0 {
		var names []string
		for _, k := range r.Settings {
			names = append(names, settingLabels[k])
		}
		out = append(out, "réglages d'accès actuels gardés : "+strings.Join(names, ", "))
	}
	if len(r.Transfers) > 0 {
		out = append(out, "zones dont le droit de copie n'est pas celui de la sauvegarde (droit actuel gardé, aucun pour une zone supprimée depuis) : "+strings.Join(r.Transfers, ", "))
	}
	tokenNames := func(list []Token) string {
		var names []string
		for _, t := range list {
			names = append(names, t.Name+" ("+t.Username+")")
		}
		return strings.Join(names, ", ")
	}
	if len(r.RevokedTokens) > 0 {
		out = append(out, "jetons d'API de la sauvegarde révoqués, car elle vient d'une autre installation (créez-en de nouveaux, ou gardez-les : --keep-tokens) : "+tokenNames(r.RevokedTokens))
	}
	if len(r.Tokens) > 0 {
		out = append(out, "jetons d'API de la sauvegarde actifs sur cette installation, à révoquer s'ils l'avaient été depuis : "+tokenNames(r.Tokens))
	}
	if r.OldFormat {
		out = append(out, "ancien format de sauvegarde : son contenu a pu être modifié par quelqu'un qui a déjà eu une sauvegarde et son mot de passe, vérifiez les comptes ; "+
			"la date, le nœud et la version affichés ne sont pas protégés non plus")
	}
	return strings.Join(out, " ; ")
}

// RestoreOptions are the choices of a restore; the zero value is the safe one.
type RestoreOptions struct {
	// DryRun only checks: nothing is written.
	DryRun bool
	// KeepTokens leaves the API tokens of a backup of another installation
	// active (Result.Tokens), instead of revoking them.
	KeepTokens bool
	// AcceptOldFormat takes a file of the first format, whose content is not
	// protected against someone who once had the data key.
	AcceptOldFormat bool
}

// Restore is RestoreWith the safe options.
func (s *Service) Restore(ctx context.Context, data []byte, password string, dryRun bool) (*Result, error) {
	return s.RestoreWith(ctx, data, password, RestoreOptions{DryRun: dryRun})
}

// RestoreWith replaces the configuration with the backup (or checks it only).
// After a real restore the caller reloads every service.
//
// A backup is an old copy of the credentials, so the restore must not bring
// back access that was taken away since:
//   - every session is revoked (users log in again);
//   - when the backup comes from this installation (it shares at least one
//     account with it), an account deleted here since the backup is restored
//     disabled, with its API tokens revoked; for an account that exists here,
//     the local password is kept when it was changed after the backup, and
//     the local disabled flag and role when they are more restrictive (see
//     mergeUsers). Result.Users lists these accounts;
//   - in the same case, what decides who may enter or copy data keeps its
//     current value (see keepLocal): second factors, access settings, rights
//     of the TSIG keys and transfer rules of the zones. A TSIG key deleted
//     here since the backup is not restored (Result.TSIGKeys);
//   - for users that exist on this node, API tokens that are not active here
//     (revoked or deleted since the backup) stay revoked, and SSO links that
//     were removed here are dropped.
//
// The serial of a zone never goes back either (see raiseSerials).
//
// On a new installation (none of this is known) the accounts of the backup
// work again: this is the disaster recovery case. Its API tokens are revoked,
// unless opt.KeepTokens.
func (s *Service) RestoreWith(ctx context.Context, data []byte, password string, opt RestoreOptions) (*Result, error) {
	if !opt.AcceptOldFormat && isV1(data) {
		return nil, ErrOldFormat
	}
	f, dek, err := s.Open(ctx, data, password)
	if err != nil {
		return nil, err
	}
	res := &Result{DryRun: opt.DryRun, CreatedAt: f.CreatedAt, Version: f.Version, Node: f.Node, Tables: map[string]int{},
		TSIGKeys: []string{}, TSIGScopes: []string{}, Settings: []string{}, Transfers: []string{}, RevokedTokens: []Token{}, Tokens: []Token{},
		OldFormat: f.Format == formatV1, KeyChanged: !hmac.Equal(dek, s.Box.Key())}
	known := map[string]bool{}
	for _, n := range s.Repl.ConfigTableNames() {
		known[n] = true
	}
	for n := range f.Tables {
		if !known[n] {
			return nil, fmt.Errorf("table inconnue dans la sauvegarde : %s", n)
		}
	}
	local, err := localFactors(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	serials, err := localSerials(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	s.raiseSerials(f.Tables["zones"], serials)
	// Same data key: a backup of this installation, even when every
	// account was deleted and recreated since (it must not bring them back).
	same := sameInstall(f.Tables["users"], local.accounts, !res.KeyChanged)
	res.Users = mergeUsers(f.Tables, local.accounts, s.now(), same)
	if same {
		f.Tables["tsig_keys"] = slices.DeleteFunc(f.Tables["tsig_keys"], func(r map[string]any) bool {
			if local.tsig[fmt.Sprint(r["id"])] {
				return false
			}
			res.TSIGKeys = append(res.TSIGKeys, fmt.Sprint(r["name"]))
			return true
		})
		if err := s.keepLocal(ctx, f.Tables, local, dek, res); err != nil {
			return nil, err
		}
	} else if list := activeTokensOf(f.Tables, s.now()); opt.KeepTokens {
		res.Tokens = list
	} else {
		res.RevokedTokens = list
		// The others too (account disabled): it may be enabled again.
		for _, t := range f.Tables["api_tokens"] {
			if t["revoked_at"] == nil {
				t["revoked_at"] = s.now().UnixMilli()
			}
		}
	}
	for n := range known {
		res.Tables[n] = len(f.Tables[n])
	}
	// Nobody could administer the restored configuration.
	if !hasActiveAdmin(f.Tables["users"]) {
		return nil, ErrNoAdmin
	}
	if opt.DryRun {
		// Run the restore and roll it back: the check fails exactly when
		// the restore would (UNIQUE values moved between rows, foreign keys).
		if err := s.Repl.CheckRestore(ctx, f.Tables, func(tx *sql.Tx) error {
			return dropRevokedAccess(ctx, tx, local, s.now())
		}); err != nil {
			return nil, err
		}
		return res, nil
	}
	// Seal and Open wait from the end of the restore transaction until the
	// new key is in place: nothing is encrypted with the old key in between.
	var swap func(key []byte) error
	err = s.Repl.Restore(ctx, f.Tables, func(tx *sql.Tx) error {
		if err := dropRevokedAccess(ctx, tx, local, s.now()); err != nil {
			return err
		}
		if s.OnRestore != nil {
			if err := s.OnRestore(ctx, tx); err != nil {
				return err
			}
		}
		if !res.KeyChanged {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES ('dek', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			s.WrapDEK(dek)); err != nil {
			return err
		}
		swap = s.Box.BeginReplace()
		return nil
	})
	if swap != nil {
		key := dek
		if err != nil {
			key = nil // rolled back: keep the current key
		}
		if serr := swap(key); serr != nil && err == nil {
			err = serr
		}
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// hasActiveAdmin reports whether the backup has an enabled admin account that
// can log in without the SSO provider.
func hasActiveAdmin(users []map[string]any) bool {
	for _, u := range users {
		if fmt.Sprint(u["role"]) == "admin" && fmt.Sprint(u["disabled"]) == "0" && fmt.Sprint(u["password_hash"]) != "" {
			return true
		}
	}
	return false
}

// account is the local state of a user before a restore.
type account struct {
	role              string
	passwordHash      string
	passwordChangedAt int64
	disabled          bool
}

// roleRank orders roles from the least to the most powerful.
var roleRank = map[string]int{"readonly": 0, "operator": 1, "admin": 2}

func asInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		var n int64
		fmt.Sscan(x, &n)
		return n
	}
	return 0
}

// sameInstall reports whether the backup comes from this installation: same
// data key, or a shared account.
func sameInstall(users []map[string]any, local map[string]account, sameKey bool) bool {
	return sameKey || slices.ContainsFunc(users, func(u map[string]any) bool {
		_, ok := local[fmt.Sprint(u["id"])]
		return ok
	})
}

// mergeUsers adjusts the users and API tokens of the backup (tables, in
// place) so that the restore gives back no access removed since the backup,
// and returns the accounts it changed.
//
// A backup from another installation (same false, see sameInstall; or this one
// is new) is restored as is.
// Otherwise:
//   - an account of the backup unknown here was deleted since: restored
//     disabled, its API tokens revoked, its SSO link removed;
//   - for an account known here, the local password (hash and date) is kept
//     when it is more recent, the local disabled flag when it is set, and
//     the local role when it is lower.
func mergeUsers(tables map[string][]map[string]any, local map[string]account, now time.Time, same bool) []UserChange {
	users := tables["users"]
	changes := []UserChange{}
	if !same {
		return changes
	}
	deleted := map[string]bool{}
	for _, u := range users {
		id := fmt.Sprint(u["id"])
		ch := UserChange{ID: id, Username: fmt.Sprint(u["username"]), Kept: []string{}}
		loc, ok := local[id]
		if !ok {
			deleted[id] = true
			u["disabled"] = int64(1)
			ch.Disabled = true
			changes = append(changes, ch)
			continue
		}
		if loc.passwordChangedAt > asInt(u["password_changed_at"]) {
			u["password_hash"], u["password_changed_at"] = loc.passwordHash, loc.passwordChangedAt
			ch.Kept = append(ch.Kept, "password")
		}
		if loc.disabled && asInt(u["disabled"]) == 0 {
			u["disabled"] = int64(1)
			ch.Kept = append(ch.Kept, "disabled")
		}
		if r, ok := roleRank[fmt.Sprint(u["role"])]; !ok || roleRank[loc.role] < r {
			u["role"] = loc.role
			ch.Kept = append(ch.Kept, "role")
		}
		if len(ch.Kept) > 0 {
			changes = append(changes, ch)
		}
	}
	ms := now.UnixMilli()
	// The identity of a deleted account does not come back with it.
	if len(deleted) > 0 {
		tables["sso_links"] = slices.DeleteFunc(tables["sso_links"], func(l map[string]any) bool { return deleted[fmt.Sprint(l["user_id"])] })
	}
	for _, t := range tables["api_tokens"] {
		if deleted[fmt.Sprint(t["user_id"])] && t["revoked_at"] == nil {
			t["revoked_at"] = ms
		}
	}
	return changes
}

// factors lists the accounts and the access present on this node before a
// restore.
type factors struct {
	accounts map[string]account
	users    map[string]bool
	tokens   map[string]bool // api_tokens.id, active only
	sso      map[string]bool // sso_links.id (a new link gets a new id)
	tsig     map[string]bool // tsig_keys.id
}

// idSet returns the values of a one-column query.
func idSet(ctx context.Context, db *store.DB, query string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		set[k] = true
	}
	return set, rows.Err()
}

func localFactors(ctx context.Context, db *store.DB) (*factors, error) {
	f := &factors{accounts: map[string]account{}}
	rows, err := db.QueryContext(ctx, `SELECT id, role, password_hash, password_changed_at, disabled FROM users`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var a account
		if err := rows.Scan(&id, &a.role, &a.passwordHash, &a.passwordChangedAt, &a.disabled); err != nil {
			rows.Close()
			return nil, err
		}
		f.accounts[id] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, q := range []struct {
		sql string
		set *map[string]bool
	}{
		{`SELECT id FROM users`, &f.users},
		{`SELECT id FROM api_tokens WHERE revoked_at IS NULL`, &f.tokens},
		{`SELECT id FROM sso_links`, &f.sso},
		{`SELECT id FROM tsig_keys`, &f.tsig},
	} {
		if *q.set, err = idSet(ctx, db, q.sql); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// dropRevokedAccess runs at the end of the restore transaction (see Restore).
func dropRevokedAccess(ctx context.Context, tx *sql.Tx, local *factors, now time.Time) error {
	ms := now.UnixMilli()
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL`, ms); err != nil {
		return err
	}
	// Those of a node cut off, unknown here, end when it is back.
	if _, err := tx.ExecContext(ctx, `UPDATE users SET sessions_gen = ?, sessions_kept = ''`, ids.New()); err != nil {
		return err
	}
	tokens, err := tx.QueryContext(ctx, `SELECT id, user_id FROM api_tokens WHERE revoked_at IS NULL`)
	if err != nil {
		return err
	}
	var revoke []string
	for tokens.Next() {
		var id, user string
		if err := tokens.Scan(&id, &user); err != nil {
			tokens.Close()
			return err
		}
		if local.users[user] && !local.tokens[id] {
			revoke = append(revoke, id)
		}
	}
	tokens.Close()
	if err := tokens.Err(); err != nil {
		return err
	}
	for _, id := range revoke {
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE id = ?`, ms, id); err != nil {
			return err
		}
	}
	links, err := tx.QueryContext(ctx, `SELECT user_id, id FROM sso_links`)
	if err != nil {
		return err
	}
	var drop []string
	for links.Next() {
		var user, id string
		if err := links.Scan(&user, &id); err != nil {
			links.Close()
			return err
		}
		if local.users[user] && !local.sso[id] {
			drop = append(drop, id)
		}
	}
	links.Close()
	if err := links.Err(); err != nil {
		return err
	}
	for _, id := range drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sso_links WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// ---- automatic backups ----

// AutoDir is where daily backups are kept.
func AutoDir(dataDir string) string { return filepath.Join(dataDir, "backups") }

// AutoKeep is the number of daily backups kept.
const AutoKeep = 7

// AutoFile describes a stored backup.
type AutoFile struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"createdAt"`
}

// Auto writes today's backup if missing and removes the oldest ones.
func (s *Service) Auto(ctx context.Context, dataDir, password string) (string, error) {
	dir := AutoDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Left by a stop or a full disk in the middle of a write (each day has its
	// own name: nothing else would remove them).
	parts, _ := filepath.Glob(filepath.Join(dir, "leazone-*.yaml.tmp"))
	for _, p := range parts {
		_ = os.Remove(p)
	}
	name := "leazone-" + s.now().UTC().Format("20060102") + ".yaml"
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err == nil {
		return "", nil
	}
	data, err := s.Create(ctx, password)
	if err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	err = os.WriteFile(tmp, data, 0o600)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp) // half a file would only fill the disk more
		return "", err
	}
	files, _ := ListAuto(dataDir)
	// Files of days to come were written before today, with a wrong clock:
	// kept as the newest, they would push out the real ones.
	sort.SliceStable(files, func(i, j int) bool { return !Future(files[i].Name, s.now()) && Future(files[j].Name, s.now()) })
	for i := AutoKeep; i < len(files); i++ {
		_ = os.Remove(filepath.Join(dir, files[i].Name))
	}
	return path, nil
}

// Future reports whether the name of a daily backup has a day after tomorrow
// or later: the clock was wrong when it was written. (Tomorrow: a clock set
// back a little around midnight.)
func Future(name string, now time.Time) bool {
	day, err := time.Parse("leazone-20060102.yaml", name)
	return err == nil && day.After(now.UTC().AddDate(0, 0, 1))
}

// ListAuto lists stored backups, newest first.
func ListAuto(dataDir string) ([]AutoFile, error) {
	entries, err := os.ReadDir(AutoDir(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return []AutoFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []AutoFile{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "leazone-") || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, AutoFile{Name: e.Name(), Size: fi.Size(), CreatedAt: fi.ModTime().UTC()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// ValidAutoName reports whether name is a stored backup file name.
func ValidAutoName(name string) bool {
	if !strings.HasPrefix(name, "leazone-") || !strings.HasSuffix(name, ".yaml") || strings.ContainsAny(name, "/\\") {
		return false
	}
	return filepath.Base(name) == name
}
