package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// keepLocal puts back in the tables of a backup of this installation the
// current values of what decides who may enter or copy data, and notes in res
// those that differ:
//   - TOTP, passkeys and unused recovery codes of the accounts that exist
//     here and in the backup. With those of the backup, an account whose
//     factor was replaced since would have an old factor, or none. Those of an
//     account created since go away with it;
//   - the access settings (repl.AccessSettings), absent when they are here;
//   - zones, names and types of the TSIG keys;
//   - transfer rules of the zones, none for a zone deleted here since;
//   - SSO identities that get no account by themselves.
func (s *Service) keepLocal(ctx context.Context, tables map[string][]map[string]any, local *factors, dek []byte, res *Result) error {
	cur, err := s.Repl.Export(ctx)
	if err != nil {
		return err
	}
	if err := s.dropUsedCodes(ctx, cur); err != nil {
		return err
	}
	cur = normalizeTables(cur)
	if res.KeyChanged {
		if err := s.reseal(cur, dek); err != nil {
			return err
		}
	}
	keepFactors(tables, cur, local, res)
	tables["sso_refusals"] = cur["sso_refusals"]

	access := func(r map[string]any) bool { return slices.Contains(repl.AccessSettings, fmt.Sprint(r["key"])) }
	old, now := map[string]any{}, map[string]any{}
	for _, r := range tables["settings"] {
		old[fmt.Sprint(r["key"])] = r["value"]
	}
	tables["settings"] = slices.DeleteFunc(tables["settings"], access)
	for _, r := range cur["settings"] {
		if access(r) {
			now[fmt.Sprint(r["key"])] = r["value"]
			tables["settings"] = append(tables["settings"], r)
		}
	}
	for _, k := range repl.AccessSettings {
		if old[k] != now[k] {
			res.Settings = append(res.Settings, k)
		}
	}

	keys := byID(cur["tsig_keys"], "id")
	for _, r := range tables["tsig_keys"] {
		if copyCols(r, keys[fmt.Sprint(r["id"])], "zones", "names", "types", "usage") {
			res.TSIGScopes = append(res.TSIGScopes, fmt.Sprint(r["name"]))
		}
	}
	zones := byID(cur["zones"], "id")
	for _, r := range tables["zones"] {
		z := zones[fmt.Sprint(r["id"])]
		if z == nil {
			z = map[string]any{"transfer": ""}
		}
		if copyCols(r, z, "transfer") {
			res.Transfers = append(res.Transfers, fmt.Sprint(r["name"]))
		}
	}
	return nil
}

func byID(rows []map[string]any, col string) map[string]map[string]any {
	out := make(map[string]map[string]any, len(rows))
	for _, r := range rows {
		out[fmt.Sprint(r[col])] = r
	}
	return out
}

// copyCols copies columns from src to dst and tells whether one differed. A
// column that dst does not have (older schema) is not a difference.
func copyCols(dst, src map[string]any, cols ...string) (changed bool) {
	for _, c := range cols {
		if v, ok := dst[c]; ok && v != src[c] {
			changed = true
		}
		dst[c] = src[c]
	}
	return changed
}

// keepFactors replaces the second factors of the accounts that exist here.
func keepFactors(tables, cur map[string][]map[string]any, local *factors, res *Result) {
	differ := map[string]bool{}
	accounts := byID(tables["users"], "id")
	for _, t := range []struct{ table, id, version string }{
		{"totp", "user_id", "created_at"},
		{"webauthn_credentials", "id", "credential_id"},
		{"recovery_codes", "id", "created_at"},
	} {
		mine := func(r map[string]any) bool { return local.users[fmt.Sprint(r["user_id"])] }
		saved, now := byID(tables[t.table], t.id), byID(cur[t.table], t.id)
		tables[t.table] = slices.DeleteFunc(tables[t.table], func(r map[string]any) bool {
			// A code used since is only missing: nothing to report.
			if mine(r) && now[fmt.Sprint(r[t.id])] == nil && t.table != "recovery_codes" {
				differ[fmt.Sprint(r["user_id"])] = true
			}
			return mine(r)
		})
		for _, r := range cur[t.table] {
			if accounts[fmt.Sprint(r["user_id"])] == nil {
				// Created since the backup: the restore removes the account,
				// and a factor without account would make it fail.
				continue
			}
			b := saved[fmt.Sprint(r[t.id])]
			if b == nil || fmt.Sprint(b[t.version]) != fmt.Sprint(r[t.version]) {
				differ[fmt.Sprint(r["user_id"])] = true
			}
			if t.table == "recovery_codes" && res.KeyChanged {
				// Their hash depends on the data key: only those of the
				// backup work with its key.
				if b != nil {
					tables[t.table] = append(tables[t.table], b)
				}
				continue
			}
			tables[t.table] = append(tables[t.table], r)
		}
	}
	// A passkey deleted with its account, then registered on another one.
	seen := map[string]bool{}
	for _, r := range cur["webauthn_credentials"] {
		seen[fmt.Sprint(r["credential_id"])] = true
	}
	tables["webauthn_credentials"] = slices.DeleteFunc(tables["webauthn_credentials"], func(r map[string]any) bool {
		return !local.users[fmt.Sprint(r["user_id"])] && seen[fmt.Sprint(r["credential_id"])]
	})
	for _, u := range tables["users"] {
		id := fmt.Sprint(u["id"])
		if !differ[id] {
			continue
		}
		i := slices.IndexFunc(res.Users, func(c UserChange) bool { return c.ID == id })
		if i < 0 {
			i = len(res.Users)
			res.Users = append(res.Users, UserChange{ID: id, Username: fmt.Sprint(u["username"]), Kept: []string{}})
		}
		res.Users[i].Kept = append(res.Users[i].Kept, "factors")
	}
}

// raiseSerials gives each restored zone that exists here (same id, or same
// name when it was created again) a serial after the current one. With the
// lower one of the backup, the servers that copy the zone would keep what they
// have, that is the content from before the restore.
func (s *Service) raiseSerials(zones []map[string]any, local []zoneSerial) {
	next := dnsconf.Store{Now: s.now}
	for _, z := range zones {
		serial, found := uint32(asInt(z["serial"])), false //nolint:gosec // a serial is 32 bits
		for _, l := range local {
			if l.id != fmt.Sprint(z["id"]) && !strings.EqualFold(l.name, fmt.Sprint(z["name"])) {
				continue
			}
			found = true
			if dnssrv.SerialNewer(l.serial, serial) {
				serial = l.serial
			}
		}
		if found {
			z["serial"] = int64(next.NextSerial(serial))
		}
	}
}

// zoneSerial is the serial of a zone before a restore.
type zoneSerial struct {
	id, name string
	serial   uint32
}

func localSerials(ctx context.Context, db *store.DB) ([]zoneSerial, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name, serial FROM zones`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []zoneSerial
	for rows.Next() {
		var z zoneSerial
		if err := rows.Scan(&z.id, &z.name, &z.serial); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// reseal encrypts the current secrets kept by keepLocal with the data key of
// the backup. One that cannot be read is left as it is: it does not work now
// either.
func (s *Service) reseal(cur map[string][]map[string]any, dek []byte) error {
	box, err := secrets.NewBox(dek)
	if err != nil {
		return err
	}
	again := func(m map[string]any, field, aad string) {
		sealed, _ := m[field].(string)
		if sealed == "" {
			return
		}
		if pt, err := s.Box.Open(sealed, aad); err == nil {
			m[field] = box.Seal(pt, aad)
		}
	}
	for _, r := range cur["totp"] {
		again(r, "secret_enc", "totp:"+fmt.Sprint(r["user_id"]))
	}
	for _, r := range cur["settings"] {
		var v map[string]any
		if str, _ := r["value"].(string); json.Unmarshal([]byte(str), &v) != nil {
			continue
		}
		switch r["key"] {
		case "sso":
			again(v, "secretSealed", "settings:sso-secret:"+fmt.Sprint(v["issuer"]))
		case "general":
			again(v, "backupPasswordSealed", "settings:backup-password")
		case "backup_destinations":
			items, _ := v["items"].([]any)
			for _, it := range items {
				if d, ok := it.(map[string]any); ok {
					again(d, "secretEnc", "backup-destination:"+fmt.Sprint(d["id"]))
				}
			}
		default:
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		r["value"] = string(b)
	}
	return nil
}

// activeTokensOf lists the API tokens of a backup that work once restored.
func activeTokensOf(tables map[string][]map[string]any, now time.Time) []Token {
	users := byID(tables["users"], "id")
	out := []Token{}
	for _, t := range tables["api_tokens"] {
		u := users[fmt.Sprint(t["user_id"])]
		if u == nil || asInt(u["disabled"]) != 0 || t["revoked_at"] != nil ||
			t["expires_at"] != nil && asInt(t["expires_at"]) <= now.UnixMilli() {
			continue
		}
		out = append(out, Token{ID: fmt.Sprint(t["id"]), Username: fmt.Sprint(u["username"]), Name: fmt.Sprint(t["name"]),
			Scope: fmt.Sprint(t["scope"]), CreatedAt: time.UnixMilli(asInt(t["created_at"])).UTC()})
	}
	return out
}
