// Package dnsupdate manages the TSIG keys of the dynamic DNS updates
// (RFC 2136, for cert-manager, external-dns, acme.sh…) and of the zone
// transfers, and applies the updates the DNS server receives signed with one
// of them.
package dnsupdate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// Algorithms of the keys (RFC 8945 recommends HMAC-SHA256).
const (
	AlgSHA256 = "hmac-sha256"
	AlgSHA512 = "hmac-sha512"
)

// Usages of the keys. A key has one usage for life: a key given to a tool
// for updates never copies a zone, a key given to a secondary server never
// changes a record.
const (
	UsageUpdate   = "update"
	UsageTransfer = dnsconf.KeyUsageTransfer
)

// Key is a TSIG key. The secret is never part of it: it is shown once,
// at creation.
type Key struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Algorithm string    `json:"algorithm"`
	Usage     string    `json:"usage"`
	Zones     []string  `json:"zones"` // zone ids (updates only)
	Names     []string  `json:"names"` // name patterns, empty = every name
	Types     []string  `json:"types"` // record types, empty = every type
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// KeyInput is what an administrator provides. Name, algorithm, usage and
// secret are only read at creation.
type KeyInput struct {
	Name      string   `json:"name"`
	Algorithm string   `json:"algorithm"`
	Usage     string   `json:"usage"`  // "" = update
	Secret    string   `json:"secret"` // base64, for a transfer key made on the other server ("" = new)
	Zones     []string `json:"zones"`
	Names     []string `json:"names"`
	Types     []string `json:"types"`
}

// Store manages the keys (table tsig_keys).
type Store struct {
	db  *store.DB
	box *secrets.Box
	dns *dnsconf.Store
	Now func() time.Time
}

// UseSignature implements dnssrv.UseSignature (table tsig_used, replicated).
func (s *Store) UseSignature(ctx context.Context, key, mac string, until time.Time) (fresh bool, err error) {
	h := sha256.Sum256([]byte(key + "\x00" + mac))
	res, err := s.db.ExecContext(ctx, `INSERT INTO tsig_used(id, expires_at) VALUES (?, ?) ON CONFLICT(id) DO NOTHING`,
		hex.EncodeToString(h[:]), until.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// PurgeSignatures forgets the signatures that are too old to be accepted.
func (s *Store) PurgeSignatures(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tsig_used WHERE expires_at < ?`, s.Now().UnixMilli())
	return err
}

// NewStore returns a Store.
func NewStore(db *store.DB, box *secrets.Box, zones *dnsconf.Store) *Store {
	return &Store{db: db, box: box, dns: zones, Now: time.Now}
}

func aad(id string) string { return "tsig:" + id }

const cols = `id, name, algorithm, usage, zones, names, types, created_at, updated_at`

func scanKey(row interface{ Scan(...any) error }, enc *string) (*Key, error) {
	var k Key
	var zones, names, types string
	var c, u int64
	dest := []any{&k.ID, &k.Name, &k.Algorithm, &k.Usage, &zones, &names, &types, &c, &u}
	if enc != nil {
		dest = append(dest, enc)
	}
	if err := row.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	for _, p := range []struct {
		raw string
		out *[]string
	}{{zones, &k.Zones}, {names, &k.Names}, {types, &k.Types}} {
		if err := json.Unmarshal([]byte(p.raw), p.out); err != nil {
			return nil, fmt.Errorf("tsig key %s: %w", k.ID, err)
		}
		if *p.out == nil {
			*p.out = []string{}
		}
	}
	k.CreatedAt, k.UpdatedAt = time.UnixMilli(c).UTC(), time.UnixMilli(u).UTC()
	return &k, nil
}

// List returns every key, sorted by name.
func (s *Store) List(ctx context.Context) ([]*Key, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cols+` FROM tsig_keys ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Key{}
	for rows.Next() {
		k, err := scanKey(rows, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Get returns one key.
func (s *Store) Get(ctx context.Context, id string) (*Key, error) {
	return scanKey(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM tsig_keys WHERE id = ?`, id), nil)
}

// ByName returns a key by its name (with or without the final dot).
func (s *Store) ByName(ctx context.Context, name string) (*Key, error) {
	return scanKey(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM tsig_keys WHERE name = ?`, normName(name)), nil)
}

func normName(n string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".") }

// check validates the zones, names and types of a key. had are the zones it has
// already: one deleted since is kept (it gives no right, and an undo of the
// deletion brings the zone back with the same id), instead of refusing every
// change of the key.
func (s *Store) check(ctx context.Context, in *KeyInput, had []string, errs dnsconf.Validation) error {
	zones := []string{}
	for _, id := range in.Zones {
		if slices.Contains(zones, id) {
			continue
		}
		if _, err := s.dns.Zone(ctx, id); err != nil && !(errors.Is(err, store.ErrNotFound) && slices.Contains(had, id)) {
			if errors.Is(err, store.ErrNotFound) {
				errs["zones"] = "zone inconnue : " + id
				continue
			}
			return err
		}
		zones = append(zones, id)
	}
	if len(zones) == 0 && errs["zones"] == "" {
		errs["zones"] = "choisissez au moins une zone"
	}
	in.Zones = zones
	names := []string{}
	for _, n := range in.Names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || slices.Contains(names, n) {
			continue
		}
		if err := checkPattern(n); err != nil {
			errs["names"] = err.Error()
		}
		names = append(names, n)
	}
	if len(names) > 50 {
		errs["names"] = "50 noms maximum"
	}
	in.Names = names
	types := []string{}
	for _, t := range in.Types {
		t = strings.ToUpper(strings.TrimSpace(t))
		if t == "" || slices.Contains(types, t) {
			continue
		}
		if !slices.Contains(dnsconf.RecordTypes, t) {
			errs["types"] = "type inconnu : " + t
		}
		types = append(types, t)
	}
	in.Types = types
	return nil
}

// checkPattern validates a name pattern: a name relative to the zone ("@"
// for the apex), where "*" stands for any sequence of characters.
func checkPattern(p string) error {
	if p == "@" || p == "*" {
		return nil
	}
	if len(p) > 253 || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.Contains(p, "..") {
		return fmt.Errorf("nom invalide : %s", p)
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '*') {
			return fmt.Errorf("caractère non autorisé dans %q (lettres, chiffres, tiret, souligné, point, *)", p)
		}
	}
	return nil
}

// matchPattern reports whether a relative name matches a pattern ("*" =
// any sequence of characters, dots included).
func matchPattern(p, name string) bool {
	if p == name {
		return true
	}
	if !strings.Contains(p, "*") {
		return false
	}
	parts := strings.Split(p, "*")
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	rest := name[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(rest, part) && len(rest) >= len(part)
		}
		j := strings.Index(rest, part)
		if j < 0 {
			return false
		}
		rest = rest[j+len(part):]
	}
	return true
}

// Allows tells whether the key may change records of a relative name and
// type in one of its zones.
func (k *Key) Allows(name, typ string) bool {
	if len(k.Types) > 0 && !slices.Contains(k.Types, typ) {
		return false
	}
	if len(k.Names) == 0 {
		return true
	}
	// An NS record hands over every name below its own, and a DNAME redirects
	// them: the names of the key do not cover these. It must be asked for.
	if (typ == "NS" || typ == "DNAME") && len(k.Types) == 0 {
		return false
	}
	for _, p := range k.Names {
		if matchPattern(p, name) {
			return true
		}
	}
	return false
}

// newSecret returns a random secret as long as the hash output (RFC 8945
// §6: at least as long as the MAC).
func newSecret(alg string) []byte {
	n := 32
	if alg == AlgSHA512 {
		n = 64
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Create adds a key and returns it with its new secret (base64), shown once.
// The secret is "" when the caller gave it.
func (s *Store) Create(ctx context.Context, in KeyInput) (*Key, string, error) {
	errs := dnsconf.Validation{}
	name := normName(in.Name)
	if name == "" {
		errs["name"] = "nom obligatoire (ex. : cert-manager)"
	} else if _, ok := dns.IsDomainName(name); !ok || len(name) > 200 || checkPattern(name) != nil || strings.Contains(name, "*") {
		errs["name"] = "nom invalide : lettres, chiffres, tiret, souligné et point"
	}
	if in.Algorithm == "" {
		in.Algorithm = AlgSHA256
	}
	in.Algorithm = strings.ToLower(strings.TrimSuffix(in.Algorithm, "."))
	if in.Algorithm != AlgSHA256 && in.Algorithm != AlgSHA512 {
		errs["algorithm"] = "algorithme attendu : hmac-sha256 ou hmac-sha512"
	}
	var secret []byte
	switch in.Usage {
	case "", UsageUpdate:
		in.Usage = UsageUpdate
		if in.Secret != "" {
			errs["secret"] = "le secret d'une clé de mise à jour est créé par le serveur"
		}
		if err := s.check(ctx, &in, nil, errs); err != nil {
			return nil, "", err
		}
	case UsageTransfer:
		// Which zones it may copy is chosen on each zone.
		in.Zones, in.Names, in.Types = []string{}, []string{}, []string{}
		if in.Secret != "" {
			var err error
			// 128 bits at least (RFC 8945 asks for the length of the hash,
			// some servers make shorter keys).
			if secret, err = base64.StdEncoding.DecodeString(strings.TrimSpace(in.Secret)); err != nil || len(secret) < 16 || len(secret) > 256 {
				errs["secret"] = "secret en base64 attendu, d'au moins 16 octets"
			}
		}
	default:
		errs["usage"] = "usage attendu : update ou transfer"
	}
	if len(errs) > 0 {
		return nil, "", errs
	}
	id := ids.New()
	if secret == nil {
		secret = newSecret(in.Algorithm)
	}
	now := s.Now().UnixMilli()
	z, _ := json.Marshal(in.Zones)
	n, _ := json.Marshal(in.Names)
	t, _ := json.Marshal(in.Types)
	_, err := s.db.ExecContext(ctx, `INSERT INTO tsig_keys(id, name, algorithm, usage, secret_enc, zones, names, types, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, name, in.Algorithm, in.Usage, s.box.Seal(secret, aad(id)), string(z), string(n), string(t), now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, "", dnsconf.ErrConflict{Msg: fmt.Sprintf("la clé %s existe déjà", name)}
		}
		return nil, "", err
	}
	k, err := s.Get(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if in.Secret != "" {
		return k, "", nil // given by the caller: nothing to show
	}
	return k, base64.StdEncoding.EncodeToString(secret), nil
}

// Update changes the zones, names and types of a key (not its name nor
// its secret: a new key is made for that).
func (s *Store) Update(ctx context.Context, id string, in KeyInput) (*Key, error) {
	k, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if k.Usage != UsageUpdate {
		return nil, dnsconf.ErrConflict{Msg: "une clé de transfert n'a pas de réglage : choisissez-la dans les zones à copier"}
	}
	errs := dnsconf.Validation{}
	if err := s.check(ctx, &in, k.Zones, errs); err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return nil, errs
	}
	z, _ := json.Marshal(in.Zones)
	n, _ := json.Marshal(in.Names)
	t, _ := json.Marshal(in.Types)
	if _, err := s.db.ExecContext(ctx, `UPDATE tsig_keys SET zones = ?, names = ?, types = ?, updated_at = ? WHERE id = ?`,
		string(z), string(n), string(t), s.Now().UnixMilli(), id); err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// Delete removes a key. A key that signs transfers is kept while a zone uses
// it: the zone would no longer be protected, or no longer be copied.
func (s *Store) Delete(ctx context.Context, id string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		var zone string
		err := tx.QueryRowContext(ctx, `SELECT name FROM secondary_zones WHERE tsig_key_id = ?1
			UNION ALL SELECT z.name FROM zones z, json_each(CASE z.transfer WHEN '' THEN '{}' ELSE z.transfer END, '$.keys') k WHERE k.value = ?1 LIMIT 1`, id).Scan(&zone)
		if err == nil {
			return dnsconf.ErrConflict{Msg: "cette clé sert aux transferts de la zone " + zone + " : retirez-la de la zone d'abord"}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM tsig_keys WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

// ServerKeys returns every key with its secret, for the DNS server. A key
// whose secret cannot be opened (data key replaced) is left out.
func (s *Store) ServerKeys(ctx context.Context) ([]dnssrv.TSIGKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cols+`, secret_enc FROM tsig_keys`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dnssrv.TSIGKey
	for rows.Next() {
		var enc string
		k, err := scanKey(rows, &enc)
		if err != nil {
			return nil, err
		}
		secret, err := s.box.Open(enc, aad(k.ID))
		if err != nil {
			continue
		}
		alg := dns.HmacSHA256
		if k.Algorithm == AlgSHA512 {
			alg = dns.HmacSHA512
		}
		out = append(out, dnssrv.TSIGKey{ID: k.ID, Transfer: k.Usage == UsageTransfer, Name: dns.Fqdn(k.Name), Algorithm: alg, Secret: secret})
	}
	return out, rows.Err()
}
