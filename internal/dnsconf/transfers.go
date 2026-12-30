package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Zone transfers. A zone of this server may be copied by the servers its
// Transfer rule allows (nobody by default). A secondary zone is the other
// way round: a read-only copy of a zone of another server. Its definition is
// configuration; its content is fetched by each node for itself.

// KeyUsageTransfer is the usage of the TSIG keys that sign transfers (see
// dnsupdate.Key).
const KeyUsageTransfer = "transfer"

// Transfer tells who may copy a zone. With networks and keys, a request must
// match both: a key makes an address list stricter, never wider.
type Transfer struct {
	Networks []string `json:"networks"` // CIDRs
	Keys     []string `json:"keys"`     // TSIG key ids (usage "transfer")
	Notify   []string `json:"notify"`   // IP:port told of each change
}

// Enabled reports whether someone may copy the zone.
func (t Transfer) Enabled() bool { return len(t.Networks) > 0 || len(t.Keys) > 0 }

const (
	maxTransferItems  = 50
	maxNotify         = 10
	maxPrimaries      = 5
	maxSecondaryZones = 100
)

func parseTransfer(raw string) (Transfer, error) {
	t := Transfer{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &t); err != nil {
			return t, err
		}
	}
	for _, l := range []*[]string{&t.Networks, &t.Keys, &t.Notify} {
		if *l == nil {
			*l = []string{}
		}
	}
	return t, nil
}

// parseServer reads "IP" or "IP:port" (port 53 by default).
func parseServer(in string) (netip.AddrPort, error) {
	in = strings.TrimSpace(in)
	ap, err := netip.ParseAddrPort(in)
	if err != nil {
		a, aerr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(in, "["), "]"))
		if aerr != nil {
			return ap, fmt.Errorf("adresse IP attendue, avec un port si ce n'est pas 53 : %s", in)
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if a := ap.Addr(); ap.Port() == 0 || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ap, fmt.Errorf("adresse non utilisable : %s", in)
	}
	return ap, nil
}

// servers normalizes a list of servers, without duplicates.
func servers(in []string, most int) ([]string, error) {
	out := []string{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		ap, err := parseServer(s)
		if err != nil {
			return nil, err
		}
		if n := ap.String(); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > most {
		return nil, fmt.Errorf("%d adresses maximum", most)
	}
	return out, nil
}

// checkTransferKey checks that id is a key made for transfers: a key of the
// dynamic updates never gets the right to copy a zone.
func checkTransferKey(ctx context.Context, tx *sql.Tx, id string) error {
	var name, usage string
	err := tx.QueryRowContext(ctx, `SELECT name, usage FROM tsig_keys WHERE id = ?`, id).Scan(&name, &usage)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("clé TSIG inconnue")
	}
	if err != nil {
		return err
	}
	if usage != KeyUsageTransfer {
		return fmt.Errorf("la clé %s sert aux mises à jour dynamiques : créez une clé pour les transferts", name)
	}
	return nil
}

// SetZoneTransfer changes who may copy a zone. The content of the zone does
// not change, nor its serial.
func (s *Store) SetZoneTransfer(ctx context.Context, id string, in Transfer) (*Zone, error) {
	errs := Validation{}
	nets := []string{}
	for _, n := range in.Networks {
		if strings.TrimSpace(n) == "" {
			continue
		}
		p, err := config.ParsePrefixOrAddr(n)
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			errs["networks"] = "adresse ou réseau invalide : " + n
			continue
		}
		if v := p.String(); !slices.Contains(nets, v) {
			nets = append(nets, v)
		}
		if p.Bits() == 0 && len(in.Keys) == 0 {
			errs["networks"] = "pour autoriser toutes les adresses, choisissez aussi une clé TSIG"
		}
	}
	if len(nets) > maxTransferItems {
		errs["networks"] = fmt.Sprintf("%d réseaux maximum", maxTransferItems)
	}
	notify, err := servers(in.Notify, maxNotify)
	if err != nil {
		errs["notify"] = err.Error()
	}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		keys := []string{}
		for _, k := range in.Keys {
			if slices.Contains(keys, k) {
				continue
			}
			if err := checkTransferKey(ctx, tx, k); err != nil {
				errs["keys"] = err.Error()
			}
			keys = append(keys, k)
		}
		if len(keys) > maxTransferItems {
			errs["keys"] = fmt.Sprintf("%d clés maximum", maxTransferItems)
		}
		if len(errs) > 0 {
			return errs
		}
		raw := ""
		if len(nets)+len(keys)+len(notify) > 0 {
			b, _ := json.Marshal(Transfer{Networks: nets, Keys: keys, Notify: notify})
			raw = string(b)
		}
		res, err := tx.ExecContext(ctx, `UPDATE zones SET transfer = ?, updated_at = ? WHERE id = ?`, raw, s.Now().UnixMilli(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.Zone(ctx, id)
}

// BumpSerial raises the serial of a zone that is still at old. It is for the
// changes made without the store: DHCP records and new signatures, which the
// secondaries would not see otherwise.
func (s *Store) BumpSerial(ctx context.Context, id string, old uint32) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE zones SET serial = ? WHERE id = ? AND serial = ?`, s.nextSerial(old), id, old)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SecondaryZone is the definition of a zone copied from another server.
type SecondaryZone struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`      // of the name: primary or reverse, as for Zone
	Primaries []string  `json:"primaries"` // IP:port, in the order tried
	TSIGKeyID string    `json:"tsigKeyId"` // "" = not signed
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// SecondaryInput is what a user provides. The name is only read at creation.
type SecondaryInput struct {
	Name      string   `json:"name"`
	Primaries []string `json:"primaries"`
	TSIGKeyID string   `json:"tsigKeyId"`
}

const secondaryCols = `id, name, primaries, tsig_key_id, created_at, updated_at`

func scanSecondary(row interface{ Scan(...any) error }) (*SecondaryZone, error) {
	var z SecondaryZone
	var prim string
	var c, u int64
	err := row.Scan(&z.ID, &z.Name, &prim, &z.TSIGKeyID, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(prim), &z.Primaries); err != nil {
		return nil, fmt.Errorf("secondary zone %s: %w", z.ID, err)
	}
	z.Kind = KindPrimary
	if IsReverseName(z.Name) {
		z.Kind = KindReverse
	}
	z.CreatedAt, z.UpdatedAt = time.UnixMilli(c), time.UnixMilli(u)
	return &z, nil
}

// SecondaryZones lists the secondary zones by name.
func (s *Store) SecondaryZones(ctx context.Context) ([]*SecondaryZone, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+secondaryCols+` FROM secondary_zones ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecondaryZone{}
	for rows.Next() {
		z, err := scanSecondary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// SecondaryZone returns one secondary zone.
func (s *Store) SecondaryZone(ctx context.Context, id string) (*SecondaryZone, error) {
	return scanSecondary(s.db.QueryRowContext(ctx, `SELECT `+secondaryCols+` FROM secondary_zones WHERE id = ?`, id))
}

// CheckZoneName checks, in the transaction of an undo (package history), that
// a zone put back is not also a secondary zone.
func CheckZoneName(ctx context.Context, tx *sql.Tx, name string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM secondary_zones WHERE name = ?`, name).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrConflict{fmt.Sprintf("%s est maintenant une zone secondaire, copiée d'un autre serveur", name)}
	}
	return nil
}

// CheckSecondaryZone checks the same way a secondary zone put back: its name
// is free and its key still exists.
func CheckSecondaryZone(ctx context.Context, tx *sql.Tx, name, keyID string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM zones WHERE name = ?`, name).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrConflict{fmt.Sprintf("la zone %s existe déjà", name)}
	}
	if keyID == "" {
		return nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tsig_keys WHERE id = ? AND usage = ?`, keyID, KeyUsageTransfer).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict{"sa clé TSIG n'existe plus"}
	}
	return nil
}

func checkSecondary(ctx context.Context, tx *sql.Tx, in *SecondaryInput, errs Validation) {
	list, err := servers(in.Primaries, maxPrimaries)
	switch {
	case err != nil:
		errs["primaries"] = err.Error()
	case len(list) == 0:
		errs["primaries"] = "indiquez l'adresse d'au moins un serveur primaire"
	}
	in.Primaries = list
	if in.TSIGKeyID != "" {
		if err := checkTransferKey(ctx, tx, in.TSIGKeyID); err != nil {
			errs["tsigKeyId"] = err.Error()
		}
	}
}

// CreateSecondaryZone validates and inserts a secondary zone.
func (s *Store) CreateSecondaryZone(ctx context.Context, in SecondaryInput) (*SecondaryZone, error) {
	id := ids.New()
	errs := Validation{}
	name, _, err := NormalizeZoneName(in.Name)
	if err != nil {
		errs["name"] = err.Error()
	}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		checkSecondary(ctx, tx, &in, errs)
		if len(errs) > 0 {
			return errs
		}
		var local, copies int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM zones WHERE name = ?), (SELECT COUNT(*) FROM secondary_zones)`,
			name).Scan(&local, &copies); err != nil {
			return err
		}
		if local > 0 {
			return ErrConflict{fmt.Sprintf("la zone %s existe déjà", name)}
		}
		if copies >= maxSecondaryZones {
			return ErrConflict{fmt.Sprintf("%d zones secondaires maximum", maxSecondaryZones)}
		}
		raw, _ := json.Marshal(in.Primaries)
		now := s.Now().UnixMilli()
		_, err := tx.ExecContext(ctx, `INSERT INTO secondary_zones(id, name, primaries, tsig_key_id, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, id, name, string(raw), in.TSIGKeyID, now, now)
		if err != nil && strings.Contains(err.Error(), "UNIQUE") {
			return ErrConflict{fmt.Sprintf("la zone %s existe déjà", name)}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.SecondaryZone(ctx, id)
}

// UpdateSecondaryZone changes the primaries and the key of a secondary zone.
func (s *Store) UpdateSecondaryZone(ctx context.Context, id string, in SecondaryInput) (*SecondaryZone, error) {
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		errs := Validation{}
		checkSecondary(ctx, tx, &in, errs)
		if len(errs) > 0 {
			return errs
		}
		raw, _ := json.Marshal(in.Primaries)
		res, err := tx.ExecContext(ctx, `UPDATE secondary_zones SET primaries = ?, tsig_key_id = ?, updated_at = ? WHERE id = ?`,
			string(raw), in.TSIGKeyID, s.Now().UnixMilli(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.SecondaryZone(ctx, id)
}

// DeleteSecondaryZone removes a secondary zone. The content is removed by
// each node (see DropOrphanCopies).
func (s *Store) DeleteSecondaryZone(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM secondary_zones WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ZoneCopy describes the content this node holds of a secondary zone.
type ZoneCopy struct {
	Serial        uint32
	Records       int
	Primary       string // server of the last transfer
	TransferredAt time.Time
	CheckedAt     time.Time // last time a primary confirmed the content
}

// SaveCopy replaces the content of a secondary zone, all at once.
func (s *Store) SaveCopy(ctx context.Context, zoneID string, c ZoneCopy, data []byte) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO secondary_zone_state(zone_id, serial, records, primary_addr, transferred_at, checked_at)
			VALUES (?, ?, ?, ?, ?, ?)`, zoneID, c.Serial, c.Records, c.Primary, c.TransferredAt.UnixMilli(), c.CheckedAt.UnixMilli()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO secondary_zone_data(zone_id, data) VALUES (?, ?)`, zoneID, data)
		return err
	})
}

// TouchCopy records that a primary confirmed the content.
func (s *Store) TouchCopy(ctx context.Context, zoneID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE secondary_zone_state SET checked_at = ? WHERE zone_id = ?`, at.UnixMilli(), zoneID)
	return err
}

// LoadCopy returns the content saved for a secondary zone.
func (s *Store) LoadCopy(ctx context.Context, zoneID string) (ZoneCopy, []byte, error) {
	var c ZoneCopy
	var data []byte
	var tr, ch int64
	err := s.db.QueryRowContext(ctx, `SELECT s.serial, s.records, s.primary_addr, s.transferred_at, s.checked_at, d.data
		FROM secondary_zone_state s JOIN secondary_zone_data d ON d.zone_id = s.zone_id WHERE s.zone_id = ?`, zoneID).
		Scan(&c.Serial, &c.Records, &c.Primary, &tr, &ch, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil, store.ErrNotFound
	}
	c.TransferredAt, c.CheckedAt = time.UnixMilli(tr), time.UnixMilli(ch)
	return c, data, err
}

// DropOrphanCopies removes the content of the secondary zones deleted since.
func (s *Store) DropOrphanCopies(ctx context.Context) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, t := range []string{"secondary_zone_state", "secondary_zone_data"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE zone_id NOT IN (SELECT id FROM secondary_zones)`); err != nil {
				return err
			}
		}
		return nil
	})
}

// secondaryFor returns the secondary zone that holds name (itself or a
// parent), "" if none.
func (s *Store) secondaryFor(ctx context.Context, name string) (string, error) {
	var z string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM secondary_zones WHERE name = ? OR ? LIKE '%.' || name LIMIT 1`, name, name).Scan(&z)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return z, err
}

// CheckKeyUnused refuses the end of a key that signs transfers while a zone
// uses it: the zone would no longer be protected, or no longer be copied.
func CheckKeyUnused(ctx context.Context, tx *sql.Tx, id string) error {
	var zone string
	err := tx.QueryRowContext(ctx, `SELECT name FROM secondary_zones WHERE tsig_key_id = ?1
		UNION ALL SELECT z.name FROM zones z, json_each(CASE z.transfer WHEN '' THEN '{}' ELSE z.transfer END, '$.keys') k WHERE k.value = ?1 LIMIT 1`, id).Scan(&zone)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrConflict{Msg: "cette clé sert aux transferts de la zone " + zone + " : retirez-la de la zone d'abord"}
}
