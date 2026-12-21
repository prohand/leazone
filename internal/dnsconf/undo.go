package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// What an undo (package history) needs to put DNS rows back in its own
// transaction with the rules of a normal change.

// NextSerial returns the serial that follows old.
func (s *Store) NextSerial(old uint32) uint32 { return s.nextSerial(old) }

// TouchZone moves the serial of a zone forward (nothing when it does not exist).
func (s *Store) TouchZone(ctx context.Context, tx *sql.Tx, zoneID string) error {
	err := s.touchZone(ctx, tx, zoneID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

// CheckRecord verifies that a record put back can live with the others of
// its name (CNAME alone, no duplicate).
func CheckRecord(ctx context.Context, tx *sql.Tx, id string) error {
	var zone, name, typ, raw string
	err := tx.QueryRowContext(ctx, `SELECT zone_id, name, type, data FROM records WHERE id = ?`, id).Scan(&zone, &name, &typ, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var d RecordData
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return err
	}
	return checkConsistency(ctx, tx, zone, name, typ, d, id)
}

// CompactForwarders renumbers the forwarders of a domain in their order.
func CompactForwarders(ctx context.Context, tx *sql.Tx, domain string) error {
	return reorder(ctx, tx, domain, "", -1)
}
