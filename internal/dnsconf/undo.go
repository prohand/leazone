package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/prohand/leazone/internal/store"
)

// What an undo (package history) needs to put DNS rows back in its own
// transaction with the rules of a normal change.

// NextSerial returns the serial that follows old.
func (s *Store) NextSerial(old uint32) uint32 { return s.nextSerial(old) }

// TouchZone moves the serial of a zone forward (nothing when it does not exist).
func (s *Store) TouchZone(ctx context.Context, tx *sql.Tx, zoneID string) error {
	err := s.touchZone(ctx, tx, zoneID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// CheckRecord verifies that a record put back can live with the others of
// its name (CNAME alone, no duplicate), and that its view exists.
func CheckRecord(ctx context.Context, tx *sql.Tx, id string) error {
	var zone, name, typ, raw, view string
	err := tx.QueryRowContext(ctx, `SELECT zone_id, name, type, data, view_id FROM records WHERE id = ?`, id).Scan(&zone, &name, &typ, &raw, &view)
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
	var bad Validation
	if err := checkRecordView(ctx, tx, view, typ); errors.As(err, &bad) {
		return ErrConflict{"sa vue n'existe plus"}
	} else if err != nil {
		return err
	}
	return checkConsistency(ctx, tx, zone, name, typ, d, view, id)
}

// CheckViews verifies that the views put back can live with the others: a
// network belongs to one view only.
func CheckViews(ctx context.Context, tx *sql.Tx) error {
	list, err := listViews(ctx, tx)
	if err != nil {
		return err
	}
	owner := map[string]string{}
	for _, v := range list {
		for _, n := range v.Networks {
			if o, ok := owner[n]; ok {
				return ErrConflict{fmt.Sprintf("le réseau %s serait à la fois dans les vues %s et %s", n, o, v.Name)}
			}
			owner[n] = v.Name
		}
	}
	return nil
}

// CompactForwarders renumbers the forwarders of a domain in their order.
func CompactForwarders(ctx context.Context, tx *sql.Tx, domain string) error {
	return reorder(ctx, tx, domain, "", -1)
}
