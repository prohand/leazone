// Package devices remembers the devices seen on the network (MAC address of
// an active DHCP lease) to tell when a new one appears.
//
// The first pass only learns (nothing is new on an existing network), and a
// MAC with a reservation is never new: the admin already knows it.
package devices

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/store"
)

// Device is a device seen at least once, as first seen.
type Device struct {
	MAC       string    `json:"mac"`
	FirstSeen time.Time `json:"firstSeen"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname"`
	ScopeID   string    `json:"scopeId"`
}

// Seen is a device with an active lease now.
type Seen struct {
	MAC, IP, Hostname, ScopeID string
	// Reserved: the MAC has a reservation (known, never reported).
	Reserved bool
}

const baselineKey = "devices.baseline"

// Store keeps the known devices (table known_devices).
type Store struct {
	DB  *store.DB
	Now func() time.Time

	mu    sync.Mutex
	known map[string]bool // loaded on first use
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func normMAC(m string) string { return strings.ToLower(strings.TrimSpace(m)) }

func (s *Store) load(ctx context.Context) error {
	if s.known != nil {
		return nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT mac FROM known_devices`)
	if err != nil {
		return err
	}
	defer rows.Close()
	known := map[string]bool{}
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return err
		}
		known[m] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.known = known
	return nil
}

// Learn records the devices not known yet and returns those that are new
// (none on the first pass, none with a reservation).
func (s *Store) Learn(ctx context.Context, seen []Seen) ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	base, err := s.DB.Meta(ctx, baselineKey)
	if err != nil {
		return nil, err
	}
	first := base == ""
	now := s.now().UTC()
	var fresh []Device
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for _, d := range seen {
			mac := normMAC(d.MAC)
			if mac == "" || s.known[mac] {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO known_devices(mac, first_seen, ip, hostname, scope_id) VALUES (?, ?, ?, ?, ?)`,
				mac, now.UnixMilli(), d.IP, d.Hostname, d.ScopeID); err != nil {
				return err
			}
			if !first && !d.Reserved {
				fresh = append(fresh, Device{MAC: mac, FirstSeen: now, IP: d.IP, Hostname: d.Hostname, ScopeID: d.ScopeID})
			}
		}
		return nil
	})
	if err != nil {
		s.known = nil // reload: the transaction was rolled back
		return nil, err
	}
	for _, d := range seen {
		if mac := normMAC(d.MAC); mac != "" {
			s.known[mac] = true
		}
	}
	if first {
		if err := s.DB.SetMeta(ctx, baselineKey, now.Format(time.RFC3339)); err != nil {
			return nil, err
		}
	}
	return fresh, nil
}

// MaxList bounds List.
const MaxList = 1000

// List returns the devices, the most recently first seen first.
func (s *Store) List(ctx context.Context, since time.Time, limit int) ([]Device, error) {
	if limit <= 0 || limit > MaxList {
		limit = MaxList
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT mac, first_seen, ip, hostname, scope_id FROM known_devices
		WHERE first_seen >= ? ORDER BY first_seen DESC, mac LIMIT ?`, since.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		var ms int64
		if err := rows.Scan(&d.MAC, &ms, &d.IP, &d.Hostname, &d.ScopeID); err != nil {
			return nil, err
		}
		d.FirstSeen = time.UnixMilli(ms).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}

// Get returns one device (nil when never seen).
func (s *Store) Get(ctx context.Context, mac string) (*Device, error) {
	var d Device
	var ms int64
	err := s.DB.QueryRowContext(ctx, `SELECT mac, first_seen, ip, hostname, scope_id FROM known_devices WHERE mac = ?`, normMAC(mac)).
		Scan(&d.MAC, &ms, &d.IP, &d.Hostname, &d.ScopeID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.FirstSeen = time.UnixMilli(ms).UTC()
	return &d, nil
}
