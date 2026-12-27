// Package devices remembers the devices seen on the network (MAC address of
// an active DHCP lease) to tell when a new one appears and when each was last
// active, and holds the names, notes and tags the users give them.
//
// Two kinds of data, two tables:
//   - known_devices (what was seen) is local to each node: both learn from
//     the leases, which are synchronized. Not in the backups;
//   - devices (labels, see Label) is configuration: written on the primary,
//     replicated, in the backups.
//
// The first pass only learns (nothing is new on an existing network), and a
// MAC with a reservation is never new: the admin already knows it.
package devices

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prohand/leazone/internal/devices/oui"
	"github.com/prohand/leazone/internal/store"
)

// Device is a device seen at least once: as first seen, then as last seen.
type Device struct {
	MAC       string    `json:"mac"`
	FirstSeen time.Time `json:"firstSeen"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname"`
	ScopeID   string    `json:"scopeId"`

	LastSeen     time.Time `json:"-"` // zero when only the first sight is known
	LastIP       string    `json:"-"`
	LastHostname string    `json:"-"`
	LastScopeID  string    `json:"-"`
}

// Seen is a device with an active lease now.
type Seen struct {
	MAC, IP, Hostname, ScopeID string
	// Reserved: the MAC has a reservation (known, never reported).
	Reserved bool
	// At: when the lease was last given or renewed (zero: now).
	At time.Time
}

const baselineKey = "devices.baseline"

// Store keeps the known devices (table known_devices).
type Store struct {
	DB  *store.DB
	Now func() time.Time

	mu     sync.Mutex
	known  map[string]mark // loaded on first use
	purged time.Time       // last removal of the devices not seen for long
}

// mark is what is saved of the last sight of a device.
type mark struct {
	at                  int64
	ip, hostname, scope string
}

// markEvery is how much newer an activity must be to be written again: a
// lease renewed every minute does not write the database each time.
const markEvery = 10 * time.Minute

// Devices not seen for that long are dropped from known_devices, unless they
// have a label. Random MAC addresses change all the time: kept less.
const (
	keepKnown  = 400 * 24 * time.Hour
	keepRandom = 90 * 24 * time.Hour
)

// Limits: a client can make up MAC addresses. A pass adds maxFresh devices at
// most (the others wait for the next one), and beyond maxKnown the oldest
// ones without a label are dropped, random MAC addresses first.
const (
	maxKnown = 20000
	maxFresh = 1000
)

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
	rows, err := s.DB.QueryContext(ctx, `SELECT mac, last_seen, last_ip, last_hostname, last_scope_id FROM known_devices`)
	if err != nil {
		return err
	}
	defer rows.Close()
	known := map[string]mark{}
	for rows.Next() {
		var mac string
		var m mark
		if err := rows.Scan(&mac, &m.at, &m.ip, &m.hostname, &m.scope); err != nil {
			return err
		}
		known[mac] = m
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.known = known
	return nil
}

// Learn records the devices not known yet and returns those that are new
// (none on the first pass, none with a reservation). It also dates the last
// activity of the others, and drops the ones a user has forgotten.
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
	forgotten, err := s.forgotten(ctx)
	if err != nil {
		return nil, err
	}
	first := base == ""
	now := s.now().UTC()
	var fresh []Device
	marks := map[string]mark{} // written by this pass
	var gone, evicted []string
	added := 0
	purge := now.Sub(s.purged) >= time.Hour
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Forgotten here or on the other node (the label is replicated).
		for mac, at := range forgotten {
			if m, ok := s.known[mac]; ok && m.at <= at {
				gone = append(gone, mac)
			}
		}
		if purge {
			old, err := s.stale(ctx, tx, now)
			if err != nil {
				return err
			}
			// A long lease is renewed rarely: its device is still there.
			present := map[string]bool{}
			for _, d := range seen {
				present[normMAC(d.MAC)] = true
			}
			for _, mac := range old {
				if !present[mac] {
					gone = append(gone, mac)
				}
			}
		}
		for _, mac := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM known_devices WHERE mac = ?`, mac); err != nil {
				return err
			}
		}
		for _, d := range seen {
			mac := normMAC(d.MAC)
			at := d.At
			if at.IsZero() || at.After(now) {
				at = now
			}
			m := mark{at.UnixMilli(), d.IP, d.Hostname, d.ScopeID}
			if f, ok := forgotten[mac]; mac == "" || (ok && m.at <= f) {
				continue
			}
			old, ok := s.known[mac]
			if n, done := marks[mac]; done {
				old, ok = n, true
			} else if slices.Contains(gone, mac) {
				ok = false
			}
			if !ok {
				if added >= maxFresh && !first {
					continue
				}
				added++
				if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO known_devices(mac, first_seen, ip, hostname, scope_id,
					last_seen, last_ip, last_hostname, last_scope_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					mac, now.UnixMilli(), d.IP, d.Hostname, d.ScopeID, m.at, d.IP, d.Hostname, d.ScopeID); err != nil {
					return err
				}
				marks[mac] = m
				if !first && !d.Reserved {
					fresh = append(fresh, Device{MAC: mac, FirstSeen: now, IP: d.IP, Hostname: d.Hostname, ScopeID: d.ScopeID})
				}
				continue
			}
			// The latest lease wins when a device has several.
			if m.at < old.at || (m.at-old.at < markEvery.Milliseconds() && m.ip == old.ip && m.hostname == old.hostname && m.scope == old.scope) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE known_devices SET last_seen = ?, last_ip = ?, last_hostname = ?, last_scope_id = ?
				WHERE mac = ?`, m.at, m.ip, m.hostname, m.scope, mac); err != nil {
				return err
			}
			marks[mac] = m
		}
		if added == 0 || len(s.known)+added <= maxKnown {
			return nil
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM known_devices`).Scan(&n); err != nil || n <= maxKnown {
			return err
		}
		present := map[string]bool{}
		for _, d := range seen {
			present[normMAC(d.MAC)] = true
		}
		var err error
		evicted, err = s.evict(ctx, tx, n-maxKnown, present)
		return err
	})
	if err != nil {
		s.known = nil // reload: the transaction was rolled back
		return nil, err
	}
	for _, mac := range gone {
		delete(s.known, mac)
	}
	maps.Copy(s.known, marks)
	for _, mac := range evicted {
		delete(s.known, mac)
	}
	if purge {
		s.purged = now
	}
	if first {
		if err := s.DB.SetMeta(ctx, baselineKey, now.Format(time.RFC3339)); err != nil {
			return nil, err
		}
	}
	return fresh, nil
}

// stale lists the known devices not seen for long and without a label.
func (s *Store) stale(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT mac, MAX(first_seen, last_seen) FROM known_devices
		WHERE MAX(first_seen, last_seen) < ? AND mac NOT IN (SELECT id FROM devices WHERE forgotten_at = 0)`, now.Add(-keepRandom).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var mac string
		var at int64
		if err := rows.Scan(&mac, &at); err != nil {
			return nil, err
		}
		if oui.Local(mac) || at < now.Add(-keepKnown).UnixMilli() {
			out = append(out, mac)
		}
	}
	return out, rows.Err()
}

// evict deletes n known devices without a label, except those present now.
func (s *Store) evict(ctx context.Context, tx *sql.Tx, n int, present map[string]bool) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT mac FROM known_devices WHERE mac NOT IN (SELECT id FROM devices WHERE forgotten_at = 0)
		ORDER BY MAX(first_seen, last_seen), mac`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var random, other []string
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err != nil {
			return nil, err
		}
		if present[mac] {
			continue
		}
		if oui.Local(mac) {
			random = append(random, mac)
		} else {
			other = append(other, mac)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := append(random, other...)
	out = out[:min(n, len(out))]
	for _, mac := range out {
		if _, err := tx.ExecContext(ctx, `DELETE FROM known_devices WHERE mac = ?`, mac); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// MaxList bounds List.
const MaxList = 1000

// List returns the devices, the most recently first seen first.
func (s *Store) List(ctx context.Context, since time.Time, limit int) ([]Device, error) {
	if limit <= 0 || limit > MaxList {
		limit = MaxList
	}
	return s.query(ctx, `WHERE first_seen >= ? ORDER BY first_seen DESC, mac LIMIT ?`, since.UnixMilli(), limit)
}

// Known returns the devices seen, the most recently active first.
func (s *Store) Known(ctx context.Context, limit int) ([]Device, error) {
	return s.query(ctx, `ORDER BY MAX(first_seen, last_seen) DESC, mac LIMIT ?`, limit)
}

func (s *Store) query(ctx context.Context, where string, args ...any) ([]Device, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT mac, first_seen, ip, hostname, scope_id, last_seen, last_ip, last_hostname, last_scope_id
		FROM known_devices `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		var ms, last int64
		if err := rows.Scan(&d.MAC, &ms, &d.IP, &d.Hostname, &d.ScopeID, &last, &d.LastIP, &d.LastHostname, &d.LastScopeID); err != nil {
			return nil, err
		}
		d.FirstSeen = time.UnixMilli(ms).UTC()
		if last > 0 {
			d.LastSeen = time.UnixMilli(last).UTC()
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Get returns one device (nil when never seen).
func (s *Store) Get(ctx context.Context, mac string) (*Device, error) {
	list, err := s.query(ctx, `WHERE mac = ?`, normMAC(mac))
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}
