package devices

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/prohand/leazone/internal/dhcpconf"
)

// Label is what a user wrote about a device.
type Label struct {
	Name string   `json:"name"`
	Note string   `json:"note"`
	Tags []string `json:"tags"`
	// ForgottenAt: a user asked to forget the device; it stays hidden until
	// it is active again. Kept as configuration so both nodes know it.
	ForgottenAt time.Time `json:"-"`
}

// Limits of the labels.
const (
	MaxName   = 64
	MaxNote   = 1000
	MaxTags   = 10
	MaxTag    = 32
	MaxLabels = 10000
	// keepForgotten: an old lease is remembered 30 days (dhcpsrv.Sweep), a
	// device of the known_devices table longer on a node that was down.
	keepForgotten = 60 * 24 * time.Hour
)

// ParseID returns the identity of a device in its usual form: a MAC address,
// or an IP address for a device whose MAC is not known.
func ParseID(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if a, err := netip.ParseAddr(id); err == nil {
		a = a.Unmap()
		if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
			return "", false
		}
		return a.String(), true
	}
	mac, err := dhcpconf.NormalizeMAC(id)
	return mac, err == nil && mac != ""
}

// clean trims a text and refuses control characters (line breaks are allowed
// in a note).
func clean(v string, limit int, multiline bool) (string, bool) {
	v = strings.TrimSpace(strings.ReplaceAll(v, "\r\n", "\n"))
	for _, r := range v {
		if (unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t'))) || r == unicode.ReplacementChar || unicode.Is(unicode.Bidi_Control, r) {
			return v, false
		}
	}
	return v, len([]rune(v)) <= limit
}

// NormalizeLabel cleans a label and checks its limits.
func NormalizeLabel(in Label) (Label, error) {
	errs := dhcpconf.Validation{}
	out := Label{Tags: []string{}}
	var ok bool
	if out.Name, ok = clean(in.Name, MaxName, false); !ok {
		errs["name"] = fmt.Sprintf("%d caractères au plus, sans caractère de contrôle", MaxName)
	}
	if out.Note, ok = clean(in.Note, MaxNote, true); !ok {
		errs["note"] = fmt.Sprintf("%d caractères au plus, sans caractère de contrôle", MaxNote)
	}
	seen := map[string]bool{}
	for _, t := range in.Tags {
		t, ok := clean(strings.Join(strings.Fields(t), " "), MaxTag, false)
		if t == "" {
			continue
		}
		if !ok || strings.ContainsAny(t, ",;") {
			errs["tags"] = fmt.Sprintf("étiquette de %d caractères au plus, sans virgule ni point-virgule", MaxTag)
		}
		if k := strings.ToLower(t); !seen[k] {
			seen[k] = true
			out.Tags = append(out.Tags, t)
		}
	}
	if len(out.Tags) > MaxTags {
		errs["tags"] = fmt.Sprintf("%d étiquettes au plus", MaxTags)
	}
	if len(errs) > 0 {
		return out, errs
	}
	return out, nil
}

// Labels returns every label by device identity, forgotten devices included.
func (s *Store) Labels(ctx context.Context) (map[string]Label, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, note, tags, forgotten_at FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Label{}
	for rows.Next() {
		var id, tags string
		var l Label
		var at int64
		if err := rows.Scan(&id, &l.Name, &l.Note, &tags, &at); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(tags), &l.Tags) != nil || l.Tags == nil {
			l.Tags = []string{}
		}
		if at > 0 {
			l.ForgottenAt = time.UnixMilli(at).UTC()
		}
		out[id] = l
	}
	return out, rows.Err()
}

// Names returns the names given to the devices, by identity.
func (s *Store) Names(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name FROM devices WHERE name <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// SetLabel saves the label of a device (identity from ParseID). An empty
// label is removed.
func (s *Store) SetLabel(ctx context.Context, id string, in Label) (Label, error) {
	l, err := NormalizeLabel(in)
	if err != nil {
		return l, err
	}
	if l.Name == "" && l.Note == "" && len(l.Tags) == 0 {
		_, err := s.DB.ExecContext(ctx, `DELETE FROM devices WHERE id = ? AND forgotten_at = 0`, id)
		return l, err
	}
	return l, s.put(ctx, id, l, 0)
}

func (s *Store) put(ctx context.Context, id string, l Label, forgottenAt int64) error {
	tags, _ := json.Marshal(l.Tags)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Marks of devices forgotten long ago: nothing can bring them back.
		if _, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE forgotten_at > 0 AND forgotten_at < ?`,
			s.now().Add(-keepForgotten).UnixMilli()); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id <> ?`, id).Scan(&n); err != nil {
			return err
		}
		if n >= MaxLabels {
			return dhcpconf.ErrConflict{Msg: fmt.Sprintf("%d appareils nommés ou oubliés au plus", MaxLabels)}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO devices(id, name, note, tags, forgotten_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET name = excluded.name, note = excluded.note, tags = excluded.tags,
			forgotten_at = excluded.forgotten_at, updated_at = excluded.updated_at`,
			id, l.Name, l.Note, string(tags), forgottenAt, s.now().UnixMilli())
		return err
	})
}

// Forget drops the label of a device and hides it until it is active again.
// Each node then removes it from known_devices (see Learn).
func (s *Store) Forget(ctx context.Context, id string) error {
	return s.put(ctx, id, Label{Tags: []string{}}, s.now().UnixMilli())
}

// forgotten returns when the forgotten devices were (unix ms).
func (s *Store) forgotten(ctx context.Context) (map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, forgotten_at FROM devices WHERE forgotten_at > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}
