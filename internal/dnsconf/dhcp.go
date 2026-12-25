package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// EnsureZone returns the zone named name, creating it (auto) if missing.
func (s *Store) EnsureZone(ctx context.Context, name string) (*Zone, error) {
	n, _, err := NormalizeZoneName(name)
	if err != nil {
		return nil, err
	}
	if z, err := s.ZoneByName(ctx, n); err == nil {
		return z, nil
	}
	z, err := s.CreateZone(ctx, ZoneInput{Name: n, Auto: true})
	if err != nil {
		if _, ok := err.(ErrConflict); ok { // created concurrently, or a secondary zone
			if z, zerr := s.ZoneByName(ctx, n); zerr == nil {
				return z, nil
			}
		}
		return nil, err
	}
	return z, nil
}

// ReverseZonesFor lists the reverse zones covering an IPv4 network: one per
// /24 for prefixes /17 to /32, else one per /16 (/9 to /16), else the /8.
// An IPv6 network has one, cut at a hexadecimal digit (/64 for a /66).
func ReverseZonesFor(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	if p.Addr().Is6() {
		q, _ := p.Addr().Prefix(min(p.Bits()/4*4, 124))
		return []netip.Prefix{q}
	}
	step := 24
	switch {
	case p.Bits() <= 8:
		step = 8
	case p.Bits() <= 16:
		step = 16
	}
	if p.Bits() >= step {
		q, _ := p.Addr().Prefix(step)
		return []netip.Prefix{q}
	}
	var out []netip.Prefix
	n := 1 << (step - p.Bits())
	a := p.Addr().As4()
	base := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	for i := 0; i < n; i++ {
		v := base + uint32(i)<<(32-step)
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), step))
	}
	return out
}

// widerReverseZone returns the local reverse zone that already holds the
// names of the reverse zone name (168.192.in-addr.arpa for
// 20.168.192.in-addr.arpa), "" if none. A zone that delegates name does not
// hold it.
func (s *Store) widerReverseZone(ctx context.Context, name string) (string, error) {
	for i := strings.IndexByte(name, '.'); i >= 0; {
		rel, parent := name[:i], name[i+1:]
		if !IsReverseName(parent) {
			return "", nil
		}
		z, err := s.ZoneByName(ctx, parent)
		if err == nil {
			var n int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND type = 'NS' AND name != '@'
				AND (name = ? OR ? LIKE '%.' || name)`, z.ID, rel, rel).Scan(&n); err != nil {
				return "", err
			}
			if n > 0 {
				return "", nil
			}
			return z.Name, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		j := strings.IndexByte(parent, '.')
		if j < 0 {
			return "", nil
		}
		i += j + 1
	}
	return "", nil
}

// EnsureReverseZones creates the reverse zones of a DHCP scope network. A
// wider reverse zone already there is used instead: a new empty zone below
// it would hide its records.
func (s *Store) EnsureReverseZones(ctx context.Context, network netip.Prefix) ([]string, error) {
	var names []string
	for _, p := range ReverseZonesFor(network) {
		name, err := ReverseZone(p)
		if err != nil {
			return nil, err
		}
		if _, err := s.ZoneByName(ctx, name); err != nil {
			// Same for a zone copied from another server, which cannot get
			// the records of the leases.
			if copied, err := s.secondaryFor(ctx, name); err != nil {
				return nil, err
			} else if copied != "" {
				continue
			}
			wider, err := s.widerReverseZone(ctx, name)
			if err != nil {
				return nil, err
			}
			if wider != "" {
				if !slices.Contains(names, wider) {
					names = append(names, wider)
				}
				continue
			}
		}
		if _, err := s.EnsureZone(ctx, name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

// RecordOwner describes who owns the records at a name.
type RecordOwner struct {
	Source string
	Owner  string
}

// Owners returns the sources/owners of the records at name in a zone. The
// records limited to a view do not take the name: a machine may have its DHCP
// address and another one for a view.
func (s *Store) Owners(ctx context.Context, zoneID, name string) ([]RecordOwner, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, dhcp_owner FROM records WHERE zone_id = ? AND name = ? AND view_id = ''`, zoneID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecordOwner
	for rows.Next() {
		var o RecordOwner
		if err := rows.Scan(&o.Source, &o.Owner); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Shadows returns the manual record that already answers for name, although
// no record of all the clients has it: one of a view, or the "*" of the zone
// ("" if none). A DHCP record of that name would send elsewhere the clients
// that look for the service of the administrator.
func (s *Store) Shadows(ctx context.Context, zoneID, name string) (string, error) {
	var found string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM records WHERE zone_id = ? AND source = 'manual'
		AND type IN ('A', 'AAAA', 'CNAME') AND (name = '*' OR name = ? AND view_id != '') ORDER BY name = '*' LIMIT 1`,
		zoneID, name).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return found, err
}

// hideDHCP leaves out the DHCP records of the names that have manual records:
// a client may have registered the name first. A manual CNAME replaces them
// all, a manual A the A and AAAA ones, another record those of its type. As
// for Owners, the records limited to a view do not count.
func hideDHCP(recs []*Record) []*Record {
	if !slices.ContainsFunc(recs, func(r *Record) bool { return r.Source == "dhcp" }) {
		return recs
	}
	manual := map[string]bool{}
	for _, r := range recs {
		if r.Source == "manual" && r.ViewID == "" {
			manual[strings.ToLower(r.Name)+" "+r.Type] = true
		}
	}
	return slices.DeleteFunc(recs, func(r *Record) bool {
		n := strings.ToLower(r.Name) + " "
		return r.Source == "dhcp" && (manual[n+r.Type] || manual[n+"CNAME"] || r.Type == "AAAA" && manual[n+"A"])
	})
}

// PutDHCPRecord replaces the DHCP record of (zone, name, type) with data
// owned by owner. Manual records are never touched.
func (s *Store) PutDHCPRecord(ctx context.Context, zoneID, name, typ string, ttl uint32, data RecordData, owner string) error {
	raw, _ := json.Marshal(data)
	now := s.Now().UnixMilli()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ? AND name = ? AND type = ? AND source = 'dhcp'`,
			zoneID, name, typ); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO records(id, zone_id, name, type, ttl, data, source, dhcp_owner, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, 'dhcp', ?, ?, ?)`, ids.New(), zoneID, name, typ, ttl, string(raw), owner, now, now)
		// DHCP records are derived on each node from the leases: they do not
		// change the zone (no serial bump, not replicated as config).
		return err
	})
}

// DeleteDHCPOwnerAt removes the DHCP records of an owner only when they
// were registered for ip: when the owner's A or AAAA record points to another address
// (the client moved to a new lease), the records belong to that newer lease
// and are kept. It returns how many records were removed.
func (s *Store) DeleteDHCPOwnerAt(ctx context.Context, owner string, ip netip.Addr) (int, error) {
	var n int64
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT data FROM records WHERE source = 'dhcp' AND dhcp_owner = ? AND type IN ('A', 'AAAA')`, owner)
		if err != nil {
			return err
		}
		other := false
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			var d RecordData
			if json.Unmarshal([]byte(raw), &d) == nil && d.IP != "" {
				if a, err := netip.ParseAddr(d.IP); err == nil && a != ip {
					other = true
				}
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if other {
			return nil
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM records WHERE source = 'dhcp' AND dhcp_owner = ?`, owner)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return int(n), err
}

// DHCPRecord is a record registered for a DHCP lease.
type DHCPRecord struct {
	ZoneID string
	Name   string
	Type   string
	TTL    uint32
	Data   RecordData
}

// DHCPNames is where the names of a DHCP lease are: its A or AAAA record, and
// its PTR.
type DHCPNames struct {
	ZoneID, Name, IP string
	PTRZoneID        string
}

// AllDHCPNames returns the names of every lease in DNS, by owner. The records
// go with their zone when it is deleted.
func (s *Store) AllDHCPNames(ctx context.Context) (map[string]DHCPNames, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT dhcp_owner, type, zone_id, name, data FROM records WHERE source = 'dhcp'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]DHCPNames{}
	for rows.Next() {
		var owner, typ, zone, name, raw string
		if err := rows.Scan(&owner, &typ, &zone, &name, &raw); err != nil {
			return nil, err
		}
		n := out[owner]
		if typ == "PTR" {
			n.PTRZoneID = zone
		} else {
			var d RecordData
			if err := json.Unmarshal([]byte(raw), &d); err != nil {
				return nil, err
			}
			n.ZoneID, n.Name, n.IP = zone, name, d.IP
		}
		out[owner] = n
	}
	return out, rows.Err()
}

// DHCPOwnerRecords returns the DHCP records of an owner.
func (s *Store) DHCPOwnerRecords(ctx context.Context, owner string) ([]DHCPRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT zone_id, name, type, ttl, data FROM records WHERE source = 'dhcp' AND dhcp_owner = ?`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DHCPRecord
	for rows.Next() {
		var r DHCPRecord
		var ttl sql.NullInt64
		var raw string
		if err := rows.Scan(&r.ZoneID, &r.Name, &r.Type, &ttl, &raw); err != nil {
			return nil, err
		}
		r.TTL = uint32(ttl.Int64)
		if err := json.Unmarshal([]byte(raw), &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteDHCPOwner removes every DHCP record of an owner. It returns how many.
func (s *Store) DeleteDHCPOwner(ctx context.Context, owner string) (int, error) {
	var n int64
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM records WHERE source = 'dhcp' AND dhcp_owner = ?`, owner)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return int(n), err
}
