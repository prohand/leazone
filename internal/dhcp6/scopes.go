package dhcp6

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Limits and defaults of the scopes.
const (
	// MaxRange bounds the addresses of a scope (allocator and lease table).
	MaxRange         = 65536
	DefaultValid     = 86400
	DefaultPreferred = 43200
	minLifetime      = 120
	maxLifetime      = 365 * 86400
	maxExclusions    = 64
	maxReservations  = 5000 // per scope
	// maxDUID: 128 bytes after the 2-byte type (RFC 8415 §11.1).
	maxDUID = 130
)

// Scope gives addresses of one IPv6 network (/64 or longer).
type Scope struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Enabled    bool             `json:"enabled"`
	Network    string           `json:"network"`
	RangeStart string           `json:"rangeStart"`
	RangeEnd   string           `json:"rangeEnd"`
	Exclusions []dhcpconf.Range `json:"exclusions"`
	// Preferred and Valid: lifetimes of an address, in seconds.
	Preferred uint32 `json:"preferredLifetime"`
	Valid     uint32 `json:"validLifetime"`
	// DNSServers: empty means those of the DHCPv6 settings.
	DNSServers  []string  `json:"dnsServers"`
	Domain      string    `json:"domain"`
	RapidCommit bool      `json:"rapidCommit"`
	DDNSEnabled bool      `json:"ddnsEnabled"`
	DDNSDomain  string    `json:"ddnsDomain"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// ScopeInput is what a user provides.
type ScopeInput struct {
	Name        string           `json:"name"`
	Enabled     *bool            `json:"enabled"`
	Network     string           `json:"network"`
	RangeStart  string           `json:"rangeStart"`
	RangeEnd    string           `json:"rangeEnd"`
	Exclusions  []dhcpconf.Range `json:"exclusions"`
	Preferred   uint32           `json:"preferredLifetime"`
	Valid       uint32           `json:"validLifetime"`
	DNSServers  []string         `json:"dnsServers"`
	Domain      string           `json:"domain"`
	RapidCommit bool             `json:"rapidCommit"`
	DDNSEnabled *bool            `json:"ddnsEnabled"`
	DDNSDomain  string           `json:"ddnsDomain"`
}

// Prefix returns the parsed network.
func (s *Scope) Prefix() netip.Prefix { p, _ := netip.ParsePrefix(s.Network); return p }

// Reservation pins an address to a device, known by its DUID, its MAC
// address, or either of them.
type Reservation struct {
	ID          string    `json:"id"`
	ScopeID     string    `json:"scopeId"`
	ScopeName   string    `json:"scopeName"`
	IP          string    `json:"ip"`
	DUID        string    `json:"duid"`
	MAC         string    `json:"mac"`
	Hostname    string    `json:"hostname"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"createdAt"`
}

func (r *Reservation) label() string {
	for _, s := range []string{r.Hostname, r.MAC} {
		if s != "" {
			return s
		}
	}
	return r.DUID
}

// matches reports whether the reservation is for the client of l, taking the
// MAC address in its DUID at its word.
func (r *Reservation) matches(l *Lease) bool {
	return (r.DUID != "" && r.DUID == l.DUID) || (r.MAC != "" && (r.MAC == l.MAC || r.MAC == macInDUID(l.DUID)))
}

// Holds reports whether the lease is held by the device of the reservation:
// what its name and an address in use depend on.
func (r *Reservation) Holds(l *Lease) bool {
	return (r.DUID != "" && r.DUID == l.DUID) || (r.MAC != "" && r.MAC == l.DeviceMAC())
}

// ReservationInput is what a user provides.
type ReservationInput struct {
	ScopeID     string `json:"scopeId"`
	IP          string `json:"ip"`
	DUID        string `json:"duid"`
	MAC         string `json:"mac"`
	Hostname    string `json:"hostname"`
	Description string `json:"description"`
}

// ConfStore gives access to the scopes and reservations.
type ConfStore struct {
	DB  *store.DB
	Now func() time.Time // nil: time.Now
}

func (c *ConfStore) now() int64 {
	if c.Now != nil {
		return c.Now().UnixMilli()
	}
	return time.Now().UnixMilli()
}

// split cuts an address in two 64-bit halves. The addresses of a scope all
// have the same high half (its prefix is /64 or longer).
func split(a netip.Addr) (hi, lo uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
}

func join(hi, lo uint64) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return netip.AddrFrom16(b)
}

func parseV6(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("adresse IPv6 invalide")
	}
	return a, nil
}

// normalizeScope checks an input (field -> French message).
func normalizeScope(in ScopeInput) (Scope, error) {
	errs := dhcpconf.Validation{}
	sc := Scope{Name: strings.TrimSpace(in.Name), Enabled: in.Enabled == nil || *in.Enabled, Exclusions: []dhcpconf.Range{},
		Preferred: in.Preferred, Valid: in.Valid, DNSServers: []string{}, RapidCommit: in.RapidCommit,
		DDNSEnabled: in.DDNSEnabled == nil || *in.DDNSEnabled}
	if sc.Name == "" || utf8.RuneCountInString(sc.Name) > 64 {
		errs["name"] = "nom obligatoire (64 caractères max)"
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(in.Network))
	switch {
	case err != nil || !p.Addr().Is6() || p.Addr().Is4In6():
		errs["network"] = "réseau IPv6 attendu (ex : fd12:3456:789a:20::/64)"
	case p.Bits() < 64 || p.Bits() > 120:
		errs["network"] = "préfixe entre /64 et /120"
	case !p.Addr().IsGlobalUnicast():
		errs["network"] = "réseau IPv6 global ou ULA (fd00::/8) attendu"
	default:
		p = p.Masked()
		sc.Network = p.String()
	}
	start, err1 := parseV6(in.RangeStart)
	end, err2 := parseV6(in.RangeEnd)
	if err1 != nil {
		errs["rangeStart"] = err1.Error()
	}
	if err2 != nil {
		errs["rangeEnd"] = err2.Error()
	}
	var from, to uint64
	if err1 == nil && err2 == nil && sc.Network != "" {
		_, from = split(start)
		_, to = split(end)
		switch {
		case !p.Contains(start) || start == p.Addr(): // the first address is the routers' (anycast)
			errs["rangeStart"] = "doit être dans le réseau (sauf sa première adresse)"
		case !p.Contains(end):
			errs["rangeEnd"] = "doit être dans le réseau"
		case to < from:
			errs["rangeEnd"] = "doit être après le début de la plage"
		case to-from >= MaxRange:
			errs["rangeEnd"] = fmt.Sprintf("plage trop grande (%d adresses max)", MaxRange)
		default:
			sc.RangeStart, sc.RangeEnd = start.String(), end.String()
		}
	}
	if len(in.Exclusions) > maxExclusions {
		errs["exclusions"] = fmt.Sprintf("%d exclusions au plus", maxExclusions)
	} else {
		for i, ex := range in.Exclusions {
			a, e1 := parseV6(ex.Start)
			b, e2 := parseV6(ex.End)
			if e1 != nil || e2 != nil || b.Less(a) {
				errs[fmt.Sprintf("exclusions[%d]", i)] = "plage d'exclusion invalide"
				continue
			}
			if sc.RangeStart != "" && (a.Less(start) || end.Less(b)) {
				errs[fmt.Sprintf("exclusions[%d]", i)] = "l'exclusion doit être dans la plage"
				continue
			}
			sc.Exclusions = append(sc.Exclusions, dhcpconf.Range{Start: a.String(), End: b.String()})
		}
	}
	if sc.Valid == 0 {
		sc.Valid = DefaultValid
	}
	if sc.Preferred == 0 {
		sc.Preferred = min(DefaultPreferred, sc.Valid)
	}
	if sc.Valid < minLifetime || sc.Valid > maxLifetime {
		errs["validLifetime"] = "entre 120 secondes et 365 jours"
	}
	if sc.Preferred < minLifetime || sc.Preferred > sc.Valid {
		errs["preferredLifetime"] = "entre 120 secondes et la durée de validité"
	}
	// Same rules as the DNS servers of the settings.
	c, cerr := Normalize(Config{DNSServers: in.DNSServers})
	if m := cerr["dnsServers"]; m != "" {
		errs["dnsServers"] = m
	}
	sc.DNSServers = c.DNSServers
	domain := func(field, v string) string {
		v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
		if v != "" {
			if err := dnsconf.CheckDomain(v); err != nil {
				errs[field] = err.Error()
			}
		}
		return v
	}
	sc.Domain = domain("domain", in.Domain)
	if sc.DDNSDomain = domain("ddnsDomain", in.DDNSDomain); sc.DDNSDomain == "" {
		sc.DDNSDomain = sc.Domain
	}
	if sc.DDNSEnabled && sc.DDNSDomain == "" {
		errs["ddnsDomain"] = "indiquez le domaine pour l'enregistrement DNS automatique (ex : maison.lan)"
	}
	if len(errs) > 0 {
		return sc, errs
	}
	return sc, nil
}

const scopeCols = `id, name, enabled, network, range_start, range_end, exclusions, preferred, valid, dns_servers, domain,
	rapid_commit, ddns_enabled, ddns_domain, created_at, updated_at`

func scanScope(row interface{ Scan(...any) error }) (*Scope, error) {
	var sc Scope
	var ex, servers string
	var c, u int64
	err := row.Scan(&sc.ID, &sc.Name, &sc.Enabled, &sc.Network, &sc.RangeStart, &sc.RangeEnd, &ex, &sc.Preferred, &sc.Valid,
		&servers, &sc.Domain, &sc.RapidCommit, &sc.DDNSEnabled, &sc.DDNSDomain, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(ex), &sc.Exclusions); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(servers), &sc.DNSServers); err != nil {
		return nil, err
	}
	sc.CreatedAt, sc.UpdatedAt = time.UnixMilli(c).UTC(), time.UnixMilli(u).UTC()
	return &sc, nil
}

// querier is the database or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Scopes lists the scopes by name.
func (c *ConfStore) Scopes(ctx context.Context) ([]*Scope, error) { return listScopes(ctx, c.DB) }

func listScopes(ctx context.Context, q querier) ([]*Scope, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+scopeCols+` FROM dhcp6_scopes ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Scope
	for rows.Next() {
		sc, err := scanScope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Scope returns one scope.
func (c *ConfStore) Scope(ctx context.Context, id string) (*Scope, error) {
	return oneScope(ctx, c.DB, id)
}

func oneScope(ctx context.Context, q querier, id string) (*Scope, error) {
	return scanScope(q.QueryRowContext(ctx, `SELECT `+scopeCols+` FROM dhcp6_scopes WHERE id = ?`, id))
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

// SaveScope creates (empty id) or replaces a scope. The checks are made in the
// transaction that writes: two requests sent together would both pass them
// otherwise.
func (c *ConfStore) SaveScope(ctx context.Context, id string, in ScopeInput) (*Scope, error) {
	if id != "" {
		if _, err := c.Scope(ctx, id); err != nil {
			return nil, err
		}
	}
	sc, err := normalizeScope(in)
	if err != nil {
		return nil, err
	}
	saved := id
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		all, err := listScopes(ctx, tx)
		if err != nil {
			return err
		}
		for _, o := range all {
			switch {
			case o.ID == id:
			case o.Name == sc.Name:
				return dhcpconf.ErrConflict{Msg: "une étendue IPv6 porte déjà ce nom"}
			case o.Prefix().Overlaps(sc.Prefix()):
				return dhcpconf.ErrConflict{Msg: fmt.Sprintf("le réseau %s chevauche l'étendue « %s » (%s)", sc.Network, o.Name, o.Network)}
			}
		}
		now := c.now()
		if saved == "" {
			saved = ids.New()
			_, err = tx.ExecContext(ctx, `INSERT INTO dhcp6_scopes(`+scopeCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				saved, sc.Name, sc.Enabled, sc.Network, sc.RangeStart, sc.RangeEnd, js(sc.Exclusions), sc.Preferred, sc.Valid,
				js(sc.DNSServers), sc.Domain, sc.RapidCommit, sc.DDNSEnabled, sc.DDNSDomain, now, now)
		} else {
			res, err := listReservations(ctx, tx, id)
			if err != nil {
				return err
			}
			for _, r := range res {
				if a, _ := netip.ParseAddr(r.IP); !sc.Prefix().Contains(a) {
					return dhcpconf.ErrConflict{Msg: fmt.Sprintf("la réservation %s (%s) serait hors du nouveau réseau", r.IP, r.label())}
				}
			}
			_, err = tx.ExecContext(ctx, `UPDATE dhcp6_scopes SET name = ?, enabled = ?, network = ?, range_start = ?, range_end = ?,
				exclusions = ?, preferred = ?, valid = ?, dns_servers = ?, domain = ?, rapid_commit = ?, ddns_enabled = ?, ddns_domain = ?,
				updated_at = ? WHERE id = ?`, sc.Name, sc.Enabled, sc.Network, sc.RangeStart, sc.RangeEnd, js(sc.Exclusions), sc.Preferred,
				sc.Valid, js(sc.DNSServers), sc.Domain, sc.RapidCommit, sc.DDNSEnabled, sc.DDNSDomain, now, id)
			return err
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return c.Scope(ctx, saved)
}

// DeleteScope removes a scope with its reservations and leases.
func (c *ConfStore) DeleteScope(ctx context.Context, id string) error {
	return c.delete(ctx, `DELETE FROM dhcp6_scopes WHERE id = ?`, id)
}

func (c *ConfStore) delete(ctx context.Context, q, id string) error {
	res, err := c.DB.ExecContext(ctx, q, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

const resQuery = `SELECT r.id, r.scope_id, s.name, r.ip, r.duid, r.mac, r.hostname, r.description, r.created_at
	FROM dhcp6_reservations r JOIN dhcp6_scopes s ON s.id = r.scope_id`

func scanRes(row interface{ Scan(...any) error }) (*Reservation, error) {
	var r Reservation
	var c int64
	err := row.Scan(&r.ID, &r.ScopeID, &r.ScopeName, &r.IP, &r.DUID, &r.MAC, &r.Hostname, &r.Description, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	r.CreatedAt = time.UnixMilli(c).UTC()
	return &r, err
}

// Reservation returns one reservation.
func (c *ConfStore) Reservation(ctx context.Context, id string) (*Reservation, error) {
	return scanRes(c.DB.QueryRowContext(ctx, resQuery+` WHERE r.id = ?`, id))
}

// Reservations lists the reservations of a scope ("" = all scopes).
func (c *ConfStore) Reservations(ctx context.Context, scopeID string) ([]*Reservation, error) {
	return listReservations(ctx, c.DB, scopeID)
}

// ReservationAt returns the reservation of ip in a scope.
func (c *ConfStore) ReservationAt(ctx context.Context, scopeID, ip string) (*Reservation, error) {
	return scanRes(c.DB.QueryRowContext(ctx, resQuery+` WHERE r.scope_id = ? AND r.ip = ?`, scopeID, ip))
}

// ReservationsNamed lists the reservations with this host name in the scopes
// that register names in domain.
func (c *ConfStore) ReservationsNamed(ctx context.Context, domain, host string) ([]*Reservation, error) {
	return queryReservations(ctx, c.DB, ` WHERE lower(r.hostname) = lower(?) AND s.ddns_enabled = 1 AND lower(rtrim(s.ddns_domain, '.')) = lower(rtrim(?, '.'))`,
		host, domain)
}

func listReservations(ctx context.Context, q querier, scopeID string) ([]*Reservation, error) {
	return queryReservations(ctx, q, ` WHERE ? IN ('', r.scope_id)`, scopeID)
}

func queryReservations(ctx context.Context, q querier, where string, args ...any) ([]*Reservation, error) {
	rows, err := q.QueryContext(ctx, resQuery+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Reservation
	for rows.Next() {
		r, err := scanRes(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ScopeName != out[j].ScopeName {
			return out[i].ScopeName < out[j].ScopeName
		}
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out, rows.Err()
}

// SaveReservation creates (empty id) or replaces a reservation.
func (c *ConfStore) SaveReservation(ctx context.Context, id string, in ReservationInput) (*Reservation, error) {
	if id != "" {
		if _, err := c.Reservation(ctx, id); err != nil {
			return nil, err
		}
	}
	saved := id
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error { // see SaveScope
		errs := dhcpconf.Validation{}
		r := Reservation{ScopeID: in.ScopeID, Description: strings.TrimSpace(in.Description)}
		sc, err := oneScope(ctx, tx, in.ScopeID)
		if err != nil {
			return dhcpconf.Validation{"scopeId": "étendue inconnue"}
		}
		a, err := parseV6(in.IP)
		switch {
		case err != nil:
			errs["ip"] = err.Error()
		case !sc.Prefix().Contains(a) || a == sc.Prefix().Addr():
			errs["ip"] = "l'adresse doit être dans le réseau " + sc.Network
		default:
			r.IP = a.String()
		}
		if r.MAC, err = dhcpconf.NormalizeMAC(in.MAC); err != nil {
			errs["mac"] = err.Error()
		}
		var raw []byte
		if r.DUID, raw, err = dhcpconf.NormalizeHex(in.DUID); err != nil || (len(raw) > 0 && len(raw) < 3) || len(raw) > maxDUID {
			errs["duid"] = "DUID en hexadécimal (ex : 00:01:00:01:2a:…)"
		}
		if r.MAC == "" && r.DUID == "" && len(errs) == 0 {
			errs["duid"] = "DUID ou adresse MAC obligatoire"
		}
		if h := strings.TrimSpace(in.Hostname); h != "" {
			if r.Hostname = dhcpconf.Hostname(h); r.Hostname == "" {
				errs["hostname"] = "nom d'hôte invalide"
			}
		}
		if len([]rune(r.Description)) > 500 {
			errs["description"] = "500 caractères max"
		}
		if len(errs) > 0 {
			return errs
		}
		list, err := listReservations(ctx, tx, in.ScopeID)
		if err != nil {
			return err
		}
		for _, o := range list {
			switch {
			case o.ID == id:
			case o.IP == r.IP:
				return dhcpconf.ErrConflict{Msg: "l'adresse " + r.IP + " est déjà réservée pour " + o.label()}
			case r.DUID != "" && o.DUID == r.DUID:
				return dhcpconf.ErrConflict{Msg: "ce DUID a déjà une réservation (" + o.IP + ")"}
			case r.MAC != "" && o.MAC == r.MAC:
				return dhcpconf.ErrConflict{Msg: "cette adresse MAC a déjà une réservation (" + o.IP + ")"}
			}
		}
		now := c.now()
		if saved == "" {
			if len(list) >= maxReservations {
				return dhcpconf.ErrConflict{Msg: fmt.Sprintf("%d réservations au plus par étendue", maxReservations)}
			}
			saved = ids.New()
			_, err = tx.ExecContext(ctx, `INSERT INTO dhcp6_reservations(id, scope_id, ip, duid, mac, hostname, description, created_at,
				updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, saved, r.ScopeID, r.IP, r.DUID, r.MAC, r.Hostname, r.Description, now, now)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE dhcp6_reservations SET scope_id = ?, ip = ?, duid = ?, mac = ?, hostname = ?,
				description = ?, updated_at = ? WHERE id = ?`, r.ScopeID, r.IP, r.DUID, r.MAC, r.Hostname, r.Description, now, id)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return c.Reservation(ctx, saved)
}

// DeleteReservation removes a reservation.
func (c *ConfStore) DeleteReservation(ctx context.Context, id string) error {
	return c.delete(ctx, `DELETE FROM dhcp6_reservations WHERE id = ?`, id)
}
