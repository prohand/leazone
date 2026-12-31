package dhcpconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Reservation pins an IP to a MAC address or a client identifier.
type Reservation struct {
	ID          string `json:"id"`
	ScopeID     string `json:"scopeId"`
	ScopeName   string `json:"scopeName"`
	MAC         string `json:"mac"`
	ClientID    string `json:"clientId"`
	IP          string `json:"ip"`
	Hostname    string `json:"hostname"`
	Description string `json:"description"`
	// Boot: settings given to this client instead of the scope's and its
	// class's (nextServer, bootFile, options).
	Boot
	CreatedAt time.Time `json:"createdAt"`
}

func (r *Reservation) label() string {
	if r.Hostname != "" {
		return r.Hostname
	}
	if r.MAC != "" {
		return r.MAC
	}
	return r.ClientID
}

// ReservationInput is what a user provides.
type ReservationInput struct {
	ScopeID     string `json:"scopeId"`
	MAC         string `json:"mac"`
	ClientID    string `json:"clientId"`
	IP          string `json:"ip"`
	Hostname    string `json:"hostname"`
	Description string `json:"description"`
	Boot
}

// Hostname sanitizes a DHCP host name into a DNS label ("" if unusable).
func Hostname(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// reservationIPError tells why a cannot be reserved in sc ("" if it can).
func reservationIPError(sc *Scope, a netip.Addr) string {
	p := sc.Prefix()
	switch {
	case !p.Contains(a) || a == p.Masked().Addr() || a == Broadcast(p):
		return "l'adresse doit être dans le réseau " + sc.Network
	case a.String() == sc.Gateway:
		return "c'est l'adresse de la passerelle"
	}
	return ""
}

// validateReservation checks in against the database, in the transaction that
// saves it (see checkOverlap).
func validateReservation(ctx context.Context, tx *sql.Tx, in ReservationInput, exceptID string) (Reservation, error) {
	sc, err := oneScope(ctx, tx, in.ScopeID)
	if err != nil {
		return Reservation{}, Validation{"scopeId": "étendue inconnue"}
	}
	list, err := listReservations(ctx, tx, in.ScopeID)
	if err != nil {
		return Reservation{}, err
	}
	r, err := checkReservation(sc, newResIndex(list), in, exceptID)
	if err == nil && len(list) >= maxReservations && !slices.ContainsFunc(list, func(o *Reservation) bool { return o.ID == exceptID }) {
		return r, errTooMany
	}
	return r, err
}

// Limits of the reservations: each change is copied to the other node, and
// all of them are read at each reload.
const (
	maxReservations = 5000 // per scope
	maxDescription  = 500  // characters
	maxClientID     = 255  // bytes: the longest DHCP option
)

var errTooMany = ErrConflict{Msg: fmt.Sprintf("%d réservations au plus par étendue", maxReservations)}

// resIndex finds the reservations of one scope by address and client.
type resIndex struct{ ip, mac, cid map[string]*Reservation }

func newResIndex(list []*Reservation) *resIndex {
	x := &resIndex{ip: map[string]*Reservation{}, mac: map[string]*Reservation{}, cid: map[string]*Reservation{}}
	for _, r := range list {
		x.add(r)
	}
	return x
}

func (x *resIndex) add(r *Reservation) {
	x.ip[r.IP] = r
	if r.MAC != "" {
		x.mac[r.MAC] = r
	}
	if r.ClientID != "" {
		x.cid[r.ClientID] = r
	}
}

// checkReservation validates an input against its scope and the other
// reservations of the scope (exceptID: the one being replaced).
func checkReservation(sc *Scope, idx *resIndex, in ReservationInput, exceptID string) (Reservation, error) {
	errs := Validation{}
	r := Reservation{ScopeID: sc.ID, ScopeName: sc.Name, Description: strings.TrimSpace(in.Description)}
	var err error
	if r.MAC, err = NormalizeMAC(in.MAC); err != nil {
		errs["mac"] = err.Error()
	}
	var cid []byte
	if r.ClientID, cid, err = NormalizeHex(in.ClientID); err != nil || len(cid) > maxClientID {
		errs["clientId"] = "identifiant client en hexadécimal (ex : 01:aa:bb:cc:dd:ee:ff)"
	}
	if r.MAC == "" && r.ClientID == "" && errs["mac"] == "" {
		errs["mac"] = "adresse MAC ou identifiant client obligatoire"
	}
	a, err := parseV4(in.IP)
	switch {
	case err != nil:
		errs["ip"] = err.Error()
	case reservationIPError(sc, a) != "":
		errs["ip"] = reservationIPError(sc, a)
	default:
		r.IP = a.String()
	}
	if h := strings.TrimSpace(in.Hostname); h != "" {
		r.Hostname = Hostname(h)
		if r.Hostname == "" {
			errs["hostname"] = "nom d'hôte invalide"
		}
	}
	if len([]rune(r.Description)) > maxDescription {
		errs["description"] = "500 caractères max"
	}
	r.Boot = validateBoot("", in.Boot, errs)
	if len(errs) > 0 {
		return r, errs
	}
	// Uniqueness inside the scope: IP, MAC and client id.
	other := func(o *Reservation) bool { return o != nil && o.ID != exceptID }
	if o := idx.ip[r.IP]; other(o) {
		return r, ErrConflict{Msg: "l'adresse " + r.IP + " est déjà réservée pour " + o.label()}
	}
	if o := idx.mac[r.MAC]; other(o) {
		return r, ErrConflict{Msg: "cette adresse MAC a déjà une réservation (" + o.IP + ")"}
	}
	if o := idx.cid[r.ClientID]; other(o) {
		return r, ErrConflict{Msg: "cet identifiant client a déjà une réservation (" + o.IP + ")"}
	}
	return r, nil
}

const insertRes = `INSERT INTO dhcp_reservations(id, scope_id, mac, client_id, ip, hostname, description, next_server,
	boot_file, options, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// CreateReservation validates and inserts a reservation.
func (s *Store) CreateReservation(ctx context.Context, in ReservationInput) (*Reservation, error) {
	id := ids.New()
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		r, err := validateReservation(ctx, tx, in, "")
		if err != nil {
			return err
		}
		now := s.Now().UnixMilli()
		_, err = tx.ExecContext(ctx, insertRes, id, r.ScopeID, r.MAC, r.ClientID, r.IP, r.Hostname, r.Description,
			r.NextServer, r.BootFile, js(r.Options), now, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Reservation(ctx, id)
}

// UpdateReservation replaces a reservation.
func (s *Store) UpdateReservation(ctx context.Context, id string, in ReservationInput) (*Reservation, error) {
	if _, err := s.Reservation(ctx, id); err != nil {
		return nil, err
	}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		r, err := validateReservation(ctx, tx, in, id)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE dhcp_reservations SET scope_id = ?, mac = ?, client_id = ?, ip = ?, hostname = ?,
			description = ?, next_server = ?, boot_file = ?, options = ?, updated_at = ? WHERE id = ?`, r.ScopeID, r.MAC, r.ClientID,
			r.IP, r.Hostname, r.Description, r.NextServer, r.BootFile, js(r.Options), s.Now().UnixMilli(), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Reservation(ctx, id)
}

// DeleteReservation removes a reservation.
func (s *Store) DeleteReservation(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dhcp_reservations WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

const resCols = `r.id, r.scope_id, s.name, r.mac, r.client_id, r.ip, r.hostname, r.description, r.next_server, r.boot_file,
	r.options, r.created_at`

func scanRes(row interface{ Scan(...any) error }) (*Reservation, error) {
	var r Reservation
	var c int64
	var opts string
	err := row.Scan(&r.ID, &r.ScopeID, &r.ScopeName, &r.MAC, &r.ClientID, &r.IP, &r.Hostname, &r.Description, &r.NextServer,
		&r.BootFile, &opts, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Options = []Option{}
	if err := json.Unmarshal([]byte(opts), &r.Options); err != nil {
		return nil, err
	}
	r.CreatedAt = time.UnixMilli(c)
	return &r, nil
}

// Reservation returns one reservation.
func (s *Store) Reservation(ctx context.Context, id string) (*Reservation, error) {
	return scanRes(s.db.QueryRowContext(ctx, `SELECT `+resCols+` FROM dhcp_reservations r JOIN dhcp_scopes s ON s.id = r.scope_id
		WHERE r.id = ?`, id))
}

// Reservations lists the reservations of a scope ("" = all scopes).
func (s *Store) Reservations(ctx context.Context, scopeID string) ([]*Reservation, error) {
	return listReservations(ctx, s.db, scopeID)
}

// ReservationAt returns the reservation of ip in a scope.
func (s *Store) ReservationAt(ctx context.Context, scopeID, ip string) (*Reservation, error) {
	return scanRes(s.db.QueryRowContext(ctx, `SELECT `+resCols+` FROM dhcp_reservations r JOIN dhcp_scopes s ON s.id = r.scope_id
		WHERE r.scope_id = ? AND r.ip = ?`, scopeID, ip))
}

// ReservationsNamed lists the reservations with this host name in the scopes
// that register names in domain.
func (s *Store) ReservationsNamed(ctx context.Context, domain, host string) ([]*Reservation, error) {
	return queryReservations(ctx, s.db, ` WHERE lower(r.hostname) = lower(?) AND s.ddns_enabled = 1 AND lower(rtrim(s.ddns_domain, '.')) = lower(rtrim(?, '.'))`,
		host, domain)
}

func listReservations(ctx context.Context, db querier, scopeID string) ([]*Reservation, error) {
	if scopeID != "" {
		return queryReservations(ctx, db, ` WHERE r.scope_id = ?`, scopeID)
	}
	return queryReservations(ctx, db, "")
}

func queryReservations(ctx context.Context, db querier, where string, args ...any) ([]*Reservation, error) {
	q := `SELECT ` + resCols + ` FROM dhcp_reservations r JOIN dhcp_scopes s ON s.id = r.scope_id` + where
	rows, err := db.QueryContext(ctx, q+` ORDER BY s.name, r.ip`, args...)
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
	// Sort numerically by IP within a scope (SQL sorts text).
	sortByIP(out)
	return out, rows.Err()
}

func sortByIP(list []*Reservation) {
	sort.SliceStable(list, func(i, j int) bool { return less(list[i], list[j]) })
}

func less(a, b *Reservation) bool {
	if a.ScopeName != b.ScopeName {
		return a.ScopeName < b.ScopeName
	}
	x, _ := netip.ParseAddr(a.IP)
	y, _ := netip.ParseAddr(b.IP)
	return x.Less(y)
}
