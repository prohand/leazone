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

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Supported record types (SOA is managed through the zone).
var RecordTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA", "HTTPS", "SVCB",
	"TLSA", "SSHFP", "NAPTR", "URI", "DNAME"}

// RecordData holds the type-specific fields (see api/openapi.yaml).
type RecordData struct {
	IP         string `json:"ip,omitempty"`
	Target     string `json:"target,omitempty"`
	Host       string `json:"host,omitempty"`
	Preference uint16 `json:"preference,omitempty"`
	Exchange   string `json:"exchange,omitempty"`
	Text       string `json:"text,omitempty"`
	Strings    string `json:"strings,omitempty"` // TXT, when Text is not enough (txt.go)
	Priority   uint16 `json:"priority,omitempty"`
	Weight     uint16 `json:"weight,omitempty"`
	Port       uint16 `json:"port,omitempty"`
	// CAA
	Flags uint8  `json:"flags,omitempty"`
	Tag   string `json:"tag,omitempty"`
	Value string `json:"value,omitempty"`
	// SVCB and HTTPS (with Priority and Target): parameters in presentation
	// form, sorted by key, e.g. "alpn=h2,h3 port=8443". A string keeps
	// RecordData comparable.
	Params string `json:"params,omitempty"`
	// TLSA (Certificate in hexadecimal: the content or its hash)
	Usage        uint8  `json:"usage,omitempty"`
	Selector     uint8  `json:"selector,omitempty"`
	MatchingType uint8  `json:"matchingType,omitempty"`
	Certificate  string `json:"certificate,omitempty"`
	// SSHFP
	Algorithm       uint8  `json:"algorithm,omitempty"`
	FingerprintType uint8  `json:"fingerprintType,omitempty"`
	Fingerprint     string `json:"fingerprint,omitempty"`
	// NAPTR (with Preference)
	Order       uint16 `json:"order,omitempty"`
	NaptrFlags  string `json:"naptrFlags,omitempty"`
	Service     string `json:"service,omitempty"`
	Regexp      string `json:"regexp,omitempty"`
	Replacement string `json:"replacement,omitempty"`
	// URI (with Priority and Weight)
	URI string `json:"uri,omitempty"`
}

// Record is a resource record of a zone.
type Record struct {
	ID        string     `json:"id"`
	ZoneID    string     `json:"-"`
	Name      string     `json:"name"`
	FQDN      string     `json:"fqdn"`
	Type      string     `json:"type"`
	TTL       *uint32    `json:"ttl"`
	Data      RecordData `json:"data"`
	Value     string     `json:"value"`
	Source    string     `json:"source"`
	ViewID    string     `json:"viewId"` // "" = every client
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
}

// RecordInput is what a user provides.
type RecordInput struct {
	Name string     `json:"name"`
	Type string     `json:"type"`
	TTL  *uint32    `json:"ttl"`
	Data RecordData `json:"data"`
	// ViewID limits the record to the clients of a view ("" = every
	// client; nil: unchanged, every client for a new record).
	ViewID *string `json:"viewId"`
}

// normalize validates in for zone z and returns the stored name and data.
func normalize(in RecordInput, zone string) (string, RecordData, Validation) {
	errs := Validation{}
	in.Type = strings.ToUpper(strings.TrimSpace(in.Type))
	name, err := RelativeName(in.Name, zone)
	if err != nil {
		errs["name"] = err.Error()
	}
	if in.TTL != nil && *in.TTL > 2147483647 {
		errs["ttl"] = "TTL trop grand"
	}
	d := in.Data
	out := RecordData{}
	host := func(field, v string) string {
		h, err := HostTarget(v, zone)
		if err != nil {
			errs["data."+field] = err.Error()
		}
		return h
	}
	switch in.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(strings.TrimSpace(d.IP))
		switch {
		case err != nil:
			errs["data.ip"] = "adresse IP invalide"
		case in.Type == "A" && !ip.Is4():
			errs["data.ip"] = "une adresse IPv4 est attendue"
		case in.Type == "AAAA" && (!ip.Is6() || ip.Is4In6()):
			errs["data.ip"] = "une adresse IPv6 est attendue"
		case ip.Zone() != "": // means something on one machine only, and cannot be sent
			errs["data.ip"] = "adresse IPv6 sans « % » ni nom d'interface attendue"
		}
		out.IP = ip.String()
	case "CNAME", "PTR":
		out.Target = host("target", d.Target)
		if in.Type == "CNAME" && name == "@" {
			errs["name"] = "un CNAME est interdit à la racine de la zone"
		}
	case "NS":
		out.Host = host("host", d.Host)
		// RFC 4592 §4.2: a delegation of "any name" has no defined meaning,
		// and BIND refuses to load the whole zone.
		if strings.HasPrefix(name, "*") {
			errs["name"] = "un NS est interdit sur un nom qui commence par *"
		}
	case "MX":
		out.Preference = d.Preference
		if strings.TrimSpace(d.Exchange) == "." { // RFC 7505: the domain gets no mail
			out.Exchange = "."
			if d.Preference != 0 {
				errs["data.preference"] = "0 obligatoire avec le serveur « . »"
			}
		} else {
			out.Exchange = host("exchange", d.Exchange)
		}
	case "TXT":
		out = checkTXT(d, errs)
	case "SRV":
		out.Priority, out.Weight, out.Port = d.Priority, d.Weight, d.Port
		if d.Target == "." {
			out.Target = "."
		} else {
			out.Target = host("target", d.Target)
		}
		if d.Port == 0 && out.Target != "." {
			errs["data.port"] = "port obligatoire"
		}
	case "CAA":
		out = checkCAA(d, errs)
	case "SVCB", "HTTPS":
		out = checkSVCB(d, zone, errs)
	case "TLSA":
		out = checkTLSA(d, errs)
	case "SSHFP":
		out = checkSSHFP(d, errs)
	case "NAPTR":
		out = checkNAPTR(d, zone, errs)
	case "URI":
		out = checkURI(d, errs)
	case "DNAME":
		out = checkDNAME(d, name, zone, errs)
	default:
		errs["type"] = "type non supporté (" + strings.Join(RecordTypes, ", ") + ")"
	}
	return name, out, errs
}

// ToRR builds the wire record. ttl is the effective TTL.
func ToRR(name, zone, typ string, ttl uint32, d RecordData) (dns.RR, error) {
	hdr := dns.RR_Header{Name: FQDN(name, zone), Class: dns.ClassINET, Ttl: ttl}
	switch typ {
	case "A":
		hdr.Rrtype = dns.TypeA
		ip, err := netip.ParseAddr(d.IP)
		if err != nil {
			return nil, err
		}
		b := ip.As4()
		return &dns.A{Hdr: hdr, A: b[:]}, nil
	case "AAAA":
		hdr.Rrtype = dns.TypeAAAA
		ip, err := netip.ParseAddr(d.IP)
		if err != nil {
			return nil, err
		}
		b := ip.As16()
		return &dns.AAAA{Hdr: hdr, AAAA: b[:]}, nil
	case "CNAME":
		hdr.Rrtype = dns.TypeCNAME
		return &dns.CNAME{Hdr: hdr, Target: d.Target}, nil
	case "PTR":
		hdr.Rrtype = dns.TypePTR
		return &dns.PTR{Hdr: hdr, Ptr: d.Target}, nil
	case "NS":
		hdr.Rrtype = dns.TypeNS
		return &dns.NS{Hdr: hdr, Ns: d.Host}, nil
	case "MX":
		hdr.Rrtype = dns.TypeMX
		return &dns.MX{Hdr: hdr, Preference: d.Preference, Mx: d.Exchange}, nil
	case "TXT":
		hdr.Rrtype = dns.TypeTXT
		return &dns.TXT{Hdr: hdr, Txt: wireTXT(txtParts(d))}, nil
	case "SRV":
		hdr.Rrtype = dns.TypeSRV
		return &dns.SRV{Hdr: hdr, Priority: d.Priority, Weight: d.Weight, Port: d.Port, Target: d.Target}, nil
	case "CAA":
		hdr.Rrtype = dns.TypeCAA
		return &dns.CAA{Hdr: hdr, Flag: d.Flags, Tag: d.Tag, Value: d.Value}, nil
	case "SVCB":
		hdr.Rrtype = dns.TypeSVCB
		rr, err := svcbRR(hdr, d)
		if err != nil {
			return nil, err
		}
		return &rr, nil
	case "HTTPS":
		hdr.Rrtype = dns.TypeHTTPS
		rr, err := svcbRR(hdr, d)
		if err != nil {
			return nil, err
		}
		return &dns.HTTPS{SVCB: rr}, nil
	}
	if rr := moreRR(hdr, typ, d); rr != nil {
		return rr, nil
	}
	return nil, fmt.Errorf("unsupported type %s", typ)
}

// wireTXT gives strings (raw bytes) to dns.TXT, which holds the presentation
// form, where backslash and quote are escaped.
func wireTXT(parts []string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = escapeTXT(p)
	}
	return out
}

// escapeTXT renders raw bytes as a TXT character-string in presentation
// format: backslash and quote escaped, control characters as \DDD.
func escapeTXT(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// unescapeTXT is the reverse of escapeTXT: it reads a character-string in
// presentation format (\X and \DDD) back into raw bytes.
func unescapeTXT(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			if v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0'); v <= 255 {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// RRValue renders the data part of a record in presentation format.
func RRValue(rr dns.RR) string {
	return strings.TrimPrefix(rr.String(), rr.Header().String())
}

func (s *Store) fill(r *Record, zone string, zoneTTL uint32) {
	r.FQDN = FQDN(r.Name, zone)
	ttl := zoneTTL
	if r.TTL != nil {
		ttl = *r.TTL
	}
	if rr, err := ToRR(r.Name, zone, r.Type, ttl, r.Data); err == nil {
		r.Value = RRValue(rr)
	}
}

// Records lists the records of a zone sorted by name and type.
func (s *Store) Records(ctx context.Context, zoneID string) ([]*Record, error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	return s.queryRecords(ctx, z, `WHERE zone_id = ? ORDER BY CASE name WHEN '@' THEN '' ELSE name END, type, created_at`, zoneID)
}

func (s *Store) queryRecords(ctx context.Context, z *Zone, where string, args ...any) ([]*Record, error) {
	out, err := scanRecords(ctx, s.db, where, args...)
	for _, r := range out {
		s.fill(r, z.Name, z.TTL)
	}
	return out, err
}

// scanRecords reads records without FQDN and Value (see fill).
func scanRecords(ctx context.Context, q querier, where string, args ...any) ([]*Record, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, zone_id, name, type, ttl, data, source, view_id, created_at, updated_at FROM records `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Record
	for rows.Next() {
		var r Record
		var ttl sql.NullInt64
		var data string
		var c, u int64
		if err := rows.Scan(&r.ID, &r.ZoneID, &r.Name, &r.Type, &ttl, &data, &r.Source, &r.ViewID, &c, &u); err != nil {
			return nil, err
		}
		if ttl.Valid {
			v := uint32(ttl.Int64)
			r.TTL = &v
		}
		if err := json.Unmarshal([]byte(data), &r.Data); err != nil {
			return nil, err
		}
		r.CreatedAt, r.UpdatedAt = time.UnixMilli(c), time.UnixMilli(u)
		out = append(out, &r)
	}
	return out, rows.Err()
}

// sibling is a record of the same name, for the consistency checks.
type sibling struct{ typ, data, view string }

// conflict tells why a new record cannot live with old, a record of the same
// name (nil: it can): CNAME exclusivity and no exact duplicate, among the
// records a same client gets: those of the view (or the default ones), and
// the default records of the types a view does not replace.
func (old sibling) conflict(name, typ, data, view string) error {
	if old.view != view && (old.view == "" && slices.Contains(ViewTypes, old.typ) || view == "" && slices.Contains(ViewTypes, typ) || old.view != "" && view != "") {
		return nil // never given together
	}
	switch {
	case (old.typ == "CNAME") != (typ == "CNAME"):
		return ErrConflict{"un CNAME ne peut pas coexister avec un autre enregistrement du même nom"}
	case typ == "CNAME":
		return ErrConflict{"il ne peut y avoir qu'un seul CNAME pour un nom"}
	case old.typ == "DNAME" && typ == "DNAME":
		return ErrConflict{"il ne peut y avoir qu'un seul DNAME pour un nom"}
	case name != "@" && (old.typ == "DNAME" && typ == "NS" || old.typ == "NS" && typ == "DNAME"): // RFC 6672 §2.4
		return ErrConflict{"un DNAME ne peut pas coexister avec un NS du même nom"}
	case old.view == view && old.typ == typ && old.data == data:
		return ErrConflict{"cet enregistrement existe déjà"}
	case old.typ == "MX" && typ == "MX" && (old.data == nullMX || data == nullMX):
		return ErrConflict{"un MX « . » (aucun courrier) doit être le seul MX de son nom"}
	}
	return nil
}

// nullMX is the stored data of a MX that says "no mail here" (RFC 7505).
const nullMX = `{"exchange":"."}`

// checkConsistency checks a record against the others of its name in the
// database. Those of the DHCP do not count: it goes before them (see hideDHCP).
func checkConsistency(ctx context.Context, tx *sql.Tx, zoneID, name, typ string, data RecordData, view, exceptID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT type, data, view_id FROM records WHERE zone_id = ? AND name = ? AND id != ? AND source = 'manual'`, zoneID, name, exceptID)
	if err != nil {
		return err
	}
	defer rows.Close()
	want, _ := json.Marshal(data)
	for rows.Next() {
		var o sibling
		if err := rows.Scan(&o.typ, &o.data, &o.view); err != nil {
			return err
		}
		if err := o.conflict(name, typ, string(want), view); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return checkDNAMETree(ctx, tx, zoneID, name, typ, exceptID)
}

// Limits on what a zone may hold: every change loads and serves all of it,
// so one that grows without end would exhaust the server. They only stop
// additions: a zone already over them keeps its records.
const (
	MaxZoneRecords = MaxImportRecords
	MaxNameRecords = 500
)

var (
	errZoneFull = ErrConflict{fmt.Sprintf("la zone a atteint %d enregistrements, le maximum", MaxZoneRecords)}
	errNameFull = ErrConflict{fmt.Sprintf("ce nom a atteint %d enregistrements, le maximum", MaxNameRecords)}
)

// checkRoom refuses one more record at name when the name or the zone is full.
func checkRoom(ctx context.Context, tx *sql.Tx, zoneID, name string) error {
	var zone, same int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM records WHERE zone_id = ?),
		(SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ?)`, zoneID, zoneID, name).Scan(&zone, &same); err != nil {
		return err
	}
	if zone >= MaxZoneRecords {
		return errZoneFull
	}
	if same >= MaxNameRecords {
		return errNameFull
	}
	return nil
}

// CreateRecord validates and inserts a record.
func (s *Store) CreateRecord(ctx context.Context, zoneID string, in RecordInput) (*Record, error) {
	return s.createRecord(ctx, zoneID, in, "manual")
}

func (s *Store) createRecord(ctx context.Context, zoneID string, in RecordInput, source string) (*Record, error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	name, data, errs := normalize(in, z.Name)
	if len(errs) > 0 {
		return nil, errs
	}
	typ, view := in.typeAndView()
	var id string
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := checkRecordView(ctx, tx, view, typ); err != nil {
			return err
		}
		if err := checkRoom(ctx, tx, z.ID, name); err != nil {
			return err
		}
		if err := checkConsistency(ctx, tx, z.ID, name, typ, data, view, ""); err != nil {
			return err
		}
		if err := s.touchZone(ctx, tx, zoneID); err != nil {
			return err
		}
		raw, _ := json.Marshal(data)
		id, err = s.insertRecord(ctx, tx, z, name, typ, in.TTL, string(raw), source, view)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Record(ctx, zoneID, id)
}

// typeAndView returns the type in its stored form and the view ("" = every
// client) of a new record.
func (in RecordInput) typeAndView() (typ, view string) {
	if in.ViewID != nil {
		view = *in.ViewID
	}
	return strings.ToUpper(strings.TrimSpace(in.Type)), view
}

// insertRecord writes a checked record in tx and returns its id; the caller
// changes the serial of the zone.
func (s *Store) insertRecord(ctx context.Context, tx *sql.Tx, z *Zone, name, typ string, ttl *uint32, data, source, view string) (string, error) {
	id := ids.New()
	now := s.Now().UnixMilli()
	_, err := tx.ExecContext(ctx, `INSERT INTO records(id, zone_id, name, type, ttl, data, source, view_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, z.ID, name, typ, ttlArg(ttl), data, source, view, now, now)
	return id, err
}

func ttlArg(t *uint32) any {
	if t == nil {
		return nil
	}
	return *t
}

// Record returns one record of a zone.
func (s *Store) Record(ctx context.Context, zoneID, id string) (*Record, error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	list, err := s.queryRecords(ctx, z, `WHERE zone_id = ? AND id = ?`, zoneID, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, store.ErrNotFound
	}
	return list[0], nil
}

// ErrReadOnly is returned when changing a record managed by DHCP.
var ErrReadOnly = errors.New("enregistrement géré par le DHCP : modifiez le bail ou la réservation")

// UpdateRecord replaces a manual record.
func (s *Store) UpdateRecord(ctx context.Context, zoneID, id string, in RecordInput) (*Record, error) {
	_, rec, err := s.ChangeRecord(ctx, zoneID, id, in, func(*Record) error { return nil })
	return rec, err
}

// ChangeRecord is UpdateRecord. It also returns the record as it was just
// before the change, even if others change it at the same time, and asks
// allowed about it. before is nil when nothing changed: the zone stays as is.
func (s *Store) ChangeRecord(ctx context.Context, zoneID, id string, in RecordInput, allowed func(old *Record) error) (before, after *Record, err error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return nil, nil, err
	}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		list, err := scanRecords(ctx, tx, `WHERE zone_id = ? AND id = ?`, zoneID, id)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return store.ErrNotFound
		}
		old := list[0]
		s.fill(old, z.Name, z.TTL)
		if err := allowed(old); err != nil {
			return err
		}
		if old.Source != "manual" {
			return ErrReadOnly
		}
		if old.Type == "TXT" && strings.EqualFold(strings.TrimSpace(in.Type), "TXT") {
			in.Data = changeTXT(old.Data, in.Data)
		}
		name, data, errs := normalize(in, z.Name)
		if len(errs) > 0 {
			return errs
		}
		typ := strings.ToUpper(strings.TrimSpace(in.Type))
		raw, _ := json.Marshal(data)
		view := old.ViewID
		if in.ViewID != nil {
			view = *in.ViewID
		}
		was, _ := json.Marshal(old.Data)
		if name == old.Name && typ == old.Type && view == old.ViewID && ttlArg(in.TTL) == ttlArg(old.TTL) && string(raw) == string(was) {
			return nil
		}
		if err := checkRecordView(ctx, tx, view, typ); err != nil {
			return err
		}
		if name != old.Name {
			if err := checkRoom(ctx, tx, zoneID, name); err != nil {
				return err
			}
		}
		if err := checkConsistency(ctx, tx, zoneID, name, typ, data, view, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE records SET name = ?, type = ?, ttl = ?, data = ?, view_id = ?, updated_at = ? WHERE id = ?`,
			name, typ, ttlArg(in.TTL), string(raw), view, s.Now().UnixMilli(), id); err != nil {
			return err
		}
		before = old
		return s.touchZone(ctx, tx, zoneID)
	})
	if err != nil {
		return nil, nil, err
	}
	after, err = s.Record(ctx, zoneID, id)
	return before, after, err
}

// DeleteRecord removes a manual record.
func (s *Store) DeleteRecord(ctx context.Context, zoneID, id string) error {
	old, err := s.Record(ctx, zoneID, id)
	if err != nil {
		return err
	}
	if old.Source != "manual" {
		return ErrReadOnly
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ?`, id); err != nil {
			return err
		}
		return s.touchZone(ctx, tx, zoneID)
	})
}

// ImportResult summarizes a zone file import.
type ImportResult struct {
	Imported int      `json:"imported"`
	Skipped  int      `json:"skipped"`
	Errors   []string `json:"errors"`
}

// Import reads a BIND zone file. SOA and unsupported types are skipped,
// invalid or duplicate lines are reported but do not stop the import. The
// records of views (see Export) are read when the view exists here. replace
// keeps the records of views when the file has none.
func (s *Store) Import(ctx context.Context, zoneID, content string, replace bool) (*ImportResult, error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	res := &ImportResult{Errors: []string{}}
	content, viewLines, viewNames := splitViewLines(content)
	rrs, skipped, perrs := ParseZoneLenient(content, z.Name, z.TTL)
	res.Skipped += skipped
	res.Errors = append(res.Errors, perrs...)
	if len(rrs) == 0 && len(perrs) > 0 && len(viewLines) == 0 {
		return nil, Validation{"content": "fichier de zone illisible : " + perrs[0]}
	}
	var inputs []RecordInput
	for _, rr := range rrs {
		in, ok := fromRR(rr, z)
		if !ok {
			res.Skipped++
			continue
		}
		inputs = append(inputs, in)
	}
	views, err := s.Views(ctx)
	if err != nil {
		return nil, err
	}
	for _, name := range viewNames {
		i := slices.IndexFunc(views, func(v *View) bool { return strings.EqualFold(v.Name, name) })
		if i < 0 {
			res.Skipped += len(viewLines[name])
			res.Errors = append(res.Errors, fmt.Sprintf("%d enregistrement(s) ignoré(s) : la vue « %s » n'existe pas ici", len(viewLines[name]), name))
			continue
		}
		for _, line := range viewLines[name] {
			var in RecordInput
			rr, err := parseOneRR(line, dns.Fqdn(z.Name), z.TTL)
			ok := err == nil && rr != nil && len(inputs) < MaxImportRecords
			if ok {
				in, ok = fromRR(rr, z)
			}
			if !ok {
				res.Skipped++
				if len(res.Errors) < 50 {
					res.Errors = append(res.Errors, "ligne ignorée (vue "+name+") : "+clip(line))
				}
				continue
			}
			in.ViewID = &views[i].ID
			inputs = append(inputs, in)
		}
	}
	// Read before the transaction, which stops every other write (DHCP
	// leases, sessions) while it lasts.
	news := make([]newRecord, 0, len(inputs))
	refused := func(name, typ string, err error) {
		res.Skipped++
		if len(res.Errors) < 50 {
			res.Errors = append(res.Errors, fmt.Sprintf("%s %s : %s", name, typ, humanErr(err)))
		}
	}
	for _, in := range inputs {
		n := newRecord{ttl: in.TTL}
		var data RecordData
		var errs Validation
		n.name, data, errs = normalize(in, z.Name)
		n.typ, n.view = in.typeAndView()
		if n.view != "" && !slices.Contains(ViewTypes, n.typ) {
			errs["viewId"] = "seuls les enregistrements " + strings.Join(ViewTypes, ", ") + " peuvent être limités à une vue"
		}
		if len(errs) > 0 {
			refused(in.Name, in.Type, errs)
			continue
		}
		raw, _ := json.Marshal(data)
		n.data = string(raw)
		news = append(news, n)
	}
	// One transaction: a failure (or a file without any usable record)
	// never leaves the zone emptied or half replaced.
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if replace {
			if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ? AND source = 'manual'
				AND (view_id = '' OR ?)`, zoneID, len(viewLines) > 0); err != nil {
				return err
			}
		}
		for _, v := range views {
			if slices.ContainsFunc(news, func(n newRecord) bool { return n.view == v.ID }) {
				if err := checkRecordView(ctx, tx, v.ID, ViewTypes[0]); err != nil {
					return err // deleted in between
				}
			}
		}
		idx, err := loadIndex(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		for _, n := range news {
			if err := idx.add(n); err != nil {
				refused(FQDN(n.name, z.Name), n.typ, err)
				continue
			}
			if _, err := s.insertRecord(ctx, tx, z, n.name, n.typ, n.ttl, n.data, "manual", n.view); err != nil {
				return err
			}
			res.Imported++
		}
		if res.Imported == 0 {
			if replace {
				msg := "aucun enregistrement à importer dans cette zone : rien n'a été remplacé"
				if len(res.Errors) > 0 {
					msg += " (" + res.Errors[0] + ")"
				}
				return Validation{"content": msg}
			}
			return nil
		}
		return s.touchZone(ctx, tx, zoneID)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// newRecord is a checked record of an import.
type newRecord struct {
	name, typ, data, view string
	ttl                   *uint32
}

// recordIndex holds the records of a zone by name during an import: checking
// each new one with a query would read again all those of its name.
type recordIndex struct {
	byName map[string][]sibling
	total  int
	tree   dnameTree
}

func loadIndex(ctx context.Context, tx *sql.Tx, zoneID string) (*recordIndex, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, type, data, view_id, source FROM records WHERE zone_id = ?`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	x := &recordIndex{byName: map[string][]sibling{}}
	for rows.Next() {
		var name, source string
		var o sibling
		if err := rows.Scan(&name, &o.typ, &o.data, &o.view, &source); err != nil {
			return nil, err
		}
		x.total++
		if source == "manual" { // as in checkConsistency
			x.byName[name] = append(x.byName[name], o)
			x.tree.change(name, o.typ, 1)
		}
	}
	return x, rows.Err()
}

// add adds a record, or tells why it is refused.
func (x *recordIndex) add(n newRecord) error {
	if x.total >= MaxZoneRecords {
		return errZoneFull
	}
	same := x.byName[n.name]
	if len(same) >= MaxNameRecords {
		return errNameFull
	}
	for _, o := range same {
		if err := o.conflict(n.name, n.typ, n.data, n.view); err != nil {
			return err
		}
	}
	if err := x.tree.check(n.name, n.typ, func(each func(string)) {
		for name, l := range x.byName {
			for range l {
				each(name)
			}
		}
	}); err != nil {
		return err
	}
	x.tree.change(n.name, n.typ, 1)
	x.byName[n.name] = append(same, sibling{n.typ, n.data, n.view})
	x.total++
	return nil
}

// MaxImportRecords caps the records read from one imported zone file.
const MaxImportRecords = 100000

// Limits of the line by line parse.
const (
	maxRecordText = 64 << 10 // one record, on one line or several
	maxNameText   = 1024     // a name in presentation format (255 octets, up to \DDD each)
)

// ParseZoneLenient parses a zone file. When the strict parser fails (for
// example on record types other servers invent), it falls back to a line by
// line parse and skips the lines it does not understand.
//
// $GENERATE is not supported: one line expands into up to 65536 records,
// so a small upload could exhaust the memory. Its lines are skipped, and
// at most MaxImportRecords records are read.
func ParseZoneLenient(content, zone string, ttl uint32) ([]dns.RR, int, []string) {
	origin := dns.Fqdn(zone)
	lines := strings.Split(content, "\n")
	skipped := 0
	var errs []string
	for i, line := range lines {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], "$GENERATE") {
			lines[i] = ""
			skipped++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("ligne %d ignorée : $GENERATE n'est pas pris en charge", i+1))
			}
		}
	}
	content = strings.Join(lines, "\n")
	// The word is still there in a form the lines above do not show (or in a
	// text): the strict parser could expand it, the fallback cannot.
	if !hasGenerate(content) {
		zp := dns.NewZoneParser(strings.NewReader(content), origin, "import")
		zp.SetDefaultTTL(ttl)
		zp.SetIncludeAllowed(false)
		var out []dns.RR
		for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
			if len(out) >= MaxImportRecords {
				return out, skipped + 1, append(errs, fmt.Sprintf("import limité à %d enregistrements", MaxImportRecords))
			}
			out = append(out, rr)
		}
		if zp.Err() == nil {
			return out, skipped, errs
		}
	}
	var out []dns.RR
	skip := func(line int, why, text string) {
		skipped++
		if len(errs) < 20 {
			errs = append(errs, fmt.Sprintf("ligne %d ignorée%s : %s", line+1, why, clip(text)))
		}
	}
	owner := origin // "" = name that cannot be one
	refused := 0
	// A record between parentheses may span several lines.
	var rec strings.Builder
	depth, tooLong := 0, false
	for i, line := range lines {
		if len(out) >= MaxImportRecords {
			skipped++
			errs = append(errs, fmt.Sprintf("import limité à %d enregistrements", MaxImportRecords))
			break
		}
		if refused >= MaxImportRecords {
			errs = append(errs, fmt.Sprintf("lecture arrêtée à la ligne %d : trop de lignes refusées", i+1))
			break
		}
		t := strings.TrimSpace(line)
		if c := strings.IndexByte(t, ';'); c >= 0 && !strings.Contains(t[:c], "\"") {
			t = strings.TrimSpace(t[:c])
		}
		if t == "" {
			continue
		}
		switch {
		case depth > 0:
			if tooLong = tooLong || rec.Len()+len(t) > maxRecordText; !tooLong {
				rec.WriteString("\n " + t) // the parser drops the line break, not the space
			}
			if depth += parenDepth(t); depth > 0 {
				continue
			}
			t = rec.String()
		case strings.HasPrefix(t, "$ORIGIN"):
			if f := strings.Fields(t); len(f) >= 2 {
				if dns.IsSubDomain(dns.Fqdn(zone), dns.Fqdn(f[1])) {
					origin = dns.Fqdn(f[1]) // final dot forgotten
				} else {
					origin = absName(f[1], origin)
				}
				if len(origin) > maxNameText {
					// The names that follow would be wrong.
					skipped++
					return out, skipped, append(errs, fmt.Sprintf("lecture arrêtée à la ligne %d : $ORIGIN trop long", i+1))
				}
			}
			continue
		case strings.HasPrefix(t, "$TTL"):
			if f := strings.Fields(t); len(f) == 2 {
				if v, ok := parseTTL(f[1]); ok {
					ttl = v
				}
			}
			continue
		case strings.HasPrefix(t, "$"):
			skipped++
			continue
		default:
			if line[0] == ' ' || line[0] == '\t' {
				if owner == "" {
					skipped++
					refused++
					continue
				}
				t = owner + " " + t // owner omitted: same as the previous line
			} else {
				first := strings.Fields(t)[0]
				if owner = ""; len(first) <= maxNameText {
					owner = absName(first, origin)
				}
			}
			tooLong = len(t) > maxRecordText
			if depth = parenDepth(t); depth > 0 {
				rec.Reset()
				if !tooLong {
					rec.WriteString(t)
				}
				continue
			}
		}
		depth = 0
		if tooLong {
			refused++
			skip(i, " (trop longue)", t)
			continue
		}
		rr, err := parseOneRR(t, origin, ttl)
		if err != nil || rr == nil {
			refused++
			skip(i, "", t)
			continue
		}
		out = append(out, rr)
	}
	if depth > 0 {
		skipped++
		first, _, _ := strings.Cut(rec.String(), "\n")
		errs = append(errs, "enregistrement ignoré, parenthèse non fermée : "+clip(first))
	}
	return out, skipped, errs
}

// hasGenerate reports whether the parser could read $GENERATE somewhere in
// s: it drops parentheses and line breaks, even in the middle of a word.
func hasGenerate(s string) bool {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '(', ')', '\r', '\n':
			return -1
		}
		return r
	}, s)
	return strings.Contains(strings.ToUpper(s), "$GENERATE")
}

// clip shortens the text of a file for an error message.
func clip(s string) string {
	if len(s) <= 200 {
		return s
	}
	return strings.ToValidUTF8(s[:200], "") + "…"
}

// absName is a name of a zone file made absolute.
func absName(n, origin string) string {
	switch {
	case n == "@":
		return origin
	case strings.HasSuffix(n, ".") || origin == ".":
		return dns.Fqdn(n)
	}
	return n + "." + origin
}

// parenDepth is the number of parentheses that a line opens and does not
// close (outside quotes and comments).
func parenDepth(s string) int {
	n, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == ';':
			return n
		case c == '(':
			n++
		case c == ')':
			n--
		}
	}
	return n
}

// parseTTL reads a TTL in seconds or with units ("3600", "1h", "1d12h").
func parseTTL(s string) (uint32, bool) {
	var total, n uint64
	digits := false
	for _, c := range strings.ToLower(s) {
		if c >= '0' && c <= '9' {
			n, digits = n*10+uint64(c-'0'), true
			if n > 1<<31 {
				return 0, false
			}
			continue
		}
		unit := map[rune]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[c]
		if unit == 0 || !digits {
			return 0, false
		}
		total, n, digits = total+n*unit, 0, false
	}
	if total += n; s == "" || total >= 1<<31 {
		return 0, false
	}
	return uint32(total), true
}

// parseOneRR parses a single record line. Unlike dns.NewRR, it never follows
// $INCLUDE (which would read files of the server): the import content comes
// from the user.
func parseOneRR(line, origin string, ttl uint32) (dns.RR, error) {
	if first := strings.TrimLeft(line, "() \t\r\n"); strings.HasPrefix(first, "$") {
		return nil, errors.New("directive")
	}
	zp := dns.NewZoneParser(strings.NewReader(line+"\n"), origin, "import")
	zp.SetDefaultTTL(ttl)
	zp.SetIncludeAllowed(false)
	rr, _ := zp.Next()
	return rr, zp.Err()
}

func humanErr(err error) string {
	var v Validation
	if errors.As(err, &v) {
		var parts []string
		for _, m := range v {
			parts = append(parts, m)
		}
		return strings.Join(parts, ", ")
	}
	return err.Error()
}

// fromRR converts a parsed record into an input; ok=false for skipped types.
func fromRR(rr dns.RR, z *Zone) (RecordInput, bool) {
	h := rr.Header()
	ttl := h.Ttl
	in := RecordInput{Name: h.Name, TTL: &ttl}
	if ttl == z.TTL {
		in.TTL = nil
	}
	switch v := rr.(type) {
	case *dns.A:
		in.Type, in.Data.IP = "A", v.A.String()
	case *dns.AAAA:
		in.Type, in.Data.IP = "AAAA", v.AAAA.String()
	case *dns.CNAME:
		in.Type, in.Data.Target = "CNAME", v.Target
	case *dns.PTR:
		in.Type, in.Data.Target = "PTR", v.Ptr
	case *dns.NS:
		in.Type, in.Data.Host = "NS", v.Ns
	case *dns.MX:
		in.Type, in.Data.Preference, in.Data.Exchange = "MX", v.Preference, v.Mx
	case *dns.TXT:
		var parts []string
		for _, t := range v.Txt {
			parts = append(parts, unescapeTXT(t)) // the stored text is raw
		}
		in.Type, in.Data = "TXT", txtData(parts)
	case *dns.SRV:
		in.Type = "SRV"
		in.Data.Priority, in.Data.Weight, in.Data.Port, in.Data.Target = v.Priority, v.Weight, v.Port, v.Target
	case *dns.CAA:
		in.Type, in.Data.Flags, in.Data.Tag, in.Data.Value = "CAA", v.Flag, v.Tag, v.Value
	case *dns.SVCB:
		in.Type, in.Data.Priority, in.Data.Target, in.Data.Params = "SVCB", v.Priority, v.Target, svcParams(v.Value)
	case *dns.HTTPS:
		in.Type, in.Data.Priority, in.Data.Target, in.Data.Params = "HTTPS", v.Priority, v.Target, svcParams(v.Value)
	default:
		return in, fromMoreRR(rr, &in)
	}
	return in, true
}

// Export renders a zone in BIND format. The records of views are comments
// (";@vue "VPN" nas...."), that Import reads: another DNS server ignores them.
func (s *Store) Export(ctx context.Context, zoneID string) (string, error) {
	z, err := s.Zone(ctx, zoneID)
	if err != nil {
		return "", err
	}
	recs, err := s.Records(ctx, zoneID)
	if err != nil {
		return "", err
	}
	views, err := s.Views(ctx)
	if err != nil {
		return "", err
	}
	viewName := map[string]string{}
	for _, v := range views {
		viewName[v.ID] = v.Name
	}
	var b strings.Builder
	fmt.Fprintf(&b, "; Zone %s exportée par Leazone le %s\n$ORIGIN %s\n$TTL %d\n", z.Name,
		s.Now().UTC().Format(time.RFC3339), dns.Fqdn(z.Name), z.TTL)
	b.WriteString(SOARecord(z).String() + "\n")
	for _, r := range recs {
		if r.Source == "dhcp" {
			// Imported again, the name of a lease would become a manual
			// record, that the DHCP never changes.
			continue
		}
		ttl := z.TTL
		if r.TTL != nil {
			ttl = *r.TTL
		}
		rr, err := ToRR(r.Name, z.Name, r.Type, ttl, r.Data)
		if err != nil {
			continue
		}
		if r.ViewID != "" {
			b.WriteString(viewLine + `"` + viewName[r.ViewID] + `" `)
		}
		b.WriteString(rr.String() + "\n")
	}
	return b.String(), nil
}

// rname is an e-mail address as the RNAME of a SOA: the "@" becomes a dot,
// dots of the local part are escaped. ok is false when it cannot be one.
func rname(email string) (string, bool) {
	local, domain, _ := strings.Cut(email, "@")
	domain = strings.ToLower(domain)
	if local == "" || strings.ContainsAny(local, "\\\" \t\r\n") || checkHostname(strings.TrimSuffix(domain, "."), false) != nil {
		return "", false
	}
	mbox := dns.Fqdn(strings.ReplaceAll(local, ".", `\.`) + "." + domain)
	_, ok := dns.IsDomainName(mbox)
	return mbox, ok
}

// SOARecord builds the SOA of a zone.
func SOARecord(z *Zone) *dns.SOA {
	mbox, ok := rname(z.SOA.AdminEmail)
	if !ok {
		// Stored by an earlier version: a SOA that cannot be sent would
		// leave every negative answer of the zone without reply.
		mbox = dns.Fqdn("hostmaster." + z.Name)
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(z.Name), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: z.TTL},
		Ns:      z.SOA.PrimaryNS,
		Mbox:    mbox,
		Serial:  z.Serial,
		Refresh: z.SOA.Refresh,
		Retry:   z.SOA.Retry,
		Expire:  z.SOA.Expire,
		Minttl:  z.SOA.Minimum,
	}
}

// DefaultNS is the NS record of a zone that has none at its name: the primary
// server of its SOA. A zone must have one (RFC 1035 §5.2), or the servers that
// copy it refuse it.
func DefaultNS(z *Zone) *dns.NS {
	return &dns.NS{Hdr: dns.RR_Header{Name: dns.Fqdn(z.Name), Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: z.TTL}, Ns: z.SOA.PrimaryNS}
}

// AllRecords returns every record grouped by zone id, without FQDN and Value:
// it is for the DNS engine, which reads them all at each reload. The DHCP
// records replaced by manual ones are left out.
func (s *Store) AllRecords(ctx context.Context) (map[string][]*Record, error) {
	recs, err := scanRecords(ctx, s.db, "")
	if err != nil {
		return nil, err
	}
	zones, err := s.zoneNames(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]*Record{}
	for _, r := range recs {
		// Stored by an earlier version, or by the DHCP in a zone with a long
		// name: a name that cannot be sent would block the transfers of the
		// whole zone.
		if nameFits(r.Name, zones[r.ZoneID]) {
			out[r.ZoneID] = append(out[r.ZoneID], r)
		}
	}
	for id, list := range out {
		out[id] = hideDHCP(list)
	}
	return out, nil
}

// zoneNames returns the names of the zones by id.
func (s *Store) zoneNames(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM zones`)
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
