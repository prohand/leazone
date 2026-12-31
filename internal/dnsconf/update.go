package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/ids"
)

// Dynamic updates (RFC 2136): the prerequisites are checked and the changes
// applied to the manual records of a zone in one transaction, so a refused
// change leaves the zone as it was.

// UpdateResult is the outcome of ApplyUpdate.
type UpdateResult struct {
	Rcode   int      // dns.RcodeSuccess when applied
	Reason  string   // why the update was refused (logs, audit)
	Changes []string // "+www 300 A 192.168.1.10", "-old A 192.168.1.9"
}

// UpdateAllowed tells whether the sender may change the records of a
// relative name ("@" for the apex) and type.
type UpdateAllowed func(name, typ string) bool

// upRec is a record of the zone during an update.
type upRec struct {
	id      string // "" = added by this update
	name    string // relative
	typ     string
	ttl     *uint32
	data    RecordData
	key     string // canonical JSON of data
	source  string
	deleted bool
	ttlSet  bool // TTL changed by this update
}

// refusal aborts the update transaction with a DNS response code.
type refusal struct {
	rcode  int
	reason string
}

func (r refusal) Error() string { return dns.RcodeToString[r.rcode] + ": " + r.reason }

// upOp is a checked change of the update section.
type upOp struct {
	rr   dns.RR
	kind int // opAdd, opDelSet, opDelName, opDelRR
	name string
	typ  string
	in   RecordInput
	data RecordData
	key  string
	ok   bool // the data could be read (adds always, deletes when known)
}

const (
	opAdd = iota
	opDelSet
	opDelName
	opDelRR
)

// metaType reports the types that cannot be stored in a zone.
func metaType(t uint16) bool {
	return t == dns.TypeANY || t == dns.TypeAXFR || t == dns.TypeIXFR || t == dns.TypeMAILA || t == dns.TypeMAILB ||
		t == dns.TypeOPT || t == dns.TypeTSIG || t == dns.TypeTKEY
}

// ApplyUpdate applies the prerequisite and update sections of a dynamic
// update to zone zoneID. Only manual records change: touching a record
// that DHCP manages is refused, and those limited to a view are out of reach.
// The serial is bumped when something
// changed. err is an internal failure (SERVFAIL).
func (s *Store) ApplyUpdate(ctx context.Context, zoneID string, prereq, update []dns.RR, allowed UpdateAllowed) (*UpdateResult, error) {
	res := &UpdateResult{Rcode: dns.RcodeSuccess}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		// Read here: a condition on the serial must hold until the change is
		// written, clients use it as a lock.
		z, err := scanZone(tx.QueryRowContext(ctx, `SELECT `+zoneCols+` FROM zones z WHERE z.id = ?`, zoneID))
		if err != nil {
			return err
		}
		apex := dns.Fqdn(z.Name)
		set, err := loadUpRecs(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := checkPrereq(prereq, set, apex, z); err != nil {
			return err
		}
		if set.views, err = viewNames(ctx, tx, zoneID); err != nil {
			return err
		}
		ops, err := prescan(update, apex, z, allowed)
		if err != nil {
			return err
		}
		for _, op := range ops {
			if op.kind == opAdd && set.views[op.name] && !slices.Contains(ViewTypes, op.typ) {
				continue // conflicts with the CNAME of a view: ignored, as below
			}
			if err := applyOp(op, set, allowed); err != nil {
				return err
			}
		}
		changed := false
		now := s.Now().UnixMilli()
		for _, r := range set.all {
			switch {
			case r.deleted && r.id != "":
				if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND source = 'manual'`, r.id); err != nil {
					return err
				}
				res.Changes = append(res.Changes, "-"+describe(r, z))
				changed = true
			case r.deleted:
			case r.id == "":
				if _, err := tx.ExecContext(ctx, `INSERT INTO records(id, zone_id, name, type, ttl, data, source, created_at, updated_at)
					VALUES (?, ?, ?, ?, ?, ?, 'manual', ?, ?)`, ids.New(), zoneID, r.name, r.typ, ttlArg(r.ttl), r.key, now, now); err != nil {
					return err
				}
				res.Changes = append(res.Changes, "+"+describe(r, z))
				changed = true
			case r.ttlSet:
				if _, err := tx.ExecContext(ctx, `UPDATE records SET ttl = ?, updated_at = ? WHERE id = ?`, ttlArg(r.ttl), now, r.id); err != nil {
					return err
				}
				res.Changes = append(res.Changes, "~"+describe(r, z))
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return s.touchZone(ctx, tx, zoneID)
	})
	var rf refusal
	if errors.As(err, &rf) {
		return &UpdateResult{Rcode: rf.rcode, Reason: rf.reason}, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

func describe(r *upRec, z *Zone) string {
	ttl := z.TTL
	if r.ttl != nil {
		ttl = *r.ttl
	}
	if rr, err := ToRR(r.name, z.Name, r.typ, ttl, r.data); err == nil {
		return strings.TrimSpace(rr.String())
	}
	return r.name + " " + r.typ
}

// upSet holds the records of the zone during an update, by name too: an
// update may touch many names of a large zone.
type upSet struct {
	all    []*upRec
	byName map[string][]*upRec
	live   int // not deleted
	tree   dnameTree
	views  map[string]bool // names that have a record in some view: true for a CNAME
}

func (u *upSet) add(r *upRec) {
	u.all = append(u.all, r)
	u.byName[r.name] = append(u.byName[r.name], r)
	u.live++
	if r.source == "manual" {
		u.tree.change(r.name, r.typ, 1)
	}
}

// manual calls each with the name of every manual record left, those of the
// views included.
func (u *upSet) manual(each func(string)) {
	for n := range u.views {
		each(n)
	}
	for _, r := range u.all {
		if !r.deleted && r.source == "manual" {
			each(r.name)
		}
	}
}

func loadUpRecs(ctx context.Context, tx *sql.Tx, zoneID string) (*upSet, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, type, ttl, data, source FROM records WHERE zone_id = ? AND view_id = ''`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &upSet{byName: map[string][]*upRec{}}
	for rows.Next() {
		r := &upRec{}
		var ttl sql.NullInt64
		if err := rows.Scan(&r.id, &r.name, &r.typ, &ttl, &r.key, &r.source); err != nil {
			return nil, err
		}
		if ttl.Valid {
			v := uint32(ttl.Int64)
			r.ttl = &v
		}
		if err := json.Unmarshal([]byte(r.key), &r.data); err != nil {
			return nil, err
		}
		// Re-encode: the comparison key must not depend on how the row
		// was written (an older version, a restore), nor hold what the wire
		// does not: an IPv6 address stored with an interface.
		if r.typ == "AAAA" {
			r.data.IP, _, _ = strings.Cut(r.data.IP, "%")
		}
		b, _ := json.Marshal(r.data)
		r.key = string(b)
		out.add(r)
	}
	return out, rows.Err()
}

// viewNames returns the names that have a record in some view, and whether one
// of them is a CNAME.
func viewNames(ctx context.Context, tx *sql.Tx, zoneID string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, MAX(type = 'CNAME') FROM records WHERE zone_id = ? AND view_id != '' GROUP BY name`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		var cname bool
		if err := rows.Scan(&n, &cname); err != nil {
			return nil, err
		}
		out[n] = cname
	}
	return out, rows.Err()
}

// relName returns the stored form of an owner name of the zone.
func relName(owner, apex string, z *Zone) (string, bool) {
	owner = strings.ToLower(owner)
	if !dns.IsSubDomain(apex, owner) {
		return "", false
	}
	rel, err := RelativeName(owner, z.Name)
	return rel, err == nil
}

// readRR converts a record of the message into the stored form.
func readRR(rr dns.RR, z *Zone) (RecordInput, RecordData, string, bool) {
	in, ok := fromRR(rr, z)
	if !ok {
		return in, RecordData{}, "", false
	}
	_, data, errs := normalize(in, z.Name)
	// The name was read by the caller. The rest is about the names a type may
	// have: a record stored before the rule can still be named and deleted.
	delete(errs, "name")
	if len(errs) > 0 {
		return in, RecordData{}, "", false
	}
	b, _ := json.Marshal(data)
	return in, data, string(b), true
}

// live returns the records of a name and type ("" = every type), without those
// of the DHCP that a manual one replaces: the zone does not have them (see
// hideDHCP). Also for the rest of the message once the manual one is deleted:
// the sender could not know them.
func live(set *upSet, name, typ string) []*upRec {
	manual := map[string]bool{}
	for _, r := range set.byName[name] {
		if r.source == "manual" {
			manual[r.typ] = true
		}
	}
	var out []*upRec
	for _, r := range set.byName[name] {
		if r.source != "manual" && (manual[r.typ] || manual["CNAME"] || r.typ == "AAAA" && manual["A"]) {
			continue
		}
		if !r.deleted && (typ == "" || r.typ == typ) {
			out = append(out, r)
		}
	}
	return out
}

// checkPrereq checks the prerequisite section (RFC 2136 §3.2).
func checkPrereq(prereq []dns.RR, recs *upSet, apex string, z *Zone) error {
	type rrset struct{ name, typ string }
	want := map[rrset][]string{}
	var order []rrset
	for _, rr := range prereq {
		h := rr.Header()
		if h.Ttl != 0 {
			return refusal{dns.RcodeFormatError, "prérequis avec un TTL non nul"}
		}
		rel, ok := relName(h.Name, apex, z)
		if !ok {
			if !dns.IsSubDomain(apex, strings.ToLower(h.Name)) {
				return refusal{dns.RcodeNotZone, "prérequis hors de la zone : " + h.Name}
			}
			rel = "\x00" // a name Leazone cannot hold: never in use
		}
		// Never empty, unlike TypeToString: "" would mean every type (live).
		typ := dns.Type(h.Rrtype).String()
		// The apex always has a SOA and NS (see DefaultNS), maybe not in the
		// records table.
		always := rel == "@" && (h.Rrtype == dns.TypeSOA || h.Rrtype == dns.TypeNS || h.Rrtype == dns.TypeANY)
		switch h.Class {
		case dns.ClassANY:
			if h.Rdlength != 0 {
				return refusal{dns.RcodeFormatError, "prérequis ANY avec des données"}
			}
			if h.Rrtype == dns.TypeANY {
				if !always && len(live(recs, rel, "")) == 0 {
					return refusal{dns.RcodeNameError, "le nom " + h.Name + " n'existe pas"}
				}
			} else if !always && len(live(recs, rel, typ)) == 0 {
				return refusal{dns.RcodeNXRrset, "aucun enregistrement " + typ + " pour " + h.Name}
			}
		case dns.ClassNONE:
			if h.Rdlength != 0 {
				return refusal{dns.RcodeFormatError, "prérequis NONE avec des données"}
			}
			if h.Rrtype == dns.TypeANY {
				if always || len(live(recs, rel, "")) > 0 {
					return refusal{dns.RcodeYXDomain, "le nom " + h.Name + " existe"}
				}
			} else if always || len(live(recs, rel, typ)) > 0 {
				return refusal{dns.RcodeYXRrset, "des enregistrements " + typ + " existent pour " + h.Name}
			}
		case dns.ClassINET:
			if metaType(h.Rrtype) {
				return refusal{dns.RcodeFormatError, "type " + typ + " interdit dans un prérequis"}
			}
			if rel == "@" && h.Rrtype == dns.TypeSOA {
				if !dns.IsDuplicate(rr, SOARecord(z)) {
					return refusal{dns.RcodeNXRrset, "le SOA de " + z.Name + " est différent"}
				}
				continue
			}
			k := rrset{rel, typ}
			if _, seen := want[k]; !seen {
				order = append(order, k)
			}
			_, _, key, ok := readRR(rr, z)
			if !ok {
				key = "\x00" + rr.String() // cannot be one of the zone's records
			}
			want[k] = append(want[k], key)
		default:
			return refusal{dns.RcodeFormatError, "classe de prérequis inconnue"}
		}
	}
	// Value-dependent prerequisites: the RRset must be exactly the one given.
	for _, k := range order {
		var have []string
		for _, r := range live(recs, k.name, k.typ) {
			have = append(have, r.key)
		}
		if k.name == "@" && k.typ == "NS" && len(have) == 0 {
			if _, _, key, ok := readRR(DefaultNS(z), z); ok {
				have = append(have, key)
			}
		}
		w := slices.Clone(want[k])
		slices.Sort(w)
		w = slices.Compact(w)
		slices.Sort(have)
		have = slices.Compact(have)
		if !slices.Equal(w, have) {
			return refusal{dns.RcodeNXRrset, "l'ensemble " + k.typ + " de " + FQDN(k.name, z.Name) + " est différent"}
		}
	}
	return nil
}

// prescan checks the update section (RFC 2136 §3.4.1) and the rights of
// the sender before anything changes.
func prescan(update []dns.RR, apex string, z *Zone, allowed UpdateAllowed) ([]upOp, error) {
	ops := make([]upOp, 0, len(update))
	for _, rr := range update {
		h := rr.Header()
		if !dns.IsSubDomain(apex, strings.ToLower(h.Name)) {
			return nil, refusal{dns.RcodeNotZone, "nom hors de la zone : " + h.Name}
		}
		rel, ok := relName(h.Name, apex, z)
		if !ok {
			return nil, refusal{dns.RcodeRefused, "nom non accepté par Leazone : " + h.Name}
		}
		typ := dns.Type(h.Rrtype).String() // "TYPE65400" when unknown: matches no record
		op := upOp{rr: rr, name: rel, typ: typ}
		switch h.Class {
		case dns.ClassINET:
			if metaType(h.Rrtype) {
				return nil, refusal{dns.RcodeFormatError, "type " + typ + " interdit dans un ajout"}
			}
			op.kind = opAdd
			if h.Rrtype == dns.TypeSOA {
				break // the serial and SOA fields are managed by Leazone: ignored
			}
			if !slices.Contains(RecordTypes, typ) {
				return nil, refusal{dns.RcodeRefused, "type " + typ + " non géré par Leazone"}
			}
			in, ok := fromRR(rr, z)
			if !ok {
				return nil, refusal{dns.RcodeRefused, "type " + typ + " non géré par Leazone"}
			}
			_, data, errs := normalize(in, z.Name)
			if len(errs) > 0 {
				return nil, refusal{dns.RcodeFormatError, "enregistrement invalide (" + humanErr(errs) + ") : " + rr.String()}
			}
			b, _ := json.Marshal(data)
			op.in, op.data, op.key, op.ok = in, data, string(b), true
		case dns.ClassANY:
			if h.Ttl != 0 || h.Rdlength != 0 || (h.Rrtype != dns.TypeANY && metaType(h.Rrtype)) {
				return nil, refusal{dns.RcodeFormatError, "suppression mal formée : " + rr.String()}
			}
			op.kind = opDelSet
			if h.Rrtype == dns.TypeANY {
				op.kind = opDelName
			}
		case dns.ClassNONE:
			if h.Ttl != 0 || metaType(h.Rrtype) {
				return nil, refusal{dns.RcodeFormatError, "suppression mal formée : " + rr.String()}
			}
			op.kind = opDelRR
			_, op.data, op.key, op.ok = readRR(rr, z)
		default:
			return nil, refusal{dns.RcodeFormatError, "classe inconnue dans la section de mise à jour"}
		}
		if op.kind != opDelName && h.Rrtype != dns.TypeSOA && !allowed(rel, typ) {
			return nil, refusal{dns.RcodeRefused, "clé non autorisée pour " + typ + " " + h.Name}
		}
		ops = append(ops, op)
	}
	return ops, nil
}

// applyOp applies one change (RFC 2136 §3.4.2) to the records in memory.
func applyOp(op upOp, set *upSet, allowed UpdateAllowed) error {
	// The NS records of the apex name the servers of the whole zone, also for
	// the names the sender may not change: like the SOA, never changed here.
	apexNS := op.name == "@" && op.typ == "NS"
	del := func(r *upRec) error {
		if r.source != "manual" {
			return refusal{dns.RcodeRefused, "enregistrement géré par le DHCP : " + r.name + " " + r.typ}
		}
		r.deleted = true
		set.live--
		set.tree.change(r.name, r.typ, -1)
		return nil
	}
	switch op.kind {
	case opAdd:
		if op.typ == "SOA" {
			return nil
		}
		here := live(set, op.name, "")
		for _, r := range here {
			// CNAME rules: an add that conflicts with a CNAME is ignored,
			// a CNAME replaces the CNAME of the name. The records of the DHCP
			// do not count: a manual one goes before them (see hideDHCP).
			if r.source == "manual" && (op.typ == "CNAME" && r.typ != "CNAME" || op.typ != "CNAME" && r.typ == "CNAME") {
				return nil
			}
		}
		for _, r := range here {
			if r.typ != op.typ || r.source != "manual" {
				continue
			}
			if r.key == op.key {
				// Same record: the TTL is updated.
				if !apexNS && !sameTTL(r.ttl, op.in.TTL) {
					r.ttl, r.ttlSet = op.in.TTL, true
				}
				return nil
			}
			if op.typ == "CNAME" || op.typ == "DNAME" { // one only for a name
				if err := del(r); err != nil {
					return err
				}
			}
		}
		if apexNS {
			return refusal{dns.RcodeRefused, "les NS de la zone ne se changent que dans Leazone"}
		}
		if op.name != "@" && (op.typ == "DNAME" && len(live(set, op.name, "NS")) > 0 || op.typ == "NS" && len(live(set, op.name, "DNAME")) > 0) {
			return refusal{dns.RcodeRefused, "un DNAME ne peut pas coexister avec un NS du même nom : " + op.name}
		}
		if err := set.tree.check(op.name, op.typ, set.manual); err != nil {
			return refusal{dns.RcodeRefused, op.name + " : " + err.Error()}
		}
		if set.live >= MaxZoneRecords {
			return refusal{dns.RcodeRefused, errZoneFull.Msg}
		}
		if len(here) >= MaxNameRecords {
			return refusal{dns.RcodeRefused, errNameFull.Msg}
		}
		set.add(&upRec{name: op.name, typ: op.typ, ttl: op.in.TTL, data: op.data, key: op.key, source: "manual"})
	case opDelName:
		for _, r := range live(set, op.name, "") {
			if r.name == "@" && r.typ == "NS" {
				continue // the apex keeps its NS records (and its SOA)
			}
			if !allowed(r.name, r.typ) {
				return refusal{dns.RcodeRefused, "clé non autorisée pour " + r.typ + " " + r.name}
			}
			if err := del(r); err != nil {
				return err
			}
		}
	case opDelSet:
		if apexNS || op.name == "@" && op.typ == "SOA" {
			return nil
		}
		for _, r := range live(set, op.name, op.typ) {
			if err := del(r); err != nil {
				return err
			}
		}
	case opDelRR:
		if !op.ok || apexNS || op.typ == "SOA" {
			return nil // not one of the zone's records, or one that stays
		}
		for _, r := range live(set, op.name, op.typ) {
			if r.key != op.key {
				continue
			}
			if err := del(r); err != nil {
				return err
			}
		}
	}
	return nil
}

func sameTTL(a, b *uint32) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
