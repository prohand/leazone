package history

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Entry is one user action, as listed.
type Entry struct {
	ID     string    `json:"id"`
	TS     time.Time `json:"ts"`
	NodeID string    `json:"nodeId"`
	Actor  string    `json:"actor"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Tables []string  `json:"tables"`
	Rows   int       `json:"rows"`
	// Undoable: nothing rules the undo out beforehand. Reason tells what
	// does: undone, restore, before-restore, size, lost, empty.
	Undoable bool   `json:"undoable"`
	Reason   string `json:"reason,omitempty"`
	// UndoneBy is the entry that undid this one.
	UndoneBy *Ref `json:"undoneBy,omitempty"`
	// Undid describes what an undo undid.
	Undid *Undid `json:"undid,omitempty"`

	epoch, pos uint64
	blocked    string
	undoes     *undone
}

// Ref names another entry.
type Ref struct {
	ID    string    `json:"id"`
	TS    time.Time `json:"ts"`
	Actor string    `json:"actor"`
}

// Undid is what an undo undid: one action, or (revert) every action after one.
type Undid struct {
	Action string `json:"action"`
	Target string `json:"target"`
	Count  int    `json:"count"`
	Revert bool   `json:"revert"`
}

// Change is one row of an entry, to be read.
type Change struct {
	Table  string  `json:"table"`
	Label  string  `json:"label"`
	Op     string  `json:"op"` // create, update, delete
	Fields []Field `json:"fields"`
}

// Field is a value before and after.
type Field struct {
	Name   string `json:"name"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// maxShown bounds the rows returned for one entry or preview.
const maxShown = 200

// Kinds groups the tables for the filter of the list.
var Kinds = map[string][]string{
	"dns":        {"zones", "secondary_zones", "dns_views", "records", "forwarders"},
	"dhcp":       {"dhcp_scopes", "dhcp_reservations", "dhcp6_scopes", "dhcp6_reservations", "devices", "vlans"},
	"blocking":   {"block_lists", "block_rules", "block_policies"},
	"interfaces": {"interface_settings"},
	"settings":   {"settings"},
}

// Query filters the list.
type Query struct {
	Limit  int
	Cursor string
	Q      string
	Kind   string // see Kinds, "" = all
}

// ErrBadCursor is returned for a cursor this package did not make.
var ErrBadCursor = errors.New("curseur invalide")

const entryCols = `id, epoch, pos, ts, node_id, actor, ip, action, target, tables, rows, blocked, undoes`

func scanEntry(row interface{ Scan(...any) error }, more ...any) (*Entry, error) {
	var e Entry
	var ts int64
	var tables, undoes string
	err := row.Scan(append([]any{&e.ID, &e.epoch, &e.pos, &ts, &e.NodeID, &e.Actor, &e.IP, &e.Action, &e.Target, &tables, &e.Rows,
		&e.blocked, &undoes}, more...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.TS = time.UnixMilli(ts)
	e.Tables = []string{}
	if t := strings.Trim(tables, ","); t != "" {
		e.Tables = strings.Split(t, ",")
	}
	if undoes != "" {
		e.undoes = &undone{}
		if err := json.Unmarshal([]byte(undoes), e.undoes); err != nil {
			return nil, err
		}
		e.Undid = &Undid{Action: e.undoes.Action, Target: e.undoes.Target, Count: len(e.undoes.IDs), Revert: e.undoes.Revert}
	}
	return &e, nil
}

func entries(ctx context.Context, q querier, where string, args ...any) ([]*Entry, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+entryCols+` FROM history `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Entry{}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (e *Entry) after(o *Entry) bool {
	if e.epoch != o.epoch {
		return e.epoch > o.epoch
	}
	if e.pos != o.pos {
		return e.pos > o.pos
	}
	return e.ID > o.ID
}

// status is what the whole history says about each entry.
type status struct {
	lineage  repl.Lineage
	barrier  *Entry
	undoneBy map[string]*Entry
}

func (s *Store) status(ctx context.Context, q querier) (*status, error) {
	st := &status{undoneBy: map[string]*Entry{}}
	var err error
	if st.lineage, err = s.Repl.Lineage(ctx, q); err != nil {
		return nil, err
	}
	marks, err := entries(ctx, q, `WHERE undoes <> '' OR blocked = 'restore' ORDER BY epoch, pos, id`)
	if err != nil {
		return nil, err
	}
	undos := map[string]*Entry{}
	// An undo that is undone gives back the entries it had undone.
	var set func(u *Entry, on bool)
	set = func(u *Entry, on bool) {
		ids := slices.Clone(u.undoes.IDs) // newest first
		if !on {
			slices.Reverse(ids)
		}
		for _, id := range ids {
			switch cur := st.undoneBy[id]; {
			case on && cur == nil:
				st.undoneBy[id] = u
			case !on && cur == u:
				delete(st.undoneBy, id)
			default:
				continue
			}
			if v := undos[id]; v != nil {
				set(v, !on)
			}
		}
	}
	for _, e := range marks {
		if !st.lineage.Has(e.epoch, e.pos, e.NodeID) {
			continue
		}
		if e.blocked == blockedRestore {
			st.barrier = e
			continue
		}
		undos[e.ID] = e
		set(e, true)
	}
	return st, nil
}

// fill completes an entry with what the history says about it.
func (st *status) fill(e *Entry) {
	switch u := st.undoneBy[e.ID]; {
	case e.blocked == blockedRestore:
		e.Reason = "restore"
	case !st.lineage.Has(e.epoch, e.pos, e.NodeID):
		e.Reason = "lost"
	case u != nil:
		e.Reason = "undone"
		e.UndoneBy = &Ref{ID: u.ID, TS: u.TS, Actor: u.Actor}
	case st.barrier != nil && !e.after(st.barrier):
		e.Reason = "before-restore"
	case e.blocked == blockedSize:
		e.Reason = "size"
	case e.Rows == 0:
		e.Reason = "empty"
	default:
		e.Undoable = true
	}
}

// List returns the entries, newest first, and the cursor of the next page.
func (s *Store) List(ctx context.Context, f Query) ([]*Entry, string, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	var where []string
	var args []any
	if f.Cursor != "" {
		p := strings.SplitN(f.Cursor, ".", 3)
		if len(p) != 3 {
			return nil, "", ErrBadCursor
		}
		epoch, err1 := strconv.ParseInt(p[0], 10, 64)
		pos, err2 := strconv.ParseInt(p[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, "", ErrBadCursor
		}
		where = append(where, `(epoch, pos, id) < (?, ?, ?)`)
		args = append(args, epoch, pos, p[2])
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
		where = append(where, `(actor LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\' OR target LIKE ? ESCAPE '\' OR ip LIKE ? ESCAPE '\' OR changes LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like)
	}
	if ts, ok := Kinds[f.Kind]; ok {
		var or []string
		for _, t := range ts {
			or = append(or, `tables LIKE ?`)
			args = append(args, "%,"+t+",%")
		}
		where = append(where, "("+strings.Join(or, " OR ")+")")
	}
	cond := ""
	if len(where) > 0 {
		cond = "WHERE " + strings.Join(where, " AND ")
	}
	list, err := entries(ctx, s.DB, cond+` ORDER BY epoch DESC, pos DESC, id DESC LIMIT ?`, append(args, f.Limit+1)...)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(list) > f.Limit {
		list = list[:f.Limit]
		e := list[len(list)-1]
		next = fmt.Sprintf("%d.%d.%s", e.epoch, e.pos, e.ID)
	}
	st, err := s.status(ctx, s.DB)
	if err != nil {
		return nil, "", err
	}
	for _, e := range list {
		st.fill(e)
	}
	return list, next, nil
}

// Get returns one entry and its changes (the first 200).
func (s *Store) Get(ctx context.Context, id string) (*Entry, []Change, error) {
	e, list, err := load(ctx, s.DB, id)
	if err != nil {
		return nil, nil, err
	}
	st, err := s.status(ctx, s.DB)
	if err != nil {
		return nil, nil, err
	}
	st.fill(e)
	return e, view(&namer{ctx: ctx, q: s.DB}, list), nil
}

// load reads one entry and its rows.
func load(ctx context.Context, q querier, id string) (*Entry, []*change, error) {
	var raw string
	e, err := scanEntry(q.QueryRowContext(ctx, `SELECT `+entryCols+`, changes FROM history WHERE id = ?`, id), &raw)
	if err != nil {
		return nil, nil, err
	}
	var list []*change
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, nil, err
	}
	for _, c := range list {
		if err := c.decode(); err != nil {
			return nil, nil, err
		}
	}
	return e, list, nil
}

// view makes changes readable: only the fields that differ, JSON columns
// opened one level.
func view(names *namer, list []*change) []Change {
	out := []Change{}
	for _, c := range list[:min(len(list), maxShown)] {
		v := Change{Table: c.Table, Label: c.Label, Op: "update", Fields: []Field{}}
		switch {
		case c.old == nil:
			v.Op = "create"
		case c.new == nil:
			v.Op = "delete"
		}
		before, after := names.fields(c.Table, c.old), names.fields(c.Table, c.new)
		keys := map[string]bool{}
		for k := range before {
			keys[k] = true
		}
		for k := range after {
			keys[k] = true
		}
		for k := range keys {
			b, a := before[k], after[k]
			if reflect.DeepEqual(b, a) || (v.Op != "update" && empty(b) && empty(a)) {
				continue
			}
			v.Fields = append(v.Fields, Field{Name: k, Before: b, After: a})
		}
		sort.Slice(v.Fields, func(i, j int) bool { return v.Fields[i].Name < v.Fields[j].Name })
		out = append(out, v)
	}
	return out
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	}
	return false
}

// hidden columns say nothing to a reader (serial: always moves forward).
var hidden = []string{"id", "key", "created_at", "updated_at", "serial", "auto", "source", "dhcp_owner", "zone_id",
	"dnssec_algorithm", "nsec_mode", "transfer"}

// openedColumns hold a JSON object shown field by field.
var openedColumns = map[string]string{"records": "data", "settings": "value"}

func (n *namer) fields(tbl string, row repl.Row) map[string]any {
	out := map[string]any{}
	for c, v := range row {
		if slices.Contains(hidden, c) {
			continue
		}
		s, isText := v.(string)
		if c == "scope_id" {
			out[c] = cmp.Or(n.scope(s), n.scope6(s))
			continue
		}
		if c == "view_id" {
			if s != "" {
				s = cmp.Or(n.view(s), s)
			}
			out[c] = s
			continue
		}
		if c == "tsig_key_id" {
			if s != "" {
				s = cmp.Or(n.tsigKey(s), s)
			}
			out[c] = s
			continue
		}
		if !isText || (!strings.HasPrefix(s, "[") && !strings.HasPrefix(s, "{")) {
			out[c] = v
			continue
		}
		var j any
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&j) != nil {
			out[c] = v
			continue
		}
		if m, ok := j.(map[string]any); ok && openedColumns[tbl] == c {
			for k, x := range m {
				out[k] = x
			}
			continue
		}
		out[c] = j
	}
	return out
}

// namer finds the names of rows: a record is only readable with its zone.
type namer struct {
	ctx     context.Context
	q       querier
	zones   map[string]string
	scopes  map[string]string
	scopes6 map[string]string
	views   map[string]string
	keys    map[string]string
}

func (n *namer) learn(list []*change) {
	n.zones, n.scopes, n.views = map[string]string{}, map[string]string{}, map[string]string{}
	for _, c := range list {
		for _, r := range []repl.Row{c.old, c.new} {
			switch {
			case r == nil:
			case c.Table == "zones":
				n.zones[c.Key] = str(r["name"])
			case c.Table == "dhcp_scopes" || c.Table == "dhcp6_scopes":
				n.scopes[c.Key] = str(r["name"])
			case c.Table == "dns_views":
				n.views[c.Key] = str(r["name"])
			}
		}
	}
}

func (n *namer) lookup(m *map[string]string, table, id string) string {
	if v, ok := (*m)[id]; ok {
		return v
	}
	if *m == nil {
		*m = map[string]string{}
	}
	var name string
	_ = n.q.QueryRowContext(n.ctx, `SELECT name FROM `+table+` WHERE id = ?`, id).Scan(&name) // "" when it is gone
	(*m)[id] = name
	return name
}

func (n *namer) zone(id string) string  { return n.lookup(&n.zones, "zones", id) }
func (n *namer) scope(id string) string { return n.lookup(&n.scopes, "dhcp_scopes", id) }
func (n *namer) scope6(id string) string {
	return n.lookup(&n.scopes6, "dhcp6_scopes", id)
}
func (n *namer) view(id string) string    { return n.lookup(&n.views, "dns_views", id) }
func (n *namer) tsigKey(id string) string { return n.lookup(&n.keys, "tsig_keys", id) }

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// label names a row for the reader.
func (n *namer) label(c *change) (string, error) {
	r := c.new
	if r == nil {
		r = c.old
	}
	get := func(k string) string { return str(r[k]) }
	name := func(main, extra string) string {
		if extra == "" {
			return main
		}
		return main + " (" + extra + ")"
	}
	switch c.Table {
	case "records":
		fqdn := get("name")
		if z := n.zone(get("zone_id")); z != "" {
			fqdn = strings.TrimSuffix(dnsconf.FQDN(fqdn, z), ".")
		}
		return name(fqdn+" "+get("type"), n.view(get("view_id"))), nil
	case "forwarders":
		addr := get("protocol") + "://" + get("address")
		if get("doh_url") != "" {
			addr = get("doh_url")
		}
		return name(addr, get("domain")), nil
	case "vlans":
		return name(get("vlan_id"), get("name")), nil
	case "dhcp_reservations", "dhcp6_reservations":
		return name(get("ip"), cmp.Or(get("hostname"), get("mac"), get("duid"))), nil
	case "devices":
		return name(c.Key, get("name")), nil
	case "block_rules":
		return get("domain"), nil
	case "block_policies":
		return get("target_kind") + ":" + get("target"), nil
	case "zones", "secondary_zones", "dns_views", "dhcp_scopes", "dhcp6_scopes", "block_lists":
		return get("name"), nil
	}
	return c.Key, nil // interface name, settings key
}

// target replaces the identifier that some audit entries have for target by
// a name.
func (n *namer) target(target string, list []*change) string {
	for _, c := range list {
		if c.Key == target {
			return c.Label
		}
	}
	if len(target) == 26 {
		if z := n.zone(target); z != "" {
			return z
		}
	}
	return strings.TrimSuffix(target, ".") // the audit log has the DNS form of the names
}
