package history

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/prohand/leazone/internal/blocking"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

// Request asks for an undo.
type Request struct {
	ID string
	// Revert undoes every entry after ID, newest first, instead of ID.
	Revert bool
	// DryRun checks everything and changes nothing.
	DryRun bool
	// Last is the newest entry when the preview of a revert was made: an
	// entry added since would be undone unseen ("" = not checked).
	Last string
	// Elevated: the caller confirmed its identity. Needed for what asks for
	// it by hand (see Result.StepUp).
	Elevated bool
}

// Result is what an undo changed, or would change (dry run).
type Result struct {
	ID       string   `json:"id,omitempty"` // entry of the undo
	Count    int      `json:"count"`        // entries undone
	Rows     int      `json:"rows"`         // rows changed
	Changes  []Change `json:"changes"`      // the first 200
	Warnings []string `json:"warnings"`
	// StepUp: the change asks for a confirmation of identity.
	StepUp bool `json:"stepUp"`
	// Last is the newest entry (see Request.Last).
	Last   string `json:"last"`
	Action string `json:"action"`
	Target string `json:"target"`

	// Rows changed by table: keys, true when the row exists afterwards.
	Tables map[string]map[string]bool `json:"-"`
}

// ErrStepUp is returned when the undo needs Request.Elevated.
var ErrStepUp = errors.New("confirmation d'identité requise")

func conflict(format string, args ...any) error {
	return dnsconf.ErrConflict{Msg: fmt.Sprintf(format, args...)}
}

// why tells in French why an entry cannot be undone.
func (e *Entry) why() string {
	switch e.Reason {
	case "undone":
		return "elle est déjà annulée"
	case "restore":
		return "c'est une restauration de sauvegarde"
	case "before-restore":
		return "une sauvegarde a été restaurée depuis"
	case "size":
		return fmt.Sprintf("son détail n'a pas été gardé (elle est trop volumineuse, %d lignes, ou l'historique est plein)", e.Rows)
	case "lost":
		return "elle ne fait plus partie de la configuration (perdue lors d'un changement de primaire)"
	}
	return "elle n'a rien changé"
}

func (e *Entry) name() string {
	if e.Target == "" {
		return "« " + e.Action + " »"
	}
	return "« " + e.Action + " » (" + e.Target + ")"
}

// Undo undoes one entry, or every entry after one, in one transaction: all
// or nothing. The rows must still be as the entry left them.
func (s *Store) Undo(ctx context.Context, req Request) (*Result, error) {
	ctx = context.WithoutCancel(ctx)
	key := store.OpFrom(ctx)
	if key == "" {
		return nil, errors.New("history: undo outside of an action")
	}
	var res *Result
	err := s.Repl.Undo(ctx, !req.DryRun, func(tx *repl.UndoTx) error {
		var err error
		res, err = s.undo(ctx, tx, key, req)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !req.DryRun {
		res.ID = opOf(key).ID
	}
	return res, nil
}

func (s *Store) undo(ctx context.Context, tx *repl.UndoTx, key string, req Request) (*Result, error) {
	target, _, err := load(ctx, tx, req.ID)
	if err != nil {
		return nil, err
	}
	st, err := s.status(ctx, tx)
	if err != nil {
		return nil, err
	}
	st.fill(target)
	newest, err := entries(ctx, tx, `ORDER BY epoch DESC, pos DESC, id DESC LIMIT 1`)
	if err != nil {
		return nil, err
	}
	todo := []*Entry{target}
	un := &undone{Action: target.Action, Target: target.Target, Revert: req.Revert}
	action := ActionUndo
	if req.Revert {
		if req.Last != "" && req.Last != newest[0].ID {
			return nil, conflict("Une autre modification a été faite depuis l'aperçu : vérifiez-le de nouveau.")
		}
		action = ActionRevert
		if todo, err = s.after(ctx, tx, st, target); err != nil {
			return nil, err
		}
	} else if !target.Undoable {
		return nil, conflict("Impossible d'annuler cette modification : %s.", target.why())
	}
	w := &undoing{ctx: ctx, tx: tx, s: s, now: s.Now().UnixMilli(), rows: map[string]*change{}, zones: map[string]bool{},
		domains: map[string]bool{}, warnings: []string{}, gone: map[string]repl.Row{}, serials: map[string]uint32{}}
	total := 0
	for _, e := range todo {
		if total += e.Rows; total > maxRevertRows {
			return nil, conflict("Trop de lignes à remettre en place d'un coup (%d maximum) : restaurez plutôt une sauvegarde.", maxRevertRows)
		}
		_, list, err := load(ctx, tx, e.ID)
		if err != nil {
			return nil, err
		}
		if err := w.step(e, list); err != nil {
			return nil, err
		}
		un.IDs = append(un.IDs, e.ID)
	}
	if err := w.finish(); err != nil {
		return nil, err
	}
	res, err := w.result()
	if err != nil {
		return nil, err
	}
	res.Count, res.Last, res.Action, res.Target = len(todo), newest[0].ID, target.Action, target.Target
	if req.DryRun {
		return res, nil
	}
	if res.StepUp && !req.Elevated {
		return nil, ErrStepUp
	}
	_, err = s.save(ctx, tx.Tx, key, action, target.Target, un)
	return res, err
}

// after lists the entries to undo to return to target, newest first.
func (s *Store) after(ctx context.Context, tx *repl.UndoTx, st *status, target *Entry) ([]*Entry, error) {
	if target.Reason == "lost" {
		return nil, conflict("Impossible de revenir à cette modification : %s.", target.why())
	}
	all, err := entries(ctx, tx, `WHERE (epoch, pos, id) > (?, ?, ?) ORDER BY epoch DESC, pos DESC, id DESC`, target.epoch, target.pos, target.ID)
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, e := range all {
		st.fill(e)
		// An entry undone since is undone too: its undo comes first.
		switch {
		case e.Reason == "lost" || e.Reason == "empty":
			continue
		case e.blocked != "":
			return nil, conflict("Impossible de revenir à cet état : la modification %s faite depuis ne peut pas être annulée, %s.", e.name(),
				(&Entry{Reason: e.blocked, Rows: e.Rows}).why())
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, conflict("Rien à annuler : aucune modification n'a été faite depuis.")
	}
	return out, nil
}

// undoing is an undo in progress.
type undoing struct {
	ctx context.Context
	tx  *repl.UndoTx
	s   *Store
	now int64

	rows    map[string]*change // net change of each row: old = now, new = wanted
	order   []*change
	zones   map[string]bool // zones whose content changes
	domains map[string]bool // forwarders to renumber
	// Zones deleted on the way, by id and by name: one of them created again
	// by an older entry keeps its state (serial, DNSSEC).
	gone     map[string]repl.Row
	serials  map[string]uint32
	warnings []string
}

// step puts back the rows of one entry.
func (w *undoing) step(e *Entry, list []*change) error {
	ctx, tx := w.ctx, w.tx
	mine := map[string]bool{}
	cur := make([]repl.Row, len(list))
	var changed []string
	for i, c := range list {
		mine[c.id()] = true
		var err error
		if cur[i], err = tx.Current(ctx, c.Table, c.Key); err != nil {
			return err
		}
		if repl.SameRow(c.Table, cur[i], c.new, false) {
			continue
		}
		what := "modifié"
		if cur[i] == nil {
			what = "supprimé"
		} else if c.new == nil {
			what = "créé de nouveau"
		}
		who, err := w.author(e, c)
		if err != nil {
			return err
		}
		changed = append(changed, c.Label+" ("+what+" depuis"+who+")")
	}
	for _, c := range list {
		if c.old == nil {
			continue
		}
		other, err := tx.Holder(ctx, c.Table, c.Key, c.old, func(pk string) bool { return mine[c.Table+"\x00"+pk] })
		if err != nil {
			return err
		}
		if other != "" {
			o := &change{Table: c.Table, Key: other}
			if o.new, err = tx.Current(ctx, c.Table, other); err != nil {
				return err
			}
			label, _ := (&namer{ctx: ctx, q: tx}).label(o)
			changed = append(changed, c.Label+" (valeur utilisée depuis par "+label+")")
		}
	}
	if len(changed) > 0 {
		more := ""
		if n := len(changed) - 5; n > 0 {
			changed, more = changed[:5], fmt.Sprintf(" et %d autres", n)
		}
		return conflict("Impossible d'annuler la modification %s, la configuration a changé depuis : %s%s.", e.name(), strings.Join(changed, ", "), more)
	}

	idx := make([]int, len(list))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return tx.Order(list[idx[a]].Table) < tx.Order(list[idx[b]].Table) })
	for _, i := range slices.Backward(idx) { // children first
		if c := list[i]; c.old == nil {
			if c.Table == "zones" {
				w.gone[c.Key] = cur[i]
				name := str(cur[i]["name"])
				w.serials[name] = max(w.serials[name], serialOf(cur[i]))
			}
			if err := tx.Delete(ctx, c.Table, c.Key); err != nil {
				return err
			}
		}
	}
	tx.StartPut()
	for _, i := range idx { // parents first
		c := list[i]
		if c.old != nil {
			extra := repl.Row{"updated_at": w.now}
			if c.Table == "zones" && cur[i] == nil {
				if err := w.newZone(c, extra); err != nil {
					return err
				}
			}
			if err := tx.Put(ctx, c.Table, c.Key, c.old, cur[i] != nil, extra); err != nil {
				return fmt.Errorf("%s: %w", c.Label, err)
			}
		}
		w.note(c, cur[i])
	}
	return nil
}

func serialOf(zone repl.Row) uint32 {
	var n uint32
	_, _ = fmt.Sscan(str(zone["serial"]), &n)
	return n
}

// newZone prepares a zone created again: its serial goes on from the last
// one, and it is not signed when its keys are gone.
func (w *undoing) newZone(c *change, extra repl.Row) error {
	extra["transfer"] = ""
	extra["serial"] = int64(w.s.DNS.NextSerial(max(serialOf(c.old), w.serials[str(c.old["name"])])))
	if z := w.gone[c.Key]; z != nil { // deleted a moment ago: its keys are still there
		for _, k := range []string{"dnssec_enabled", "dnssec_algorithm", "nsec_mode", "transfer"} {
			extra[k] = z[k]
		}
		return nil
	}
	if str(c.old["transfer"]) != "" {
		w.warnings = append(w.warnings, fmt.Sprintf("Les serveurs autorisés à copier la zone %s ne reviennent pas avec elle : refaites ce réglage dans la zone.", c.Label))
	}
	if str(c.old["dnssec_enabled"]) == "1" {
		extra["dnssec_enabled"] = int64(0)
		w.warnings = append(w.warnings, fmt.Sprintf("La zone %s était signée (DNSSEC) : ses clés ont été supprimées avec elle, elle revient sans signature. "+
			"Retirez l'enregistrement DS du domaine parent, ou réactivez DNSSEC et publiez le nouveau DS.", c.Label))
	}
	var keys int
	like := `%"` + c.Key + `"%`
	if err := w.tx.QueryRowContext(w.ctx, `SELECT (SELECT COUNT(*) FROM tsig_keys WHERE zones LIKE ?)
		+ (SELECT COUNT(*) FROM api_tokens WHERE zones LIKE ? AND revoked_at IS NULL)`, like, like).Scan(&keys); err != nil {
		return err
	}
	if keys > 0 {
		w.warnings = append(w.warnings, fmt.Sprintf("Des clés TSIG ou des jetons d'API existants sont limités à la zone %s : ils pourront de nouveau la modifier.", c.Label))
	}
	return nil
}

// note keeps the net change of a row and what depends on it.
func (w *undoing) note(c *change, cur repl.Row) {
	n := w.rows[c.id()]
	if n == nil {
		n = &change{Table: c.Table, Key: c.Key, Label: c.Label, old: cur}
		w.rows[c.id()] = n
		w.order = append(w.order, n)
	}
	n.new = c.old
	for _, r := range []repl.Row{c.old, c.new} {
		switch {
		case r == nil:
		case c.Table == "zones":
			w.zones[c.Key] = true
		case c.Table == "records":
			w.zones[str(r["zone_id"])] = true
		case c.Table == "forwarders":
			w.domains[str(r["domain"])] = true
		}
	}
}

// author names who changed a row after entry e (" par alice"), when the
// history knows.
func (w *undoing) author(e *Entry, c *change) (string, error) {
	like := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(fmt.Sprintf(`"t":%q,"k":%q`, c.Table, c.Key))
	list, err := entries(w.ctx, w.tx, `WHERE (epoch, pos, id) > (?, ?, ?) AND changes LIKE ? ESCAPE '\' ORDER BY epoch DESC, pos DESC LIMIT 1`,
		e.epoch, e.pos, e.ID, "%"+like+"%")
	if err != nil || len(list) == 0 || list[0].Actor == "" {
		return "", err
	}
	return " par " + list[0].Actor, nil
}

// finish applies the rules a row cannot tell alone, once every row is back.
func (w *undoing) finish() error {
	ctx, tx := w.ctx, w.tx
	count := func(query string, args ...any) (n int, err error) {
		err = tx.QueryRowContext(ctx, query, args...).Scan(&n)
		return n, err
	}
	for d := range w.domains {
		if err := dnsconf.CompactForwarders(ctx, tx.Tx, d); err != nil {
			return err
		}
	}
	scopes, scopes6 := map[string]bool{}, map[string]bool{}
	checked := func(table string) map[string]bool {
		if table == "dhcp6_scopes" {
			return scopes6
		}
		return scopes
	}
	for _, c := range w.order {
		key := c.Key
		gone := c.new == nil
		switch {
		case c.Table == "zones" && c.old == nil && !gone:
			delete(w.zones, key) // created again: its serial is already new
			if err := dnsconf.CheckZoneName(ctx, tx.Tx, str(c.new["name"])); err != nil {
				return named(c, err)
			}
		case c.Table == "secondary_zones" && !gone:
			if err := dnsconf.CheckSecondaryZone(ctx, tx.Tx, str(c.new["name"]), str(c.new["tsig_key_id"])); err != nil {
				return named(c, err)
			}
		case c.Table == "zones" && gone:
			delete(w.zones, key)
			n, err := count(`SELECT COUNT(*) FROM records WHERE zone_id = ? AND source = 'manual'`, key)
			if err != nil {
				return err
			}
			if n > 0 {
				return conflict("Impossible : cela supprimerait la zone %s, où %d enregistrement(s) ont été ajoutés depuis.", c.Label, n)
			}
			if n, err = count(`SELECT COUNT(*) FROM dnssec_keys WHERE zone_id = ?`, key); err != nil {
				return err
			}
			if n > 0 {
				return conflict("Impossible : cela supprimerait la zone %s, signée depuis avec DNSSEC. Désactivez d'abord DNSSEC pour cette zone.", c.Label)
			}
		case c.Table == "records" && !gone:
			n, err := count(`SELECT COUNT(*) FROM zones WHERE id = ?`, str(c.new["zone_id"]))
			if err != nil {
				return err
			}
			if n == 0 {
				return conflict("Impossible de remettre %s : sa zone n'existe plus.", c.Label)
			}
			if err := dnsconf.CheckRecord(ctx, tx.Tx, key); err != nil {
				return named(c, err)
			}
		case c.Table == "dns_views" && gone:
			n, err := count(`SELECT COUNT(*) FROM records WHERE view_id = ?`, key)
			if err != nil {
				return err
			}
			if n > 0 {
				return conflict("Impossible : cela supprimerait la vue %s, utilisée par %d enregistrement(s).", c.Label, n)
			}
		case c.Table == "dns_views":
			if err := dnsconf.CheckViews(ctx, tx.Tx); err != nil {
				return named(c, err)
			}
		case c.Table == "dhcp_scopes" || c.Table == "dhcp6_scopes":
			dhcp := strings.TrimSuffix(c.Table, "_scopes")
			if !gone {
				checked(c.Table)[key] = true
				if c.old == nil {
					w.warnings = append(w.warnings, fmt.Sprintf("Les baux de l'étendue %s ne sont pas dans l'historique : ses clients obtiendront un nouveau bail.", c.Label))
				}
				break
			}
			n, err := count(`SELECT COUNT(*) FROM `+dhcp+`_reservations WHERE scope_id = ?`, key)
			if err != nil {
				return err
			}
			if n > 0 {
				return conflict("Impossible : cela supprimerait l'étendue %s, où %d réservation(s) ont été ajoutées depuis.", c.Label, n)
			}
			if n, err = count(`SELECT COUNT(*) FROM `+dhcp+`_leases WHERE scope_id = ? AND state = 'bound' AND ends > ?`, key, w.now); err != nil {
				return err
			}
			if n > 0 {
				w.warnings = append(w.warnings, fmt.Sprintf("L'étendue %s a %d bail/baux en cours : ils seront supprimés avec elle.", c.Label, n))
			}
		case (c.Table == "dhcp_reservations" || c.Table == "dhcp6_reservations") && !gone:
			parent := strings.TrimSuffix(c.Table, "_reservations") + "_scopes"
			n, err := count(`SELECT COUNT(*) FROM `+parent+` WHERE id = ?`, str(c.new["scope_id"]))
			if err != nil {
				return err
			}
			if n == 0 {
				return conflict("Impossible de remettre %s : son étendue n'existe plus.", c.Label)
			}
			checked(parent)[str(c.new["scope_id"])] = true
		case c.Table == "block_rules" && !gone:
			if err := blocking.CheckRule(ctx, tx.Tx, key); err != nil {
				return named(c, err)
			}
		case c.Table == "vlans" && c.old != nil:
			// A label in use cannot be deleted, as by hand.
			n, err := count(`SELECT COUNT(*) FROM dhcp_scopes WHERE vlan_id = ? AND vlan_id NOT IN (SELECT vlan_id FROM vlans)`, str(c.old["vlan_id"]))
			if err != nil {
				return err
			}
			if n > 0 {
				return conflict("Impossible : le nom du VLAN %s est utilisé par une autre étendue.", c.Label)
			}
		}
	}
	if err := dhcpconf.CheckScopes(ctx, tx.Tx, scopes); err != nil {
		return named(nil, err)
	}
	if err := dhcp6.CheckScopes(ctx, tx.Tx, scopes6); err != nil {
		return named(nil, err)
	}
	for z := range w.zones {
		if err := w.s.DNS.TouchZone(ctx, tx.Tx, z); err != nil {
			return err
		}
	}
	return nil
}

// named adds the row to the message of a rule broken by an undo.
func named(c *change, err error) error {
	var ce dnsconf.ErrConflict
	if !errors.As(err, &ce) {
		return err
	}
	if c == nil {
		return conflict("Impossible d'annuler : %s.", ce.Msg)
	}
	return conflict("Impossible de remettre %s : %s.", c.Label, ce.Msg)
}

// result describes the net change.
func (w *undoing) result() (*Result, error) {
	res := &Result{Warnings: w.warnings, Tables: map[string]map[string]bool{}}
	var net []*change
	for _, c := range w.order {
		if repl.SameRow(c.Table, c.old, c.new, true) {
			continue
		}
		net = append(net, c)
		if res.Tables[c.Table] == nil {
			res.Tables[c.Table] = map[string]bool{}
		}
		res.Tables[c.Table][c.Key] = c.new != nil
		switch {
		case c.new == nil && (c.Table == "zones" || c.Table == "secondary_zones" || c.Table == "dhcp_scopes" || c.Table == "dhcp6_scopes"),
			c.Table == "settings" && (c.Key == "modules" || c.Key == "logs"):
			res.StepUp = true // as by hand
		}
	}
	res.Rows = len(net)
	if len(net) > MaxRows {
		res.Warnings = append(res.Warnings, "Cette opération est trop volumineuse pour pouvoir être annulée à son tour.")
	}
	names := &namer{ctx: w.ctx, q: w.tx}
	names.learn(net)
	res.Changes = view(names, net)
	return res, nil
}
