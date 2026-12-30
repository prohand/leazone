package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/ids"
	"github.com/prohand/leazone/internal/store"
)

// Views (split-horizon DNS): a view is a named list of networks. A record
// limited to a view is only given to the clients of that view, in place of
// the records of the same name that everyone gets.

// View is a named list of client networks.
type View struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Networks  []string  `json:"networks"`
	Records   int       `json:"records"` // records limited to this view
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ViewInput is what a user provides.
type ViewInput struct {
	Name     string   `json:"name"`
	Networks []string `json:"networks"`
}

const (
	maxViews        = 50
	maxViewNetworks = 100
)

// ViewTypes are the record types that can be limited to a view. For a name
// with records of its view, a client gets none of the default records of
// these types: an address of another network would be useless to it. The
// other types (MX, TXT...) stay common to every client.
var ViewTypes = []string{"A", "AAAA", "CNAME"}

const viewCols = `v.id, v.name, v.networks, v.created_at, v.updated_at, (SELECT COUNT(*) FROM records r WHERE r.view_id = v.id)`

func scanView(row interface{ Scan(...any) error }) (*View, error) {
	var v View
	var nets string
	var c, u int64
	err := row.Scan(&v.ID, &v.Name, &nets, &c, &u, &v.Records)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(nets), &v.Networks); err != nil {
		return nil, fmt.Errorf("view %s: %w", v.ID, err)
	}
	v.CreatedAt, v.UpdatedAt = time.UnixMilli(c), time.UnixMilli(u)
	return &v, nil
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listViews(ctx context.Context, q querier) ([]*View, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+viewCols+` FROM dns_views v ORDER BY v.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*View{}
	for rows.Next() {
		v, err := scanView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Views lists the views by name.
func (s *Store) Views(ctx context.Context) ([]*View, error) { return listViews(ctx, s.db) }

// View returns one view.
func (s *Store) View(ctx context.Context, id string) (*View, error) {
	return scanView(s.db.QueryRowContext(ctx, `SELECT `+viewCols+` FROM dns_views v WHERE v.id = ?`, id))
}

// checkView validates in against the other views.
func checkView(in *ViewInput, others []*View) error {
	errs := Validation{}
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == "":
		errs["name"] = "nom obligatoire (ex. : VPN)"
	case utf8.RuneCountInString(in.Name) > 50 || strings.ContainsFunc(in.Name, func(r rune) bool { return r < ' ' || r == '"' || r == 0x7f }):
		errs["name"] = "50 caractères maximum, sans guillemet"
	}
	nets := []string{}
	for _, n := range in.Networks {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		p, err := config.ParsePrefixOrAddr(n)
		if err != nil {
			errs["networks"] = "réseau invalide : " + n
			continue
		}
		if p.Addr().Is4In6() {
			errs["networks"] = "écrivez ce réseau en IPv4 : " + n
			continue
		}
		if s := p.Masked().String(); !slices.Contains(nets, s) {
			nets = append(nets, s)
		}
	}
	if errs["networks"] == "" {
		switch {
		case len(nets) == 0:
			errs["networks"] = "indiquez au moins un réseau (ex. : 10.8.0.0/24)"
		case len(nets) > maxViewNetworks:
			errs["networks"] = fmt.Sprintf("%d réseaux maximum", maxViewNetworks)
		}
	}
	in.Networks = nets
	for _, o := range others {
		if strings.EqualFold(o.Name, in.Name) {
			errs["name"] = "une vue porte déjà ce nom"
		}
		for _, n := range nets {
			if slices.Contains(o.Networks, n) {
				errs["networks"] = fmt.Sprintf("le réseau %s est déjà dans la vue %s", n, o.Name)
			}
		}
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

// CreateView validates and inserts a view.
func (s *Store) CreateView(ctx context.Context, in ViewInput) (*View, error) {
	id := ids.New()
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		others, err := listViews(ctx, tx)
		if err != nil {
			return err
		}
		if err := checkView(&in, others); err != nil {
			return err
		}
		if len(others) >= maxViews {
			return ErrConflict{fmt.Sprintf("%d vues maximum", maxViews)}
		}
		raw, _ := json.Marshal(in.Networks)
		now := s.Now().UnixMilli()
		_, err = tx.ExecContext(ctx, `INSERT INTO dns_views(id, name, networks, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
			id, in.Name, string(raw), now, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.View(ctx, id)
}

// UpdateView changes the name and networks of a view.
func (s *Store) UpdateView(ctx context.Context, id string, in ViewInput) (*View, error) {
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		all, err := listViews(ctx, tx)
		if err != nil {
			return err
		}
		others := slices.DeleteFunc(slices.Clone(all), func(v *View) bool { return v.ID == id })
		if len(others) == len(all) {
			return store.ErrNotFound
		}
		if err := checkView(&in, others); err != nil {
			return err
		}
		raw, _ := json.Marshal(in.Networks)
		_, err = tx.ExecContext(ctx, `UPDATE dns_views SET name = ?, networks = ?, updated_at = ? WHERE id = ?`,
			in.Name, string(raw), s.Now().UnixMilli(), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.View(ctx, id)
}

// DeleteView removes a view that no record uses.
func (s *Store) DeleteView(ctx context.Context, id string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE view_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict{fmt.Sprintf("cette vue est utilisée par %d enregistrement(s) : supprimez-les ou changez-les d'abord", n)}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM dns_views WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

// checkRecordView validates the view of a record ("" = every client).
func checkRecordView(ctx context.Context, tx *sql.Tx, viewID, typ string) error {
	if viewID == "" {
		return nil
	}
	if !slices.Contains(ViewTypes, typ) {
		return Validation{"viewId": "seuls les enregistrements " + strings.Join(ViewTypes, ", ") + " peuvent être limités à une vue"}
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_views WHERE id = ?`, viewID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return Validation{"viewId": "vue inconnue"}
	}
	return nil
}

// viewLine is the start of a record of a view in an exported zone file: a
// comment for the other DNS servers (BIND has no views inside a zone file).
const viewLine = ";@vue "

// splitViewLines takes the records of views out of a zone file: view name ->
// record lines.
func splitViewLines(content string) (string, map[string][]string, []string) {
	if !strings.Contains(content, viewLine) {
		return content, nil, nil
	}
	views := map[string][]string{}
	var names []string
	var rest strings.Builder
	for line := range strings.Lines(content) {
		s, ok := strings.CutPrefix(strings.TrimSpace(line), viewLine+`"`)
		name, rr, ok2 := strings.Cut(s, `"`)
		if !ok || !ok2 {
			rest.WriteString(line)
			continue
		}
		if _, seen := views[name]; !seen {
			names = append(names, name)
		}
		views[name] = append(views[name], strings.TrimSpace(rr))
		rest.WriteString("\n") // keep the line numbers of the errors
	}
	return rest.String(), views, names
}
