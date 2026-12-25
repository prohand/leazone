package dhcpconf

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"github.com/prohand/leazone/internal/ids"
)

// MaxImportLines bounds a reservation import (one validation per line).
const MaxImportLines = 5000

// ImportLine is the outcome of one CSV line.
type ImportLine struct {
	Line      int    `json:"line"`
	ScopeName string `json:"scopeName"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	ClientID  string `json:"clientId"`
	Hostname  string `json:"hostname"`
	// Action: create, update (same device and address, other name or
	// description), unchanged, or error.
	Action string `json:"action"`
	Error  string `json:"error,omitempty"`
}

// ImportResult sums up a reservation import. Nothing is written when one
// line has an error (all or nothing) or in a dry run.
type ImportResult struct {
	DryRun    bool         `json:"dryRun"`
	Applied   bool         `json:"applied"`
	Created   int          `json:"created"`
	Updated   int          `json:"updated"`
	Unchanged int          `json:"unchanged"`
	Errors    int          `json:"errors"`
	Lines     []ImportLine `json:"lines"`
}

// CSV header names (lowercase, without accents, spaces, dashes and
// underscores) for each column.
var csvColumns = map[string]string{
	"scope": "scope", "etendue": "scope", "scopename": "scope", "scopeid": "scope",
	"network": "network", "reseau": "network", "subnet": "network",
	"mac": "mac", "macaddress": "mac", "adressemac": "mac", "hardwareaddress": "mac",
	"ip": "ip", "ipaddress": "ip", "adresseip": "ip", "address": "ip", "adresse": "ip",
	"hostname": "hostname", "nom": "hostname", "nomdhote": "hostname", "name": "hostname",
	"description": "description", "comment": "description", "comments": "description", "commentaire": "description",
	"clientid": "clientId", "identifiantclient": "clientId",
}

func headerKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	r := strings.NewReplacer("é", "e", "è", "e", "ê", "e", "'", "", "’", "", " ", "", "_", "", "-", "")
	return r.Replace(s)
}

// csvRow is one parsed line.
type csvRow struct {
	line  int
	scope string
	net   string
	in    ReservationInput
}

// parseCSV reads a reservation file: a header line, then one reservation
// per line. The separator (";", "," or tab) is taken from the header.
func parseCSV(text string) ([]csvRow, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	first, _, _ := strings.Cut(text, "\n")
	sep := ';'
	for _, c := range []rune{'\t', ','} {
		if strings.Count(first, string(c)) > strings.Count(first, string(sep)) {
			sep = c
		}
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma, r.FieldsPerRecord, r.TrimLeadingSpace = sep, -1, true
	head, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil, errors.New("fichier vide")
	}
	if err != nil {
		return nil, fmt.Errorf("ligne 1 illisible : %v", err)
	}
	cols := map[string]int{}
	for i, h := range head {
		if c, ok := csvColumns[headerKey(h)]; ok {
			if _, dup := cols[c]; !dup {
				cols[c] = i
			}
		}
	}
	if _, ok := cols["ip"]; !ok {
		return nil, errors.New("ligne 1 : en-tête attendu, avec au moins les colonnes ip et mac (ex : scope;mac;ip;hostname;description;clientId)")
	}
	_, hasMAC := cols["mac"]
	_, hasCID := cols["clientId"]
	if !hasMAC && !hasCID {
		return nil, errors.New("ligne 1 : colonne mac (ou clientId) manquante")
	}
	get := func(rec []string, c string) string {
		i, ok := cols[c]
		if !ok || i >= len(rec) {
			return ""
		}
		v := strings.TrimSpace(rec[i])
		// The export puts a quote before a text that looks like a
		// formula (spreadsheet injection): take it off again.
		if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@", rune(v[1])) {
			v = v[1:]
		}
		return v
	}
	var out []csvRow
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 0 // FieldPos panics after an error in the first field
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.StartLine
			}
			return nil, fmt.Errorf("ligne %d illisible : %v", line, err)
		}
		line, _ := r.FieldPos(0)
		blank := true
		for _, f := range rec {
			blank = blank && strings.TrimSpace(f) == ""
		}
		if blank {
			continue
		}
		if len(out) >= MaxImportLines {
			return nil, fmt.Errorf("%d lignes au plus par import", MaxImportLines)
		}
		out = append(out, csvRow{line: line, scope: get(rec, "scope"), net: get(rec, "network"), in: ReservationInput{
			MAC: get(rec, "mac"), ClientID: get(rec, "clientId"), IP: get(rec, "ip"), Hostname: get(rec, "hostname"),
			Description: get(rec, "description")}})
	}
	if len(out) == 0 {
		return nil, errors.New("aucune réservation dans le fichier")
	}
	return out, nil
}

var fieldLabels = map[string]string{"mac": "MAC", "ip": "IP", "hostname": "nom d'hôte", "clientId": "identifiant client",
	"scopeId": "étendue", "description": "description"}

// humanError turns a validation error into one line.
func humanError(err error) string {
	var v Validation
	if errors.As(err, &v) {
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			label := fieldLabels[k]
			if label == "" {
				label = k
			}
			parts = append(parts, label+" : "+v[k])
		}
		return strings.Join(parts, " ; ")
	}
	var c ErrConflict
	if errors.As(err, &c) {
		return c.Msg
	}
	return err.Error()
}

// HostAddressRefused says why an address is not reserved.
const HostAddressRefused = "c'est une adresse de Leazone (ce serveur, l'autre nœud ou l'IP virtuelle)"

// ImportReservations checks a CSV file of reservations and, unless dryRun
// or a line is wrong, saves them all in one transaction. Columns: scope
// (name or id) or network, mac, ip, hostname, description, clientId.
// defaultScope is used for lines without scope nor network. A line equal
// to an existing reservation is left as is, so an exported file can be
// imported again. host tells the addresses of this server and of the cluster,
// which are refused (nil: none).
func (s *Store) ImportReservations(ctx context.Context, text, defaultScope string, dryRun bool, host func(netip.Addr) bool) (*ImportResult, error) {
	rows, err := parseCSV(text)
	if err != nil {
		return nil, Validation{"csv": err.Error()}
	}
	scopes, err := s.Scopes(ctx)
	if err != nil {
		return nil, err
	}
	existing, err := s.Reservations(ctx, "")
	if err != nil {
		return nil, err
	}
	// Indexed once: loading them again for each line takes minutes for a
	// large file.
	byScope := map[string]*resIndex{}
	for _, sc := range scopes {
		byScope[sc.ID] = newResIndex(nil)
	}
	count := map[string]int{} // reservations of each scope
	for _, o := range existing {
		if x := byScope[o.ScopeID]; x != nil {
			count[o.ScopeID]++
			x.add(o)
		}
	}
	findScope := func(name, network string) *Scope {
		for _, sc := range scopes {
			if name != "" && (sc.ID == name || strings.EqualFold(sc.Name, name)) {
				return sc
			}
		}
		if p, err := netip.ParsePrefix(network); name == "" && err == nil {
			for _, sc := range scopes {
				if sc.Network == p.Masked().String() {
					return sc
				}
			}
		}
		if name == "" && network == "" {
			for _, sc := range scopes {
				if sc.ID == defaultScope {
					return sc
				}
			}
		}
		return nil
	}
	res := &ImportResult{DryRun: dryRun, Lines: []ImportLine{}}
	type change struct {
		id string // "" = create
		r  Reservation
	}
	var changes []change
	seen := map[string]int{} // "scope|ip|…" -> line
	for _, row := range rows {
		ln := ImportLine{Line: row.line, IP: row.in.IP, MAC: row.in.MAC, ClientID: row.in.ClientID, Hostname: row.in.Hostname}
		fail := func(msg string) {
			ln.Action, ln.Error = "error", msg
			res.Errors++
			res.Lines = append(res.Lines, ln)
		}
		sc := findScope(row.scope, row.net)
		if sc == nil {
			switch {
			case row.scope != "":
				fail("étendue inconnue : " + row.scope)
			case row.net != "":
				fail("aucune étendue pour le réseau " + row.net)
			default:
				fail("étendue manquante : ajoutez une colonne scope ou choisissez l'étendue")
			}
			continue
		}
		ln.ScopeName = sc.Name
		in := row.in
		in.ScopeID = sc.ID
		// Same device and address as a saved reservation: update or leave it.
		var same *Reservation
		mac, _ := NormalizeMAC(in.MAC)
		cid, _, _ := NormalizeHex(in.ClientID)
		if a, err := parseV4(in.IP); err == nil {
			if o := byScope[sc.ID].ip[a.String()]; o != nil && o.MAC == mac && o.ClientID == cid {
				same = o
			}
		}
		exceptID := ""
		if same != nil {
			exceptID = same.ID
			in.Boot = same.Boot // the file carries no boot settings: keep them
		}
		r, err := checkReservation(sc, byScope[sc.ID], in, exceptID)
		if err != nil {
			fail(humanError(err))
			continue
		}
		if a, err := netip.ParseAddr(r.IP); err == nil && same == nil && host != nil && host(a) {
			fail(humanError(Validation{"ip": HostAddressRefused}))
			continue
		}
		ln.IP, ln.MAC, ln.ClientID, ln.Hostname = r.IP, r.MAC, r.ClientID, r.Hostname
		dup := ""
		for _, k := range []struct{ key, value, label string }{{"ip", r.IP, "IP"}, {"mac", r.MAC, "MAC"},
			{"cid", r.ClientID, "identifiant client"}} {
			if k.value == "" {
				continue
			}
			key := sc.ID + "|" + k.key + "|" + k.value
			if l, ok := seen[key]; ok {
				if dup == "" {
					dup = fmt.Sprintf("doublon avec la ligne %d (%s)", l, k.label)
				}
				continue
			}
			seen[key] = row.line
		}
		if dup != "" {
			fail(dup)
			continue
		}
		if same == nil {
			if count[sc.ID] >= maxReservations {
				fail(errTooMany.Msg)
				continue
			}
			count[sc.ID]++
		}
		switch {
		case same == nil:
			ln.Action = "create"
			res.Created++
			changes = append(changes, change{r: r})
		case same.Hostname == r.Hostname && same.Description == r.Description:
			ln.Action = "unchanged"
			res.Unchanged++
		default:
			ln.Action = "update"
			res.Updated++
			changes = append(changes, change{id: same.ID, r: r})
		}
		res.Lines = append(res.Lines, ln)
	}
	if dryRun || res.Errors > 0 || len(changes) == 0 {
		return res, nil
	}
	now := s.Now().UnixMilli()
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, c := range changes {
			r := c.r
			if c.id == "" {
				if _, err := tx.ExecContext(ctx, insertRes, ids.New(), r.ScopeID, r.MAC, r.ClientID, r.IP, r.Hostname,
					r.Description, r.NextServer, r.BootFile, js(r.Options), now, now); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE dhcp_reservations SET hostname = ?, description = ?, updated_at = ? WHERE id = ?`,
				r.Hostname, r.Description, now, c.id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	res.Applied = true
	return res, nil
}
