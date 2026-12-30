// Package technitium imports zones, forwarders and DHCP scopes from a
// Technitium DNS Server, read through its HTTP API. Nothing existing in
// Leazone is ever overwritten: objects with the same name are skipped.
package technitium

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/netif"
)

// RemoteError is a failure on the Technitium side (unreachable, refused...).
type RemoteError struct{ Msg string }

func (e RemoteError) Error() string { return e.Msg }

// Options of one import run.
type Options struct {
	URL        string `json:"url"`
	Token      string `json:"token"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	TLSVerify  *bool  `json:"tlsVerify"`
	DryRun     *bool  `json:"dryRun"`
	Zones      *bool  `json:"zones"`
	Forwarders *bool  `json:"forwarders"`
	DHCP       *bool  `json:"dhcp"`
	// Approved: the "approved" list of the preview. When given, only the
	// objects it holds are created: the server may answer something else than
	// for the preview.
	Approved []string `json:"approved"`
}

func on(b *bool) bool { return b == nil || *b }

// Item is one line of the report.
type Item struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Action string `json:"action"` // create | skip | error
	Detail string `json:"detail"`
}

// Report is the result of an import (or a preview).
type Report struct {
	DryRun  bool   `json:"dryRun"`
	Source  string `json:"source"`
	Items   []Item `json:"items"`
	Created int    `json:"created"`
	Skipped int    `json:"skipped"`
	Errors  int    `json:"errors"`
	// Approved identifies what a preview would create (zones with their
	// records, forwarders, scopes with their reservations), to give back in
	// Options.
	Approved []string `json:"approved"`

	allowed map[string]bool // Options.Approved, nil = everything
}

// Limits on what the server answers: it is not trusted.
const (
	maxListBytes = 8 << 20                      // one answer
	maxZoneBytes = 64 << 20                     // the records of a zone
	maxRunBytes  = 512 << 20                    // all answers of a run
	maxList      = 2 * dnsconf.MaxImportRecords // elements of a list
	maxItems     = 20000                        // lines of the report
	maxText      = 500                          // characters of a name or message
)

var errTooMany = RemoteError{fmt.Sprintf("Technitium annonce trop d'éléments (plus de %d) : import arrêté", maxItems)}

func clip(s string) string {
	if len(s) <= maxText {
		return s
	}
	return strings.ToValidUTF8(s[:maxText], "") + "…"
}

// full reports whether the report has no room left for the lines of another
// object: the import stops there.
func (r *Report) full() bool { return len(r.Items) >= maxItems }

// changed is the reason given for an object that is not in the preview.
const changed = "absent de l'aperçu, ou modifié depuis dans Technitium : refaites un aperçu"

// plan notes an object that a preview would create, or tells whether the
// preview approved it.
func (r *Report) plan(kind string, v ...any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	h := sha256.Sum256(append([]byte(kind+"\x00"), b...))
	id := hex.EncodeToString(h[:16])
	if r.DryRun {
		r.Approved = append(r.Approved, id)
		return true
	}
	return r.allowed == nil || r.allowed[id]
}

// limited is a JSON list of at most maxList elements.
type limited[T any] []T

func (l *limited[T]) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return errors.New("liste JSON attendue")
	}
	*l = nil
	for dec.More() {
		if len(*l) >= maxList {
			return RemoteError{fmt.Sprintf("Technitium a envoyé une liste de plus de %d éléments", maxList)}
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		*l = append(*l, v)
	}
	return nil
}

func (r *Report) add(kind, name, action, detail string) {
	r.Items = append(r.Items, Item{kind, clip(name), action, clip(detail)})
	switch action {
	case "create":
		r.Created++
	case "skip":
		r.Skipped++
	default:
		r.Errors++
	}
}

// Importer writes into the Leazone stores.
type Importer struct {
	DNS    *dnsconf.Store
	DHCP   *dhcpconf.Store
	Ifaces func() []netif.Interface
	// HostAddress tells the addresses of this server and of the cluster,
	// which are not reserved (nil: none).
	HostAddress func(netip.Addr) bool
	// Client is used for the API calls (tests); nil = built from Options.
	Client *http.Client
}

type client struct {
	base  string
	token string
	hc    *http.Client
	// session: the token comes from a login (closed at the end).
	session bool
	read    int64 // bytes received so far
}

// envelope is the common Technitium response wrapper.
type envelope struct {
	Status       string          `json:"status"`
	ErrorMessage string          `json:"errorMessage"`
	Response     json.RawMessage `json:"response"`
	Token        string          `json:"token"`
}

// err converts a status other than "ok" into an error.
func (env *envelope) err() error {
	switch env.Status {
	case "ok":
		return nil
	case "invalid-token":
		return RemoteError{"jeton ou session refusé par Technitium"}
	case "2fa-required":
		return RemoteError{"le compte a l'authentification à deux facteurs : utilisez un jeton d'API Technitium"}
	case "":
		return RemoteError{"réponse sans statut de Technitium"}
	default:
		msg := env.ErrorMessage
		if msg == "" {
			msg = "erreur " + env.Status
		}
		return RemoteError{"Technitium : " + clip(msg)}
	}
}

func (c *client) get(ctx context.Context, path string, params url.Values, out any) error {
	return c.getUpTo(ctx, path, params, maxListBytes, out)
}

func (c *client) getUpTo(ctx context.Context, path string, params url.Values, limit int64, out any) error {
	raw, err := c.raw(ctx, path, params, limit)
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return RemoteError{fmt.Sprintf("réponse illisible de %s (est-ce bien Technitium ?)", path)}
	}
	if err := env.err(); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if len(env.Response) == 0 {
		return json.Unmarshal(raw, out) // login answers at the top level
	}
	return json.Unmarshal(env.Response, out)
}

// raw calls the API with a POST form (accepted by Technitium for every call):
// the token, the password and the other parameters travel in the body, never
// in the URL (proxy and server logs, error messages).
// The answer is at most limit bytes long, once decompressed.
func (c *client) raw(ctx context.Context, path string, params url.Values, limit int64) ([]byte, error) {
	form := url.Values{}
	for k, v := range params {
		form[k] = v
	}
	if c.token != "" {
		form.Set("token", c.token) // versions before 15 only read the parameter
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, RemoteError{"Technitium injoignable : " + transportError(err)}
	}
	defer resp.Body.Close()
	limit = min(limit, maxRunBytes-c.read)
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	c.read += int64(len(body))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, RemoteError{fmt.Sprintf("réponse trop longue de Technitium sur %s", path)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, RemoteError{fmt.Sprintf("Technitium a répondu HTTP %d sur %s", resp.StatusCode, path)}
	}
	// Technitium reports its errors with HTTP 200 and a JSON body, also for
	// the calls that otherwise answer plain text (zone export).
	ctype := resp.Header.Get("Content-Type")
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) || strings.Contains(ctype, "json") {
		var env envelope
		if json.Unmarshal(body, &env) == nil && env.Status != "" && env.Status != "ok" {
			return nil, env.err()
		}
	}
	return body, nil
}

// transportError describes a failed request without its URL (which could
// carry secrets with another client or a redirect).
func transportError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func (im *Importer) connect(ctx context.Context, o Options) (*client, error) {
	u, err := url.Parse(strings.TrimSpace(o.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, dnsconf.Validation{"url": "URL attendue, ex : http://10.0.0.5:5380"}
	}
	hc := im.Client
	if hc == nil {
		tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
			InsecureSkipVerify: !on(o.TLSVerify)}} //nolint:gosec // only when the admin unticks "vérification TLS"
		// No redirects: a 307/308 would send the form (token, password)
		// again to whatever host it names.
		hc = &http.Client{Transport: tr, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c := &client{base: strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), token: strings.TrimSpace(o.Token), hc: hc}
	if c.token == "" {
		if o.Username == "" {
			return nil, dnsconf.Validation{"token": "indiquez un jeton d'API, ou un nom d'utilisateur et un mot de passe"}
		}
		var login envelope
		if err := c.get(ctx, "/api/user/login", url.Values{"user": {o.Username}, "pass": {o.Password}}, &login); err != nil {
			return nil, err
		}
		if login.Token == "" {
			return nil, RemoteError{"connexion à Technitium refusée"}
		}
		c.token, c.session = login.Token, true
	}
	return c, nil
}

// Run imports (or previews, when DryRun) from Technitium.
func (im *Importer) Run(ctx context.Context, o Options) (*Report, error) {
	c, err := im.connect(ctx, o)
	if err != nil {
		return nil, err
	}
	if c.session {
		// Close the session opened by the login (an API token stays).
		defer func() {
			lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = c.get(lctx, "/api/user/logout", nil, nil)
		}()
	}
	rep := &Report{DryRun: on(o.DryRun), Items: []Item{}, Approved: []string{}}
	if o.Approved != nil {
		rep.allowed = map[string]bool{}
		for _, id := range o.Approved {
			rep.allowed[id] = true
		}
	}
	var settings struct {
		Version           string   `json:"version"`
		Forwarders        []string `json:"forwarders"`
		ForwarderProtocol string   `json:"forwarderProtocol"`
	}
	if err := c.get(ctx, "/api/settings/get", nil, &settings); err != nil {
		return nil, err
	}
	rep.Source = clip("Technitium DNS Server " + settings.Version)
	// The scopes come first: which names of leases to leave out of the zones
	// depends on those that are accepted. Their own zones come last, once the
	// zones of Technitium that may already hold their names are there.
	served := map[string]bool{}
	var made []*dhcpconf.Scope
	if on(o.DHCP) {
		if made, err = im.dhcp(ctx, c, rep, served); err != nil {
			rep.add("scope", "liste des étendues", "error", err.Error())
		}
	}
	if on(o.Zones) || on(o.Forwarders) {
		// From here on, a failure is a line of the report, like the ones of a
		// zone or a scope: the rest of the import may be written already.
		if err := im.zones(ctx, c, rep, on(o.Zones), on(o.Forwarders), served); err != nil {
			kind := "zone"
			if !on(o.Zones) {
				kind = "forwarder"
			}
			rep.add(kind, "liste des zones", "error", err.Error())
		}
	}
	if on(o.Forwarders) {
		im.globalForwarders(ctx, rep, settings.Forwarders, settings.ForwarderProtocol)
	}
	for _, sc := range made {
		im.scopeZones(ctx, rep, sc)
	}
	return rep, nil
}

// ---- zones and conditional forwarders ----

type tZone struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Internal bool   `json:"internal"`
	Disabled bool   `json:"disabled"`
}

func (im *Importer) zones(ctx context.Context, c *client, rep *Report, zones, fwd bool, served map[string]bool) error {
	var list struct {
		Zones limited[tZone] `json:"zones"`
	}
	if err := c.get(ctx, "/api/zones/list", nil, &list); err != nil {
		return err
	}
	sort.Slice(list.Zones, func(i, j int) bool { return list.Zones[i].Name < list.Zones[j].Name })
	leased, err := im.leaseNames(ctx, served)
	if err != nil {
		return err
	}
	for _, z := range list.Zones {
		if z.Internal {
			continue
		}
		if rep.full() {
			return errTooMany
		}
		switch z.Type {
		case "Primary":
			if zones {
				im.primaryZone(ctx, c, rep, z, leased)
			}
		case "Forwarder":
			if fwd {
				im.forwarderZone(ctx, c, rep, z)
			}
		default:
			if zones {
				rep.add("zone", z.Name, "skip", "zone de type "+z.Type+" : non gérée par Leazone")
			}
		}
	}
	return nil
}

// viaScope is the comment Technitium writes on the records of its DHCP leases.
var viaScope = regexp.MustCompile(`^Via '(.*)' DHCP scope$`)

// leaseNames tells the records that Technitium wrote for a lease of a scope
// that Leazone serves, or will after this import (served). Imported, they would be
// records made by hand: they would keep the name at its old address, and the
// leases of Leazone could not change them.
func (im *Importer) leaseNames(ctx context.Context, served map[string]bool) (func(tRecord) bool, error) {
	scopes, err := im.DHCP.Scopes(ctx)
	if err != nil {
		return nil, err
	}
	return func(r tRecord) bool {
		m := viaScope.FindStringSubmatch(r.Comments)
		if m == nil || (r.Type != "A" && r.Type != "PTR") {
			return false
		}
		return served[m[1]] || slices.ContainsFunc(scopes, func(s *dhcpconf.Scope) bool { return s.Name == m[1] })
	}, nil
}

// tRecord is a record as /api/zones/records/get lists it.
type tRecord struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Disabled bool            `json:"disabled"`
	Comments string          `json:"comments"`
	RData    json.RawMessage `json:"rData"` // read on demand: most records do not need it
}

func (r tRecord) data() map[string]json.RawMessage {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(r.RData, &m)
	return m
}

func (r tRecord) str(field string) string {
	var v any
	_ = json.Unmarshal(r.data()[field], &v)
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// key identifies a record by owner, type and value, to find the disabled
// records of Technitium in its zone export ("" when the type is not one
// Leazone imports).
func (r tRecord) key() string {
	var val string
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(r.str("ipAddress"))
		if err != nil {
			return ""
		}
		val = a.String()
	case "CNAME":
		val = r.str("cname")
	case "PTR":
		val = r.str("ptrName")
	case "NS":
		val = r.str("nameServer")
	case "MX":
		val = r.str("preference") + " " + r.str("exchange")
	case "TXT":
		val = r.str("text")
	case "SRV":
		val = r.str("priority") + " " + r.str("weight") + " " + r.str("port") + " " + r.str("target")
	case "CAA":
		val = r.str("flags") + " " + strings.ToLower(r.str("tag")) + " " + r.str("value")
	case "SVCB", "HTTPS":
		// Priority and target only: enough to tell the records of a name apart.
		target := r.str("svcTargetName")
		if target == "" {
			target = "."
		}
		val = r.str("svcPriority") + " " + target
	case "DNAME", "TLSA", "SSHFP", "NAPTR", "URI":
		var parts []string
		for _, f := range moreFields[r.Type] {
			v := r.str(f)
			if v == "" && f == "replacement" {
				v = "."
			} else if v == "" && f != "services" {
				return anyValue(r.Name, r.Type)
			}
			parts = append(parts, v)
		}
		val = strings.Join(parts, " ")
	default:
		return ""
	}
	return recordKey(r.Name, r.Type, val)
}

// moreFields are the fields that tell apart the records of a name.
var moreFields = map[string][]string{
	"DNAME": {"dname"},
	"TLSA":  {"certificateAssociationData"},
	"SSHFP": {"fingerprint"},
	"NAPTR": {"order", "preference", "services", "replacement"},
	"URI":   {"priority", "weight", "uri"},
}

// anyValue is the key of every record of a name and type: that of a disabled
// record whose value cannot be read. Importing too few records is better than
// making a disabled one answer.
func anyValue(name, typ string) string { return recordKey(name, typ, "\x00") }

func recordKey(name, typ, val string) string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	if typ == "TXT" {
		return norm(name) + "|" + typ + "|" + val
	}
	f := strings.Fields(val)
	for i := range f {
		f[i] = norm(f[i])
	}
	return norm(name) + "|" + typ + "|" + strings.Join(f, " ")
}

// rrKey is tRecord.key for a record of the zone export.
func rrKey(rr dns.RR) string {
	name := rr.Header().Name
	switch v := rr.(type) {
	case *dns.A:
		return recordKey(name, "A", v.A.String())
	case *dns.AAAA:
		return recordKey(name, "AAAA", v.AAAA.String())
	case *dns.CNAME:
		return recordKey(name, "CNAME", v.Target)
	case *dns.PTR:
		return recordKey(name, "PTR", v.Ptr)
	case *dns.NS:
		return recordKey(name, "NS", v.Ns)
	case *dns.MX:
		return recordKey(name, "MX", fmt.Sprintf("%d %s", v.Preference, v.Mx))
	case *dns.TXT:
		// The export is in presentation format (\" \\ \DDD), the API gives
		// the raw text: compare raw texts.
		raw := make([]string, len(v.Txt))
		for i, t := range v.Txt {
			raw[i] = unescapeTXT(t)
		}
		return recordKey(name, "TXT", strings.Join(raw, ""))
	case *dns.SRV:
		return recordKey(name, "SRV", fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, v.Target))
	case *dns.CAA:
		return recordKey(name, "CAA", fmt.Sprintf("%d %s %s", v.Flag, strings.ToLower(v.Tag), v.Value))
	case *dns.SVCB:
		return recordKey(name, "SVCB", fmt.Sprintf("%d %s", v.Priority, v.Target))
	case *dns.HTTPS:
		return recordKey(name, "HTTPS", fmt.Sprintf("%d %s", v.Priority, v.Target))
	case *dns.DNAME:
		return recordKey(name, "DNAME", v.Target)
	case *dns.TLSA:
		return recordKey(name, "TLSA", v.Certificate)
	case *dns.SSHFP:
		return recordKey(name, "SSHFP", v.FingerPrint)
	case *dns.NAPTR:
		return recordKey(name, "NAPTR", fmt.Sprintf("%d %d %s %s", v.Order, v.Preference, v.Service, v.Replacement))
	case *dns.URI:
		return recordKey(name, "URI", fmt.Sprintf("%d %d %s", v.Priority, v.Weight, v.Target))
	}
	return ""
}

// unescapeTXT reads a TXT character-string in presentation format (\X and
// \DDD) back into raw bytes.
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

func (im *Importer) primaryZone(ctx context.Context, c *client, rep *Report, z tZone, leased func(tRecord) bool) {
	// A zone created with a scope, without any record made by hand yet, does
	// not stand in the way: the scopes may be imported before the zones.
	existing, err := im.DNS.ZoneByName(ctx, z.Name)
	if err == nil {
		recs, rerr := im.DNS.Records(ctx, existing.ID)
		if rerr != nil || !existing.Auto || slices.ContainsFunc(recs, func(r *dnsconf.Record) bool { return r.Source == "manual" }) {
			rep.add("zone", z.Name, "skip", "la zone existe déjà dans Leazone")
			return
		}
	} else {
		existing = nil
	}
	// Leazone has no disabled zone: importing it would make it answer.
	if z.Disabled {
		rep.add("zone", z.Name, "skip", "zone désactivée dans Technitium : non importée (Leazone n'a pas de zone désactivée)")
		return
	}
	text, err := c.raw(ctx, "/api/zones/export", url.Values{"zone": {z.Name}}, maxZoneBytes)
	if err != nil {
		rep.add("zone", z.Name, "error", err.Error())
		return
	}
	rrs, skipped, perrs := dnsconf.ParseZoneLenient(string(text), z.Name, 3600)
	if len(rrs) == 0 && len(perrs) > 0 {
		rep.add("zone", z.Name, "error", "export de la zone illisible : "+perrs[0])
		return
	}
	// Disabled records: Leazone has no disabled record, they are left out.
	var recs struct {
		Records limited[tRecord] `json:"records"`
	}
	if err := c.getUpTo(ctx, "/api/zones/records/get", url.Values{"domain": {z.Name}, "zone": {z.Name}, "listZone": {"true"}}, maxZoneBytes, &recs); err != nil {
		rep.add("zone", z.Name, "error", "liste des enregistrements : "+err.Error())
		return
	}
	off := map[string]bool{}
	nOff, nLeased := 0, 0
	for _, r := range recs.Records {
		if lease := leased(r); r.Disabled || lease {
			if r.Disabled {
				nOff++
			} else {
				nLeased++
			}
			if k := r.key(); k != "" {
				off[k] = true
			}
		}
	}
	var kept []dns.RR
	var content []string // without the SOA, not imported, whose serial may change
	for _, rr := range rrs {
		if k := rrKey(rr); k != "" && (off[k] || off[anyValue(rr.Header().Name, dns.Type(rr.Header().Rrtype).String())]) {
			continue
		}
		kept = append(kept, rr)
		if rr.Header().Rrtype != dns.TypeSOA {
			content = append(content, rr.String())
		}
	}
	taken, refused, unknown := dnsconf.CheckImport(kept, strings.ToLower(strings.TrimSuffix(z.Name, ".")))
	note := ""
	// Lines the parser refused (perrs says which), and types Leazone does not have.
	if n := skipped + len(unknown); n > 0 {
		note = fmt.Sprintf(", %d non pris en charge", n)
		var which []string
		if len(unknown) > 0 {
			which = append(which, "types "+strings.Join(typesOf(unknown), ", "))
		}
		if len(perrs) > 0 {
			which = append(which, perrs[0])
		}
		if len(which) > 0 {
			note += " (" + strings.Join(which, " ; ") + ")"
		}
	}
	if nOff > 0 {
		note += fmt.Sprintf(", %d enregistrements désactivés dans Technitium non importés", nOff)
	}
	if nLeased > 0 {
		note += fmt.Sprintf(", %d noms de baux DHCP non importés (chaque appareil retrouve le sien avec son bail Leazone)", nLeased)
	}
	slices.Sort(content)
	if !rep.plan("zone", strings.ToLower(z.Name), content) {
		rep.add("zone", z.Name, "error", changed)
		return
	}
	if rep.DryRun {
		rep.add("zone", z.Name, "create", fmt.Sprintf("%d enregistrements", len(taken))+note)
		rep.refused(refused)
		return
	}
	created := existing
	if created == nil {
		if created, err = im.DNS.CreateZone(ctx, dnsconf.ZoneInput{Name: z.Name}); err != nil {
			rep.add("zone", z.Name, "error", err.Error())
			return
		}
	}
	lines := make([]string, len(taken))
	for i, rr := range taken {
		lines[i] = rr.String()
	}
	res, err := im.DNS.Import(ctx, created.ID, strings.Join(lines, "\n")+"\n", false)
	if err != nil {
		// No empty zone left behind: it would answer with authority for
		// the domain, and a new attempt would skip it as existing.
		if existing != nil {
			rep.add("zone", z.Name, "error", humanErr(err))
			return
		}
		if derr := im.DNS.DeleteZone(ctx, created.ID); derr != nil {
			rep.add("zone", z.Name, "error", humanErr(err)+" (et la zone vide créée n'a pas pu être supprimée : "+derr.Error()+")")
			return
		}
		rep.add("zone", z.Name, "error", humanErr(err))
		return
	}
	detail := fmt.Sprintf("%d enregistrements importés", res.Imported)
	if res.Skipped > 0 { // not seen by CheckImport
		detail += fmt.Sprintf(", %d refusés", res.Skipped)
		if len(res.Errors) > 0 {
			detail += " (" + res.Errors[0] + ")"
		}
	}
	rep.add("zone", z.Name, "create", detail+note)
	rep.refused(refused)
}

// maxRefused bounds the lines about the refused records of one zone.
const maxRefused = 50

// refused adds a line for each record left out of a zone: what is lost must
// be known by name.
func (r *Report) refused(list []dnsconf.Refused) {
	for i, x := range list {
		if i == maxRefused {
			r.add("zone", "…", "error", fmt.Sprintf("et %d autres enregistrements refusés", len(list)-i))
			return
		}
		r.add("zone", x.Name+" "+x.Type, "error", "enregistrement non importé : "+x.Reason)
	}
}

// typesOf lists the types of records, each once.
func typesOf(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		t := dns.Type(rr.Header().Rrtype).String()
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// fwdTarget is a Technitium "name server address" converted to a forwarder.
func fwdTarget(protocol, addr string) (dnsconf.ForwarderInput, error) {
	in := dnsconf.ForwarderInput{}
	switch strings.ToLower(protocol) {
	case "udp", "":
		in.Protocol = dnsconf.ProtoUDP
	case "tcp":
		in.Protocol = dnsconf.ProtoTCP
	case "tls":
		in.Protocol = dnsconf.ProtoDoT
	case "https":
		in.Protocol = dnsconf.ProtoDoH
	default:
		return in, fmt.Errorf("protocole %s non géré par Leazone", protocol)
	}
	addr = strings.TrimSpace(addr)
	if addr == "this-server" {
		return in, errors.New("« this-server » : rien à importer")
	}
	// Formats: "ip", "ip:port", "[ipv6]:port", "name (ip)", "name:port (ip:port)", "name:port (ip)",
	// "https://name/path (ip)".
	name, ipPart := addr, ""
	if i := strings.Index(addr, " ("); i > 0 && strings.HasSuffix(addr, ")") {
		name, ipPart = addr[:i], addr[i+2:len(addr)-1]
	}
	if in.Protocol == dnsconf.ProtoDoH {
		in.DoHURL = name
		if ipPart != "" {
			h, _ := splitHostPort(ipPart)
			in.Address = h
		}
		return in, nil
	}
	host, port := splitHostPort(name)
	if ipPart != "" {
		in.TLSServerName = host
		h, p := splitHostPort(ipPart)
		if host = h; p != 0 { // else the port given with the name, if any
			port = p
		}
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return in, fmt.Errorf("adresse %q : Leazone a besoin de l'IP du serveur", addr)
	}
	in.Address, in.Port = host, port
	return in, nil
}

func splitHostPort(s string) (string, int) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, _ := strconv.Atoi(p)
		return strings.Trim(h, "[]"), n
	}
	return strings.Trim(s, "[]"), 0
}

func (im *Importer) forwarderZone(ctx context.Context, c *client, rep *Report, z tZone) {
	var recs struct {
		Records limited[tRecord] `json:"records"`
	}
	if err := c.getUpTo(ctx, "/api/zones/records/get", url.Values{"domain": {z.Name}, "zone": {z.Name}, "listZone": {"true"}}, maxZoneBytes, &recs); err != nil {
		rep.add("forwarder", z.Name, "error", err.Error())
		return
	}
	existing, _ := im.DNS.Forwarders(ctx)
	taken := map[string]bool{} // domains that had forwarders before
	for _, f := range existing {
		taken[f.Domain] = true
	}
	// Domains whose own name has a server, see the wildcards below.
	named := map[string]bool{}
	for _, r := range recs.Records {
		if r.Type == "FWD" && !r.Disabled {
			named[fwdDomain(z, r)] = true
		}
	}
	found := false
	told := map[string]bool{}
	var others []string // records served by the zone itself
	for _, r := range recs.Records {
		name := r.Name
		if name == "" {
			name = z.Name
		}
		if r.Type != "FWD" {
			if r.Type != "SOA" && !r.Disabled {
				others = append(others, name+" "+r.Type)
			}
			continue
		}
		if rep.full() {
			return // told by zones
		}
		found = true
		// The record may be on a name under the zone: its server only knows
		// that part.
		domain := fwdDomain(z, r)
		if parent, ok := strings.CutPrefix(domain, "*."); ok {
			// A forwarder of Leazone is for a domain and all the names under
			// it: the wildcard is its domain, unless that one has a server of
			// its own, which would then share its queries with this one.
			if named[parent] {
				rep.add("forwarder", name, "skip", fmt.Sprintf("le domaine %s a déjà son propre redirecteur : dans Leazone, il sert aussi tous ses sous-domaines", parent))
				continue
			}
			domain = parent
		}
		if taken[domain] {
			if !told[domain] {
				rep.add("forwarder", name, "skip", "des redirecteurs existent déjà pour ce domaine dans Leazone")
			}
			told[domain] = true
			continue
		}
		var proto, addr string
		data := r.data()
		_ = json.Unmarshal(data["protocol"], &proto)
		_ = json.Unmarshal(data["forwarder"], &addr)
		in, err := fwdTarget(proto, addr)
		label := name + " → " + addr
		if err != nil {
			rep.add("forwarder", label, "error", err.Error())
			continue
		}
		in.Domain = domain
		// A disabled zone or FWD record is imported disabled.
		if z.Disabled || r.Disabled {
			enabled := false
			in.Enabled = &enabled
			label += " (désactivé dans Technitium)"
		}
		im.createForwarder(ctx, rep, label, in)
	}
	if !found {
		rep.add("forwarder", z.Name, "skip", "aucun enregistrement FWD dans cette zone")
	}
	if n := len(others); n > 0 {
		more := ""
		if n > 10 {
			others, more = others[:10], ", …"
		}
		rep.add("forwarder", z.Name, "skip", fmt.Sprintf("autres enregistrements de cette zone non importés (%d), à recréer dans une zone DNS : ", n)+
			strings.Join(others, ", ")+more)
	}
}

// fwdDomain is the name of a record of a forwarder zone, "*." included.
func fwdDomain(z tZone, r tRecord) string {
	return strings.ToLower(strings.TrimSuffix(cmp.Or(r.Name, z.Name), "."))
}

func (im *Importer) createForwarder(ctx context.Context, rep *Report, label string, in dnsconf.ForwarderInput) {
	if _, err := dnsconf.ValidateForwarder(in); err != nil {
		rep.add("forwarder", label, "error", humanErr(err))
		return
	}
	if !rep.plan("forwarder", in) {
		rep.add("forwarder", label, "error", changed)
		return
	}
	if rep.DryRun {
		rep.add("forwarder", label, "create", strings.ToUpper(in.Protocol))
		return
	}
	if _, err := im.DNS.CreateForwarder(ctx, in); err != nil {
		rep.add("forwarder", label, "error", humanErr(err))
		return
	}
	rep.add("forwarder", label, "create", strings.ToUpper(in.Protocol))
}

func (im *Importer) globalForwarders(ctx context.Context, rep *Report, list []string, protocol string) {
	if len(list) == 0 {
		return
	}
	existing, _ := im.DNS.Forwarders(ctx)
	for _, f := range existing {
		if f.Domain == "" {
			rep.add("forwarder", "redirecteurs globaux", "skip", "Leazone a déjà des redirecteurs globaux")
			return
		}
	}
	for _, a := range list {
		if rep.full() {
			rep.add("forwarder", "redirecteurs globaux", "error", errTooMany.Error())
			return
		}
		in, err := fwdTarget(protocol, a)
		if err != nil {
			rep.add("forwarder", a, "error", err.Error())
			continue
		}
		im.createForwarder(ctx, rep, "global → "+a, in)
	}
}

// ---- DHCP ----

type tScope struct {
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	StartingAddress  string   `json:"startingAddress"`
	EndingAddress    string   `json:"endingAddress"`
	SubnetMask       string   `json:"subnetMask"`
	LeaseTimeDays    int      `json:"leaseTimeDays"`
	LeaseTimeHours   int      `json:"leaseTimeHours"`
	LeaseTimeMinutes int      `json:"leaseTimeMinutes"`
	PingCheckEnabled bool     `json:"pingCheckEnabled"`
	DomainName       string   `json:"domainName"`
	DNSUpdates       bool     `json:"dnsUpdates"`
	RouterAddress    string   `json:"routerAddress"`
	UseThisDNSServer bool     `json:"useThisDnsServer"`
	DNSServers       []string `json:"dnsServers"`
	NTPServers       []string `json:"ntpServers"`
	NTPServerNames   []string `json:"ntpServerDomainNames"`
	WINSServers      []string `json:"winsServers"`
	CAPWAPAddresses  []string `json:"capwapAcIpAddresses"`
	BlockRandomMAC   bool     `json:"blockLocallyAdministeredMacAddresses"`
	GenericOptions   limited[struct {
		Code  int    `json:"code"`
		Value string `json:"value"`
	}] `json:"genericOptions"`
	Exclusions limited[struct {
		StartingAddress string `json:"startingAddress"`
		EndingAddress   string `json:"endingAddress"`
	}] `json:"exclusions"`
	DomainSearchList []string `json:"domainSearchList"`
	StaticRoutes     []struct {
		Destination string `json:"destination"`
		SubnetMask  string `json:"subnetMask"`
		Router      string `json:"router"`
	} `json:"staticRoutes"`
	VendorInfo []struct {
		Identifier  string `json:"identifier"`
		Information string `json:"information"`
	} `json:"vendorInfo"`
	ServerAddress           string   `json:"serverAddress"`
	ServerHostName          string   `json:"serverHostName"`
	BootFileName            string   `json:"bootFileName"`
	TFTPServerAddresses     []string `json:"tftpServerAddresses"`
	AllowOnlyReservedLeases bool     `json:"allowOnlyReservedLeases"`
	ReservedLeases          limited[struct {
		HostName        *string `json:"hostName"`
		HardwareAddress string  `json:"hardwareAddress"`
		Address         string  `json:"address"`
		Comments        string  `json:"comments"`
	}] `json:"reservedLeases"`
}

// dhcp imports the scopes. It returns those created, and adds the name of those
// that are or would be to served.
func (im *Importer) dhcp(ctx context.Context, c *client, rep *Report, served map[string]bool) (made []*dhcpconf.Scope, err error) {
	var list struct {
		Scopes limited[struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		}] `json:"scopes"`
	}
	if err := c.get(ctx, "/api/dhcp/scopes/list", nil, &list); err != nil {
		return nil, err
	}
	for _, s := range list.Scopes {
		if rep.full() {
			return made, errTooMany
		}
		var sc tScope
		if err := c.get(ctx, "/api/dhcp/scopes/get", url.Values{"name": {s.Name}}, &sc); err != nil {
			rep.add("scope", s.Name, "error", err.Error())
			continue
		}
		sc.Enabled = s.Enabled
		created, ok := im.scope(ctx, rep, sc)
		if ok {
			served[sc.Name] = true
		}
		if created != nil {
			made = append(made, created)
		}
	}
	return made, nil
}

// scopeZones creates the zones of a scope, as for one created by hand: without
// them, the leases have no name.
func (im *Importer) scopeZones(ctx context.Context, rep *Report, sc *dhcpconf.Scope) {
	if prefix, err := netip.ParsePrefix(sc.Network); err == nil {
		if _, err := im.DNS.EnsureReverseZones(ctx, prefix); err != nil {
			rep.add("zone", prefix.String(), "error", humanErr(err))
		}
	}
	if sc.DDNSEnabled {
		if _, err := im.DNS.EnsureZone(ctx, sc.DDNSDomain); err != nil {
			rep.add("zone", sc.DDNSDomain, "error", humanErr(err))
		}
	}
}

// scope imports a scope. ok: accepted, sc is nil in a preview.
func (im *Importer) scope(ctx context.Context, rep *Report, t tScope) (sc *dhcpconf.Scope, ok bool) {
	start, err1 := netip.ParseAddr(t.StartingAddress)
	mask := net.ParseIP(t.SubnetMask).To4()
	if err1 != nil || mask == nil {
		rep.add("scope", t.Name, "error", "adresses de l'étendue illisibles")
		return nil, false
	}
	ones, _ := net.IPMask(mask).Size()
	prefix := netip.PrefixFrom(start, ones).Masked()
	lease := uint32(t.LeaseTimeDays*86400 + t.LeaseTimeHours*3600 + t.LeaseTimeMinutes*60)
	in := dhcpconf.ScopeInput{Name: t.Name, Enabled: &t.Enabled, Network: prefix.String(), RangeStart: t.StartingAddress,
		RangeEnd: t.EndingAddress, LeaseTime: lease, Gateway: t.RouterAddress, DNSServers: t.DNSServers, Domain: t.DomainName,
		NTPServers: t.NTPServers, PingCheck: t.PingCheckEnabled}
	ddns := t.DNSUpdates && t.DomainName != ""
	in.DDNSEnabled = &ddns
	in.KnownOnly = t.AllowOnlyReservedLeases
	if a, err := netip.ParseAddr(t.ServerAddress); err == nil && a.Is4() {
		in.NextServer = a.String()
	}
	in.BootFile = t.BootFileName
	for _, ex := range t.Exclusions {
		in.Exclusions = append(in.Exclusions, dhcpconf.Range{Start: ex.StartingAddress, End: ex.EndingAddress})
	}
	for _, o := range t.GenericOptions {
		in.Options = append(in.Options, dhcpconf.Option{Code: o.Code, Type: "hex", Value: o.Value})
	}
	notes := []string{}
	if in.KnownOnly {
		notes = append(notes, "clients réservés seulement")
	}
	if kept := protect(&in, t); len(kept) > 0 {
		notes = append(notes, "adresses gardées hors de la plage (passerelle ou serveur) : "+strings.Join(kept, " "))
	}
	extra, lost := extraOptions(t)
	for _, o := range extra {
		dup := false
		for _, e := range in.Options {
			dup = dup || e.Code == o.Code
		}
		if !dup {
			in.Options = append(in.Options, o)
		}
	}
	if len(lost) > 0 {
		notes = append(notes, "non importé (non géré par Leazone) : "+strings.Join(lost, ", "))
	}
	// Technitium serves a scope on the interface holding an address of the
	// network, otherwise through relays: do the same.
	var self netip.Addr // address of this host in the network
	if im.Ifaces != nil {
		for _, it := range im.Ifaces() {
			for _, a := range it.IPv4() {
				if prefix.Contains(a) {
					name := it.Name
					in.Interface = &name
					self = a
					if it.VLANID != 0 {
						v := it.VLANID
						in.VLANID = &v
					}
				}
			}
		}
	}
	if in.Interface != nil {
		notes = append(notes, "mode direct sur "+*in.Interface)
	} else {
		in.Relay = true
		notes = append(notes, "mode relais (aucune interface de l'hôte dans ce réseau)")
	}
	if t.UseThisDNSServer {
		// Technitium then lists its own address, which the clients would keep
		// after it is stopped. Without any address, Leazone gives none.
		if self.IsValid() {
			in.DNSServers = []string{self.String()}
			notes = append(notes, "DNS donné aux clients : "+self.String()+" (ce serveur, à la place de Technitium ; en cluster, mettez l'IP virtuelle)")
		} else {
			in.DNSServers = nil
			notes = append(notes, "« utiliser ce serveur DNS » : aucun DNS n'est donné aux clients, indiquez l'IP de Leazone dans l'étendue")
		}
	}
	existing, _ := im.DHCP.Scopes(ctx)
	for _, e := range existing {
		if e.Name == t.Name {
			rep.add("scope", t.Name, "skip", "une étendue porte déjà ce nom")
			return nil, false
		}
	}
	if err := im.DHCP.ValidateScope(ctx, in); err != nil {
		rep.add("scope", t.Name, "error", humanErr(err))
		return nil, false
	}
	detail := prefix.String() + ", " + strings.Join(notes, ", ")
	if len(t.ReservedLeases) > maxItems/2 {
		rep.add("scope", t.Name, "error", fmt.Sprintf("trop de réservations (%d)", len(t.ReservedLeases)))
		return nil, false
	}
	if !rep.plan("scope", in, t.ReservedLeases) {
		rep.add("scope", t.Name, "error", changed)
		return nil, false
	}
	if rep.DryRun {
		rep.add("scope", t.Name, "create", detail)
		seen := map[string]bool{}
		for _, r := range t.ReservedLeases {
			if im.ours(r.Address) {
				rep.add("reservation", r.Address, "error", "ip : "+dhcpconf.HostAddressRefused)
				continue
			}
			if why := previewReservation(prefix, t.RouterAddress, r.HardwareAddress, r.Address, seen); why != "" {
				rep.add("reservation", r.Address, "error", why)
				continue
			}
			rep.add("reservation", r.Address, "create", "étendue "+t.Name+", MAC "+r.HardwareAddress)
		}
		return nil, true
	}
	sc, err := im.DHCP.CreateScope(ctx, in)
	if err != nil {
		rep.add("scope", t.Name, "error", humanErr(err))
		return nil, false
	}
	rep.add("scope", t.Name, "create", detail)
	for _, r := range t.ReservedLeases {
		if im.ours(r.Address) {
			rep.add("reservation", r.Address, "error", "ip : "+dhcpconf.HostAddressRefused)
			continue
		}
		host := ""
		if r.HostName != nil {
			host = *r.HostName
		}
		_, err := im.DHCP.CreateReservation(ctx, dhcpconf.ReservationInput{ScopeID: sc.ID, MAC: r.HardwareAddress, IP: r.Address,
			Hostname: host, Description: r.Comments})
		if err != nil {
			rep.add("reservation", r.Address, "error", humanErr(err))
			continue
		}
		rep.add("reservation", r.Address, "create", "étendue "+t.Name+", MAC "+r.HardwareAddress)
	}
	return sc, true
}

// protect excludes from the range the addresses that Technitium never leases,
// even without an exclusion: the router and the servers it gives to the
// clients. It returns them. A reservation protects its address already.
func protect(in *dhcpconf.ScopeInput, t tScope) (kept []string) {
	start, err1 := netip.ParseAddr(in.RangeStart)
	end, err2 := netip.ParseAddr(in.RangeEnd)
	if err1 != nil || err2 != nil {
		return nil // refused later
	}
	within := func(a netip.Addr, from, to string) bool {
		f, err1 := netip.ParseAddr(from)
		l, err2 := netip.ParseAddr(to)
		return err1 == nil && err2 == nil && !a.Less(f) && !l.Less(a)
	}
	for _, s := range slices.Concat([]string{t.RouterAddress}, t.DNSServers, t.WINSServers, t.NTPServers) {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !a.Is4() || a.Less(start) || end.Less(a) ||
			slices.ContainsFunc(in.Exclusions, func(e dhcpconf.Range) bool { return within(a, e.Start, e.End) }) {
			continue
		}
		reserved := false
		for _, r := range t.ReservedLeases {
			reserved = reserved || strings.TrimSpace(r.Address) == a.String()
		}
		if reserved && s != t.RouterAddress { // a reservation of the router is refused
			continue
		}
		in.Exclusions = append(in.Exclusions, dhcpconf.Range{Start: a.String(), End: a.String()})
		kept = append(kept, a.String())
	}
	return kept
}

// ours reports whether an address is one of this server or of the cluster.
func (im *Importer) ours(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil && im.HostAddress != nil && im.HostAddress(a)
}

// previewReservation checks a reservation of a scope not created yet (the
// checks of dhcpconf that do not need the scope in the database).
func previewReservation(prefix netip.Prefix, gateway, mac, ip string, seen map[string]bool) string {
	m, err := dhcpconf.NormalizeMAC(mac)
	if err != nil {
		return "mac : " + err.Error()
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !a.Is4() {
		return "ip : adresse IPv4 attendue"
	}
	if !prefix.Contains(a) || a == prefix.Masked().Addr() || a == dhcpconf.Broadcast(prefix) {
		return "ip : l'adresse doit être dans le réseau " + prefix.String()
	}
	if a.String() == gateway {
		return "ip : c'est l'adresse de la passerelle"
	}
	if seen["ip "+a.String()] {
		return "l'adresse " + a.String() + " est déjà réservée"
	}
	if seen["mac "+m] {
		return "cette adresse MAC a déjà une réservation"
	}
	seen["ip "+a.String()], seen["mac "+m] = true, true
	return ""
}

// extraOptions converts the scope settings of Technitium that Leazone has
// as custom options (search list 119, classless routes 121, PXE 66/67,
// WINS servers 44, CAPWAP controllers 138, TFTP servers 150), and names those it cannot represent.
func extraOptions(t tScope) (opts []dhcpconf.Option, lost []string) {
	if len(t.DomainSearchList) > 0 {
		if h, err := searchListHex(t.DomainSearchList); err == nil {
			opts = append(opts, dhcpconf.Option{Code: 119, Type: "hex", Value: h})
		} else {
			lost = append(lost, "liste de recherche DNS ("+err.Error()+")")
		}
	}
	if len(t.StaticRoutes) > 0 {
		var b []byte
		ok := true
		for _, r := range t.StaticRoutes {
			dst, err1 := netip.ParseAddr(r.Destination)
			gw, err2 := netip.ParseAddr(r.Router)
			mask := net.ParseIP(r.SubnetMask).To4()
			if err1 != nil || err2 != nil || mask == nil || !dst.Is4() || !gw.Is4() {
				ok = false
				break
			}
			ones, bits := net.IPMask(mask).Size()
			if bits != 32 {
				ok = false
				break
			}
			d := netip.PrefixFrom(dst, ones).Masked().Addr().As4()
			g := gw.As4()
			b = append(b, byte(ones))
			b = append(b, d[:(ones+7)/8]...)
			b = append(b, g[:]...)
		}
		if ok && len(b) <= 255 {
			opts = append(opts, dhcpconf.Option{Code: 121, Type: "hex", Value: hexBytes(b)})
		} else {
			lost = append(lost, "routes statiques (illisibles ou trop nombreuses)")
		}
	}
	if t.ServerAddress != "" || t.ServerHostName != "" {
		// The address also goes in the siaddr field (scope nextServer);
		// option 66 (TFTP server name) is what some PXE clients read.
		name := t.ServerHostName
		if name == "" {
			name = t.ServerAddress
		}
		opts = append(opts, dhcpconf.Option{Code: 66, Type: "string", Value: name})
	}
	if t.BootFileName != "" {
		opts = append(opts, dhcpconf.Option{Code: 67, Type: "string", Value: t.BootFileName})
	}
	if len(t.TFTPServerAddresses) > 0 {
		opts = append(opts, dhcpconf.Option{Code: 150, Type: "ips", Value: strings.Join(t.TFTPServerAddresses, ",")})
	}
	if len(t.WINSServers) > 0 {
		opts = append(opts, dhcpconf.Option{Code: 44, Type: "ips", Value: strings.Join(t.WINSServers, ",")})
	}
	if len(t.CAPWAPAddresses) > 0 {
		opts = append(opts, dhcpconf.Option{Code: 138, Type: "ips", Value: strings.Join(t.CAPWAPAddresses, ",")})
	}
	if len(t.NTPServerNames) > 0 {
		lost = append(lost, "serveurs NTP donnés par leur nom ("+strings.Join(t.NTPServerNames, " ")+")")
	}
	if t.BlockRandomMAC {
		lost = append(lost, "refus des adresses MAC aléatoires (ces appareils recevront une adresse)")
	}
	if len(t.VendorInfo) > 0 {
		lost = append(lost, "informations constructeur (option 43 par classe de fournisseur)")
	}
	return opts, lost
}

// searchListHex encodes a domain search list (option 119, RFC 3397,
// without compression).
func searchListHex(names []string) (string, error) {
	var b []byte
	for _, n := range names {
		n = strings.TrimSuffix(strings.TrimSpace(n), ".")
		if n == "" {
			continue
		}
		for _, l := range strings.Split(n, ".") {
			if l == "" || len(l) > 63 {
				return "", fmt.Errorf("nom %q invalide", n)
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		b = append(b, 0)
	}
	if len(b) == 0 || len(b) > 255 {
		return "", errors.New("liste vide ou trop longue")
	}
	return hexBytes(b), nil
}

func hexBytes(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, ":")
}

func humanErr(err error) string {
	var v dnsconf.Validation
	if errors.As(err, &v) {
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+" : "+v[k])
		}
		return strings.Join(parts, " ; ")
	}
	return err.Error()
}
