package tlsmgr

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- required by the OVH API request signature, not a chosen cryptographic use
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DNS providers of the ACME DNS-01 challenge (same list as mirador-stack):
// deSEC, Cloudflare, OVHcloud, Gandi, Infomaniak, CSC. Each one adds then
// removes a TXT record through its API (plain HTTPS calls, no dependency).
// Credentials stay on the server, encrypted.

// dnsProvider adds and removes the TXT record of the challenge.
type dnsProvider interface {
	Present(ctx context.Context, sub, value string) error
	CleanUp(ctx context.Context, sub, value string) error
}

// ProviderField is a credential asked by a provider.
type ProviderField struct {
	Name    string   `json:"name"`
	Title   string   `json:"title"`
	Secret  bool     `json:"secret"`            // never shown again
	Choices []string `json:"choices,omitempty"` // closed list (OVH endpoint)
}

// ProviderInfo describes a provider offered in the UI.
type ProviderInfo struct {
	Name   string          `json:"name"`
	Title  string          `json:"title"`
	Help   string          `json:"help"`
	Fields []ProviderField `json:"fields"`
}

// Providers lists the DNS providers (display order).
var Providers = []ProviderInfo{
	{"desec", "deSEC", "Jeton limité à l'enregistrement _acme-challenge (règle de jeton).",
		[]ProviderField{{Name: "token", Title: "Jeton", Secret: true}}},
	{"cloudflare", "Cloudflare", "Jeton d'API : Zone › DNS › Modifier, limité à cette zone.",
		[]ProviderField{{Name: "token", Title: "Jeton d'API", Secret: true}}},
	{"ovh", "OVHcloud", "Clés créées sur la page « createToken » de l'API : GET/POST/DELETE sur /domain/zone/<zone>/*.",
		[]ProviderField{{Name: "endpoint", Title: "Point d'accès", Choices: []string{"ovh-eu", "ovh-ca", "ovh-us"}},
			{Name: "applicationKey", Title: "Clé d'application"},
			{Name: "applicationSecret", Title: "Secret d'application", Secret: true},
			{Name: "consumerKey", Title: "Clé consommateur", Secret: true}}},
	{"gandi", "Gandi (LiveDNS)", "Jeton d'accès personnel, droit « Gérer la configuration technique des domaines ».",
		[]ProviderField{{Name: "token", Title: "Jeton d'accès personnel", Secret: true}}},
	{"infomaniak", "Infomaniak", "Jeton d'API avec les droits « domain:read » et « dns:write ».",
		[]ProviderField{{Name: "token", Title: "Jeton d'API", Secret: true}}},
	{"csc", "CSC (Domain Manager)", "Clé d'API et jeton du compte API, droits GET /zones et POST /zones/edits sur la zone ; publication lente (jusqu'à 15 min).",
		[]ProviderField{{Name: "apiKey", Title: "Clé d'API", Secret: true}, {Name: "token", Title: "Jeton (Bearer)", Secret: true}}},
}

// providerInfo returns the description of a provider (nil when unknown).
func providerInfo(name string) *ProviderInfo {
	for i := range Providers {
		if Providers[i].Name == name {
			return &Providers[i]
		}
	}
	return nil
}

// Default API base URLs (replaced in tests).
var defaultBases = map[string]string{
	"desec":      "https://desec.io/api/v1",
	"cloudflare": "https://api.cloudflare.com/client/v4",
	"ovh-eu":     "https://eu.api.ovh.com/1.0",
	"ovh-ca":     "https://ca.api.ovh.com/1.0",
	"ovh-us":     "https://api.us.ovhcloud.com/1.0",
	"gandi":      "https://api.gandi.net/v5/livedns",
	"infomaniak": "https://api.infomaniak.com",
	"csc":        "https://apis.cscglobal.com/dbs/api/v2",
}

// newProvider returns the client of the chosen provider.
func newProvider(name string, creds map[string]string, zone string, bases map[string]string, client *http.Client) (dnsProvider, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	base := func(k string) string {
		if b, ok := bases[k]; ok {
			return b
		}
		return defaultBases[k]
	}
	c := caller{client: client}
	switch name {
	case "desec":
		return &deSEC{c: c, base: base("desec"), token: creds["token"], zone: zone}, nil
	case "cloudflare":
		return &cloudflare{c: c, base: base("cloudflare"), token: creds["token"], zone: zone}, nil
	case "ovh":
		b := base(creds["endpoint"])
		if b == "" {
			return nil, errors.New("OVH : point d'accès inconnu")
		}
		return &ovh{c: c, base: b, ak: creds["applicationKey"], as: creds["applicationSecret"], ck: creds["consumerKey"],
			zone: zone, ids: map[string]int64{}}, nil
	case "gandi":
		return &gandi{c: c, base: base("gandi"), token: creds["token"], zone: zone}, nil
	case "infomaniak":
		return &infomaniak{c: c, base: base("infomaniak"), token: creds["token"], zone: zone, ids: map[string]string{}}, nil
	case "csc":
		return &csc{c: c, base: base("csc"), apiKey: creds["apiKey"], token: creds["token"], zone: zone}, nil
	}
	return nil, fmt.Errorf("fournisseur DNS %q inconnu", name)
}

// ---- common HTTP calls ----

type caller struct{ client *http.Client }

// call sends a JSON request; a 2xx answer is decoded into out (when not nil).
func (a caller) call(ctx context.Context, method, addr string, headers map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, addr, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		detail := strings.TrimSpace(string(answer))
		if len(detail) > 300 {
			detail = detail[:300]
		}
		return fmt.Errorf("réponse %d (%s)", resp.StatusCode, detail)
	}
	if out != nil && len(answer) > 0 {
		return json.Unmarshal(answer, out)
	}
	return nil
}

func wrap(provider string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s : %w", provider, err)
}

// ---- deSEC ----

type deSEC struct {
	c                 caller
	base, token, zone string
}

func (d *deSEC) set(ctx context.Context, sub string, values []string) error {
	records := make([]string, 0, len(values))
	for _, v := range values {
		records = append(records, `"`+v+`"`)
	}
	body := []map[string]any{{"subname": sub, "type": "TXT", "ttl": 3600, "records": records}}
	return wrap("deSEC", d.c.call(ctx, http.MethodPatch, d.base+"/domains/"+url.PathEscape(d.zone)+"/rrsets/",
		map[string]string{"Authorization": "Token " + d.token}, body, nil))
}

func (d *deSEC) Present(ctx context.Context, sub, v string) error {
	return d.set(ctx, sub, []string{v})
}
func (d *deSEC) CleanUp(ctx context.Context, sub, _ string) error { return d.set(ctx, sub, nil) }

// ---- Cloudflare ----

type cloudflare struct {
	c                 caller
	base, token, zone string
	zoneID            string
}

func (c *cloudflare) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token}
}

func (c *cloudflare) id(ctx context.Context) (string, error) {
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	var r struct {
		Result []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"result"`
	}
	if err := c.c.call(ctx, http.MethodGet, c.base+"/zones?name="+url.QueryEscape(c.zone), c.headers(), nil, &r); err != nil {
		return "", err
	}
	for _, z := range r.Result {
		if z.Name == c.zone {
			c.zoneID = z.ID
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("zone %s introuvable (jeton limité à une autre zone ?)", c.zone)
}

func (c *cloudflare) Present(ctx context.Context, sub, value string) error {
	id, err := c.id(ctx)
	if err != nil {
		return wrap("Cloudflare", err)
	}
	body := map[string]any{"type": "TXT", "name": sub + "." + c.zone, "content": `"` + value + `"`, "ttl": 120}
	return wrap("Cloudflare", c.c.call(ctx, http.MethodPost, c.base+"/zones/"+url.PathEscape(id)+"/dns_records", c.headers(), body, nil))
}

func (c *cloudflare) CleanUp(ctx context.Context, sub, value string) error {
	id, err := c.id(ctx)
	if err != nil {
		return wrap("Cloudflare", err)
	}
	var r struct {
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	name := sub + "." + c.zone
	if err := c.c.call(ctx, http.MethodGet, c.base+"/zones/"+url.PathEscape(id)+"/dns_records?type=TXT&name="+url.QueryEscape(name), c.headers(), nil, &r); err != nil {
		return wrap("Cloudflare", err)
	}
	for _, e := range r.Result {
		if strings.Trim(e.Content, `"`) == value {
			if err := c.c.call(ctx, http.MethodDelete, c.base+"/zones/"+url.PathEscape(id)+"/dns_records/"+url.PathEscape(e.ID), c.headers(), nil, nil); err != nil {
				return wrap("Cloudflare", err)
			}
		}
	}
	return nil
}

// ---- OVHcloud ----

type ovh struct {
	c                      caller
	base, ak, as, ck, zone string
	mu                     sync.Mutex
	ids                    map[string]int64 // value -> record id
}

// sign returns the signed headers of the OVH API ("$1$" + SHA-1 of
// secret+consumer key+method+URL+body+timestamp).
func (o *ovh) sign(ctx context.Context, method, addr string, body any) (map[string]string, error) {
	var t int64
	if err := o.c.call(ctx, http.MethodGet, o.base+"/auth/time", nil, nil, &t); err != nil {
		return nil, err
	}
	raw := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	}
	ts := strconv.FormatInt(t, 10)
	h := sha1.Sum([]byte(o.as + "+" + o.ck + "+" + method + "+" + addr + "+" + raw + "+" + ts)) // #nosec G401 -- signature required by the OVH API
	return map[string]string{"X-Ovh-Application": o.ak, "X-Ovh-Consumer": o.ck, "X-Ovh-Timestamp": ts,
		"X-Ovh-Signature": "$1$" + hex.EncodeToString(h[:])}, nil
}

func (o *ovh) do(ctx context.Context, method, p string, body, out any) error {
	addr := o.base + p
	h, err := o.sign(ctx, method, addr, body)
	if err != nil {
		return err
	}
	return o.c.call(ctx, method, addr, h, body, out)
}

func (o *ovh) Present(ctx context.Context, sub, value string) error {
	var r struct {
		ID int64 `json:"id"`
	}
	zone := "/domain/zone/" + url.PathEscape(o.zone)
	if err := o.do(ctx, http.MethodPost, zone+"/record", map[string]any{"fieldType": "TXT", "subDomain": sub, "target": value, "ttl": 60}, &r); err != nil {
		return wrap("OVH", err)
	}
	o.mu.Lock()
	o.ids[value] = r.ID
	o.mu.Unlock()
	return wrap("OVH", o.do(ctx, http.MethodPost, zone+"/refresh", nil, nil))
}

func (o *ovh) CleanUp(ctx context.Context, _, value string) error {
	o.mu.Lock()
	id, ok := o.ids[value]
	delete(o.ids, value)
	o.mu.Unlock()
	if !ok {
		return nil
	}
	zone := "/domain/zone/" + url.PathEscape(o.zone)
	if err := o.do(ctx, http.MethodDelete, zone+"/record/"+strconv.FormatInt(id, 10), nil, nil); err != nil {
		return wrap("OVH", err)
	}
	return wrap("OVH", o.do(ctx, http.MethodPost, zone+"/refresh", nil, nil))
}

// ---- Gandi (LiveDNS) ----

type gandi struct {
	c                 caller
	base, token, zone string
}

func (g *gandi) path(sub string) string {
	return g.base + "/domains/" + url.PathEscape(g.zone) + "/records/" + url.PathEscape(sub) + "/TXT"
}

func (g *gandi) Present(ctx context.Context, sub, value string) error {
	return wrap("Gandi", g.c.call(ctx, http.MethodPut, g.path(sub), map[string]string{"Authorization": "Bearer " + g.token},
		map[string]any{"rrset_values": []string{`"` + value + `"`}, "rrset_ttl": 300}, nil))
}

func (g *gandi) CleanUp(ctx context.Context, sub, _ string) error {
	return wrap("Gandi", g.c.call(ctx, http.MethodDelete, g.path(sub), map[string]string{"Authorization": "Bearer " + g.token}, nil, nil))
}

// ---- Infomaniak ----

type infomaniak struct {
	c                 caller
	base, token, zone string
	domainID          int64
	mu                sync.Mutex
	ids               map[string]string // value -> record id
}

func (i *infomaniak) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + i.token}
}

func (i *infomaniak) domain(ctx context.Context) (int64, error) {
	if i.domainID != 0 {
		return i.domainID, nil
	}
	var r struct {
		Data []struct {
			ID           int64  `json:"id"`
			CustomerName string `json:"customer_name"`
		} `json:"data"`
	}
	if err := i.c.call(ctx, http.MethodGet, i.base+"/1/product?service_name=domain&customer_name="+url.QueryEscape(i.zone), i.headers(), nil, &r); err != nil {
		return 0, err
	}
	for _, d := range r.Data {
		if d.CustomerName == i.zone {
			i.domainID = d.ID
			return d.ID, nil
		}
	}
	return 0, fmt.Errorf("domaine %s introuvable pour ce jeton", i.zone)
}

func (i *infomaniak) Present(ctx context.Context, sub, value string) error {
	id, err := i.domain(ctx)
	if err != nil {
		return wrap("Infomaniak", err)
	}
	var r struct {
		Data json.RawMessage `json:"data"`
	}
	if err := i.c.call(ctx, http.MethodPost, i.base+"/1/domain/"+strconv.FormatInt(id, 10)+"/dns/record", i.headers(),
		map[string]any{"source": sub, "type": "TXT", "target": value, "ttl": 300}, &r); err != nil {
		return wrap("Infomaniak", err)
	}
	i.mu.Lock()
	i.ids[value] = strings.Trim(string(r.Data), `"`)
	i.mu.Unlock()
	return nil
}

func (i *infomaniak) CleanUp(ctx context.Context, _, value string) error {
	i.mu.Lock()
	rid, ok := i.ids[value]
	delete(i.ids, value)
	i.mu.Unlock()
	if !ok || rid == "" {
		return nil
	}
	id, err := i.domain(ctx)
	if err != nil {
		return wrap("Infomaniak", err)
	}
	return wrap("Infomaniak", i.c.call(ctx, http.MethodDelete, i.base+"/1/domain/"+strconv.FormatInt(id, 10)+"/dns/record/"+url.PathEscape(rid), i.headers(), nil, nil))
}

// ---- CSC (Domain Manager, API v2) ----

// cscStep is the interval between two reads of the state of a zone edit
// (replaced in tests).
var cscStep = 10 * time.Second

// csc: each change is a "zone edit" (POST /zones/edits) that CSC publishes
// later; we wait until it is done.
type csc struct {
	c                         caller
	base, apiKey, token, zone string
}

func (c *csc) headers() map[string]string {
	return map[string]string{"apikey": c.apiKey, "Authorization": "Bearer " + c.token}
}

// propagationDelay: CSC publishes slowly; time left after the end of the
// edit before asking Let's Encrypt for the validation.
func (c *csc) propagationDelay() time.Duration { return 3 * time.Minute }

func (c *csc) edit(ctx context.Context, edit map[string]any) error {
	edit["recordType"] = "TXT"
	var r struct {
		Content struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Links   struct {
				Self   string `json:"self"`
				Status string `json:"status"`
			} `json:"links"`
		} `json:"content"`
	}
	if err := c.c.call(ctx, http.MethodPost, c.base+"/zones/edits", c.headers(),
		map[string]any{"zoneName": c.zone, "edits": []any{edit}}, &r); err != nil {
		return err
	}
	if r.Content.Status != "SUCCESS" {
		return fmt.Errorf("modification refusée (%s %s)", r.Content.Status, r.Content.Message)
	}
	// Edit id: last element of the returned link. The status address is
	// rebuilt on the known base: the token is never sent to an address
	// given by the answer.
	link := r.Content.Links.Status
	if link == "" {
		link = r.Content.Links.Self
	}
	id := link[strings.LastIndex(link, "/")+1:]
	if id == "" || strings.ContainsAny(id, "?#") {
		return errors.New("identifiant de la modification absent de la réponse")
	}
	for {
		var e struct {
			Content struct {
				Status string `json:"status"`
			} `json:"content"`
		}
		if err := c.c.call(ctx, http.MethodGet, c.base+"/zones/edits/status/"+url.PathEscape(id), c.headers(), nil, &e); err != nil {
			return err
		}
		switch e.Content.Status {
		case "COMPLETED", "COMPLETE":
			return nil
		case "FAILED", "PROPAGATING_FAILED", "REJECTED", "CANCELED":
			return fmt.Errorf("modification %s : %s", id, e.Content.Status)
		case "AWAITING_APPROVAL":
			return fmt.Errorf("modification %s en attente d'approbation chez CSC (approbation manuelle à retirer pour ce compte API)", id)
		}
		select {
		case <-time.After(cscStep):
		case <-ctx.Done():
			return fmt.Errorf("modification %s pas terminée : %w", id, ctx.Err())
		}
	}
}

func (c *csc) Present(ctx context.Context, sub, value string) error {
	return wrap("CSC", c.edit(ctx, map[string]any{"action": "ADD", "newKey": sub, "newValue": value, "newTtl": 300}))
}

func (c *csc) CleanUp(ctx context.Context, sub, value string) error {
	return wrap("CSC", c.edit(ctx, map[string]any{"action": "PURGE", "currentKey": sub, "currentValue": value}))
}
