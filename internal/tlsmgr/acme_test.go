package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, dir, log); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	m, err := New(ctx, db, box, log, dir, []string{"leazone.lan"})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestChallengeSub(t *testing.T) {
	for _, c := range []struct{ name, zone, want string }{
		{"example.org", "example.org", "_acme-challenge"},
		{"dhcp.example.org", "example.org", "_acme-challenge.dhcp"},
		{"*.lan.example.org", "example.org.", "_acme-challenge.lan"},
		{"DNS.Example.org", "example.org", "_acme-challenge.dns"},
	} {
		got, err := challengeSub(c.name, c.zone)
		if err != nil || got != c.want {
			t.Errorf("challengeSub(%q, %q) = %q, %v; want %q", c.name, c.zone, got, err, c.want)
		}
	}
	for _, c := range [][2]string{{"dhcp.other.org", "example.org"}, {"badexample.org", "example.org"}, {"a.example.org", ""}} {
		if _, err := challengeSub(c[0], c[1]); err == nil {
			t.Errorf("challengeSub(%q, %q): no error", c[0], c[1])
		}
	}
}

func TestSaveACME(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	in := ACMEInput{Provider: "ovh", Zone: "Example.org.", Names: []string{"dhcp.example.org", " DHCP.example.org ", ""},
		Credentials: map[string]string{"endpoint": "ovh-eu", "applicationKey": "ak", "applicationSecret": "as", "consumerKey": "ck"}}
	for _, bad := range []struct {
		field string
		edit  func(*ACMEInput)
	}{
		{"provider", func(i *ACMEInput) { i.Provider = "nope" }},
		{"zone", func(i *ACMEInput) { i.Zone = "localhost" }},
		{"names", func(i *ACMEInput) { i.Names = nil }},
		{"names", func(i *ACMEInput) { i.Names = []string{"dhcp.other.org"} }},
		{"names", func(i *ACMEInput) { i.Names = []string{"bad name.example.org"} }},
		{"directory", func(i *ACMEInput) { i.Directory = "http://acme.example.org/dir" }},
		{"maxWait", func(i *ACMEInput) { i.MaxWait = 5 }},
		{"credentials.endpoint", func(i *ACMEInput) { i.Credentials = map[string]string{"endpoint": "ovh-xx"} }},
		{"credentials.consumerKey", func(i *ACMEInput) {
			i.Credentials = map[string]string{"endpoint": "ovh-eu", "applicationKey": "ak", "applicationSecret": "as"}
		}},
	} {
		x := in
		bad.edit(&x)
		_, err := m.SaveACME(ctx, x)
		if e, ok := err.(ACMEError); !ok || e.Field != bad.field {
			t.Errorf("want error on %s, got %v", bad.field, err)
		}
	}
	s, err := m.SaveACME(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if s.Zone != "example.org" || len(s.Names) != 1 || s.Names[0] != "dhcp.example.org" || s.Directory != LetsEncrypt ||
		!s.CredentialsSaved || s.Params["applicationKey"] != "ak" || s.Params["applicationSecret"] != "" {
		t.Fatalf("saved settings: %+v", s)
	}
	// Empty secrets keep the saved ones (same provider).
	in.Credentials = map[string]string{"endpoint": "ovh-eu", "applicationKey": "ak2"}
	if _, err := m.SaveACME(ctx, in); err != nil {
		t.Fatal(err)
	}
	c, _ := m.loadACME(ctx)
	creds, err := m.acmeCreds(c)
	if err != nil || creds["applicationKey"] != "ak2" || creds["consumerKey"] != "ck" || creds["applicationSecret"] != "as" {
		t.Fatalf("credentials: %v %v", creds, err)
	}
	// Secrets never stored in clear.
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), `"ck"`) || strings.Contains(string(raw), `"as"`) {
		t.Fatalf("secret in clear: %s", raw)
	}
	// Another provider: the old secrets are not reused.
	if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Names: []string{"example.org"}}); err == nil {
		t.Fatal("desec without token accepted")
	}
}

// fakeACME is a tiny ACME (RFC 8555) server: it does not check the JWS
// signatures, only the flow. A challenge is valid when the fake DNS API has
// a TXT record for its name.
type fakeACME struct {
	t      *testing.T
	srv    *httptest.Server
	txt    func(name string) bool // record visible for this name
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu        sync.Mutex
	accounts  int
	rollovers int
	noChange  bool // refuses a new account key
	names     []string
	valid     map[int]bool
	finalized bool
	leaf      []byte
}

func newFakeACME(t *testing.T, txt func(string) bool) *fakeACME {
	f := &fakeACME{t: t, txt: txt, valid: map[int]bool{}}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake ACME CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &f.caKey.PublicKey, f.caKey)
	f.caCert, _ = x509.ParseCertificate(der)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) url(p string) string { return f.srv.URL + p }

func (f *fakeACME) order() map[string]any {
	ids := []map[string]string{}
	var authz []string
	ready := true
	for i, n := range f.names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
		authz = append(authz, f.url(fmt.Sprintf("/authz/%d", i)))
		ready = ready && f.valid[i]
	}
	st := "pending"
	switch {
	case f.finalized:
		st = "valid"
	case ready:
		st = "ready"
	}
	o := map[string]any{"status": st, "identifiers": ids, "authorizations": authz, "finalize": f.url("/finalize")}
	if f.finalized {
		o["certificate"] = f.url("/cert")
	}
	return o
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("n%d", time.Now().UnixNano()))
	if r.URL.Path == "/dir" {
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": f.url("/nonce"), "newAccount": f.url("/acct"), "newOrder": f.url("/order"),
			"keyChange": f.url("/key-change")})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}
	var jws struct {
		Payload string `json:"payload"`
	}
	_ = json.NewDecoder(r.Body).Decode(&jws)
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch p := r.URL.Path; {
	case p == "/acct":
		f.accounts++
		w.Header().Set("Location", f.url("/acct/1"))
		reply(http.StatusCreated, map[string]any{"status": "valid"})
	case p == "/key-change":
		if f.noChange {
			reply(http.StatusForbidden, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized"})
			return
		}
		f.rollovers++
		reply(http.StatusOK, map[string]any{"status": "valid"})
	case p == "/order":
		var in struct {
			Identifiers []struct{ Value string } `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &in)
		f.names, f.valid, f.finalized = nil, map[int]bool{}, false
		for _, id := range in.Identifiers {
			f.names = append(f.names, id.Value)
		}
		w.Header().Set("Location", f.url("/order/1"))
		reply(http.StatusCreated, f.order())
	case p == "/order/1":
		reply(http.StatusOK, f.order())
	case strings.HasPrefix(p, "/authz/"), strings.HasPrefix(p, "/chall/"):
		var i int
		fmt.Sscanf(p[strings.LastIndex(p, "/")+1:], "%d", &i)
		if i >= len(f.names) {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(f.names[i], "*.")
		if strings.HasPrefix(p, "/chall/") {
			if !f.txt(name) {
				reply(http.StatusForbidden, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT for " + name})
				return
			}
			f.valid[i] = true
		}
		st := map[bool]string{true: "valid", false: "pending"}[f.valid[i]]
		ch := map[string]any{"type": "dns-01", "url": f.url(fmt.Sprintf("/chall/%d", i)), "token": fmt.Sprintf("token%d", i), "status": st}
		if strings.HasPrefix(p, "/chall/") {
			reply(http.StatusOK, ch)
			return
		}
		reply(http.StatusOK, map[string]any{"status": st, "identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(f.names[i], "*.")},
			"wildcard": strings.HasPrefix(f.names[i], "*."), "challenges": []any{ch}})
	case p == "/finalize":
		var in struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &in)
		der, _ := base64.RawURLEncoding.DecodeString(in.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			reply(http.StatusBadRequest, map[string]any{"type": "urn:ietf:params:acme:error:badCSR", "detail": err.Error()})
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		f.leaf, _ = x509.CreateCertificate(rand.Reader, tpl, f.caCert, csr.PublicKey, f.caKey)
		f.finalized = true
		w.Header().Set("Location", f.url("/order/1"))
		reply(http.StatusOK, f.order())
	case p == "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: f.leaf})
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})
	default:
		http.NotFound(w, r)
	}
}

// fakeDeSEC records the TXT records set through the deSEC API.
type fakeDeSEC struct {
	mu      sync.Mutex
	records map[string][]string
	calls   int
}

func (d *fakeDeSEC) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != "/domains/example.org/rrsets/" || r.Header.Get("Authorization") != "Token secret-token" {
			t.Errorf("unexpected deSEC call: %s %s %s", r.Method, r.URL.Path, r.Header.Get("Authorization"))
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		var in []struct {
			Subname string   `json:"subname"`
			Records []string `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		d.mu.Lock()
		defer d.mu.Unlock()
		d.calls++
		for _, rr := range in {
			d.records[rr.Subname] = rr.Records
		}
		w.WriteHeader(http.StatusOK)
	})
}

func (d *fakeDeSEC) has(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	sub, _ := challengeSub(name, "example.org")
	return len(d.records[sub]) == 1 && len(d.records[sub][0]) > 2
}

func TestACMEIssueAndRenew(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	dns := &fakeDeSEC{records: map[string][]string{}}
	dnsSrv := httptest.NewServer(dns.handler(t))
	defer dnsSrv.Close()
	ca := newFakeACME(t, dns.has)
	m.acmeHTTP = ca.srv.Client()
	m.acmeBases = map[string]string{"desec": dnsSrv.URL}
	m.acmeFixedWait = time.Millisecond
	var audited []error
	m.OnACME = func(_ context.Context, _ []string, err error) { audited = append(audited, err) }

	if err := m.StartACME(ctx); err == nil {
		t.Fatal("request started without settings")
	}
	if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Directory: ca.url("/dir"),
		Names: []string{"dhcp.example.org", "*.lan.example.org", "lan.example.org"}, Credentials: map[string]string{"token": "secret-token"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.StartACME(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.StartACME(ctx); err != ErrACMEBusy {
		m.WaitACME()
		if st := m.ACMEStatus(ctx); st.LastSuccess == nil { // finished very fast: fine
			t.Fatalf("second start: %v", err)
		}
	}
	m.WaitACME()
	st := m.ACMEStatus(ctx)
	if st.Running || st.LastError != "" || st.LastSuccess == nil || st.LastAttempt == nil {
		t.Fatalf("status: %+v", st)
	}
	info := m.Info()
	if info.Source != SourceACME || strings.Join(info.DNSNames, ",") != "dhcp.example.org,*.lan.example.org,lan.example.org" {
		t.Fatalf("certificate: %+v", info)
	}
	// Challenge records removed.
	for sub, rr := range dns.records {
		if len(rr) != 0 {
			t.Errorf("record %s left: %v", sub, rr)
		}
	}
	if info.Key != "ECDSA P-384" {
		t.Errorf("certificate key: %s", info.Key)
	}
	c, _ := m.loadACME(ctx)
	if a, _, err := m.account(c); err != nil || a.Curve != elliptic.P384() || ca.rollovers != 0 {
		t.Errorf("new account: %v, %d key changes", err, ca.rollovers)
	}
	if c.AccountEnc == "" || ca.accounts != 1 {
		t.Fatalf("account not stored (%d registrations)", ca.accounts)
	}
	if len(audited) != 1 || audited[0] != nil {
		t.Fatalf("audit: %v", audited)
	}

	// Survives a restart, as a Let's Encrypt certificate.
	m2, err := New(ctx, m.db, m.box, m.log, t.TempDir(), nil)
	if err != nil || m2.Info().Source != SourceACME || m2.Info().Fingerprint != info.Fingerprint {
		t.Fatalf("restart: %v %+v", err, m2.Info())
	}

	// Not due for renewal: nothing happens.
	m.acmeRenewIfNeeded(ctx)
	m.WaitACME()
	if m.Info().Fingerprint != info.Fingerprint {
		t.Fatal("renewed too early")
	}
	// Due: renewed with the same account.
	m.mu.Lock()
	m.info.NotBefore, m.info.NotAfter = time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour)
	m.mu.Unlock()
	m.acmeRenewIfNeeded(ctx)
	m.WaitACME()
	if m.Info().Fingerprint == info.Fingerprint || ca.accounts != 2 {
		// The fake server answers "created" for an existing key too; a
		// second registration with the stored key is expected.
		t.Fatalf("not renewed: %+v (%d registrations)", m.Info(), ca.accounts)
	}
	c2, _ := m.loadACME(ctx)
	if c2.AccountEnc != c.AccountEnc {
		t.Fatal("account key changed on renewal")
	}
	var n int
	_ = m.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM certificates`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d certificates stored, want 1", n)
	}
}

func TestACMEFailure(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	dns := &fakeDeSEC{records: map[string][]string{}}
	dnsSrv := httptest.NewServer(dns.handler(t))
	defer dnsSrv.Close()
	ca := newFakeACME(t, func(string) bool { return false }) // record never seen
	m.acmeHTTP = ca.srv.Client()
	m.acmeBases = map[string]string{"desec": dnsSrv.URL}
	m.acmeFixedWait = time.Millisecond
	if _, err := m.SaveACME(ctx, ACMEInput{Provider: "desec", Zone: "example.org", Directory: ca.url("/dir"),
		Names: []string{"dhcp.example.org"}, Credentials: map[string]string{"token": "secret-token"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.StartACME(ctx); err != nil {
		t.Fatal(err)
	}
	m.WaitACME()
	st := m.ACMEStatus(ctx)
	if st.LastError == "" || st.Step != StepValidation || st.LastSuccess != nil {
		t.Fatalf("status: %+v", st)
	}
	if !m.SelfSigned() {
		t.Fatal("certificate replaced after a failure")
	}
	if len(dns.records["_acme-challenge.dhcp"]) != 0 {
		t.Fatal("challenge record left after a failure")
	}
}

func TestWaitPublication(t *testing.T) {
	ctx := context.Background()
	tries := 0
	check := func(context.Context, string, string, string) (int, int, error) {
		tries++
		return min(tries-1, 2), 2, nil
	}
	var infos []string
	report := func(info string, _ time.Time) { infos = append(infos, info) }
	if err := waitPublication(ctx, check, time.Millisecond, "example.org", "a.example.org", "v", time.Second, time.Second, report); err != nil {
		t.Fatal(err)
	}
	if tries != 3 || infos[len(infos)-1] != "visible sur 2/2 serveurs DNS" {
		t.Fatalf("tries %d, infos %v", tries, infos)
	}
	// Check impossible: fixed delay.
	failing := func(context.Context, string, string, string) (int, int, error) { return 0, 0, fmt.Errorf("blocked") }
	start := time.Now()
	if err := waitPublication(ctx, failing, time.Millisecond, "example.org", "a.example.org", "v", time.Second, 20*time.Millisecond, report); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 20*time.Millisecond {
		t.Fatal("fixed delay not waited")
	}
}

// partialDNS adds the record, then fails (OVH: record added, refresh refused).
type partialDNS struct {
	records map[string]bool
	bounded bool // CleanUp has a deadline
}

func (p *partialDNS) Present(_ context.Context, _, value string) error {
	p.records[value] = true
	return errors.New("refresh refused")
}

func (p *partialDNS) CleanUp(ctx context.Context, _, value string) error {
	_, p.bounded = ctx.Deadline()
	delete(p.records, value)
	return nil
}

// The challenge record is removed even when adding it failed half-way, and
// its removal cannot last forever.
func TestACMECleanUpAfterPartialPresent(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t)
	ca := newFakeACME(t, func(string) bool { return false })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cl := &acme.Client{Key: key, DirectoryURL: ca.url("/dir"), HTTPClient: ca.srv.Client()}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs("dhcp.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	dns := &partialDNS{records: map[string]bool{}}
	if err := m.authorize(ctx, cl, dns, acmeConfig{Zone: "example.org"}, order.AuthzURLs[0]); err == nil {
		t.Fatal("no error")
	}
	if len(dns.records) != 0 || !dns.bounded {
		t.Fatalf("records left: %v, bounded: %v", dns.records, dns.bounded)
	}
}

// Renewal and warning delays follow the lifetime of the certificate.
func TestACMERenewalDelays(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Now()
	for _, c := range []struct{ life, renew, warn time.Duration }{
		{90 * day, 30 * day, 14 * day},
		{45 * day, 15 * day, 180 * time.Hour},
		{day, 8 * time.Hour, 4 * time.Hour},
	} {
		i := Info{Source: SourceACME, NotBefore: now, NotAfter: now.Add(c.life)}
		if r, w := i.acmeRenewBefore(), i.WarnBefore(); r != c.renew || w != c.warn {
			t.Errorf("%s: renewed %s before, warned %s before", c.life, r, w)
		}
	}
	if w := (Info{Source: SourceImport, NotBefore: now, NotAfter: now.Add(30 * day)}).WarnBefore(); w != 14*day {
		t.Errorf("imported: %s", w)
	}
}

// The names are validated one after the other: the time given to a request
// follows their number, up to a bound.
func TestACMETimeout(t *testing.T) {
	names := func(n int) []string { return make([]string, n) }
	for _, c := range []struct {
		conf acmeConfig
		want time.Duration
	}{
		{acmeConfig{Provider: "desec", Names: names(1)}, acmeMinTimeout},
		{acmeConfig{Provider: "ovh", Names: names(10)}, 80 * time.Minute},
		{acmeConfig{Provider: "csc", Names: names(1)}, 70 * time.Minute},
		{acmeConfig{Provider: "csc", Names: names(3)}, 190 * time.Minute},
		{acmeConfig{Provider: "csc", Names: names(10)}, acmeMaxTimeout},
		{acmeConfig{Provider: "desec", MaxWait: 1800, Names: names(2)}, 78 * time.Minute},
	} {
		if got := acmeTimeout(c.conf); got != c.want {
			t.Errorf("%s, %d names: %s, want %s", c.conf.Provider, len(c.conf.Names), got, c.want)
		}
	}
}
