package tlsmgr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// Let's Encrypt certificate obtained with the ACME DNS-01 challenge (same
// method as mirador-stack): Leazone adds the "_acme-challenge" TXT record
// at the DNS provider of the public zone through its API, so the server
// does not need to be reachable from the Internet. The certificate is
// renewed automatically 30 days before it expires (a third of its lifetime for
// a short-lived one).

// ACME directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

const (
	acmeConfigKey  = "tls.acme"
	acmeStatusKey  = "tls.acme.status"
	aadACMECreds   = "acme:dns"
	aadACMEAccount = "acme:account"
	// acmeRetryAfter: delay before an automatic renewal tries again after a failure.
	acmeRetryAfter = 6 * time.Hour
	// Bounds of a whole request, see acmeTimeout. The longest is the delay of
	// the automatic retry, so that one never waits for the request before it.
	acmeMinTimeout = 45 * time.Minute
	acmeMaxTimeout = acmeRetryAfter
	maxACMENames   = 10
	// acmeCleanupTimeout bounds the removal of a challenge record (CSC takes
	// up to 15 min): without it a stuck provider would block every request.
	acmeCleanupTimeout = 20 * time.Minute
)

// ACME steps, in order.
const (
	StepAccount     = "account"     // Let's Encrypt account
	StepOrder       = "order"       // certificate order
	StepDNS         = "dns"         // TXT record added at the DNS provider
	StepPropagation = "propagation" // waiting for the TXT record to be published
	StepValidation  = "validation"  // Let's Encrypt checks the TXT record
	StepIssue       = "issue"       // Let's Encrypt signs the certificate
)

// acmeTimeout bounds a whole request. The names are validated one after the
// other, each with a record to add, its publication and its removal: a slow
// provider (CSC) takes up to an hour for each.
func acmeTimeout(c acmeConfig) time.Duration {
	p, _ := newProvider(c.Provider, nil, c.Zone, nil, nil)
	maxWait, _ := waits(c.MaxWait, p)
	change := 2 * time.Minute
	if _, slow := p.(interface{ propagationDelay() time.Duration }); slow {
		change = acmeCleanupTimeout
	}
	d := 10*time.Minute + time.Duration(len(c.Names))*(2*change+maxWait)
	return min(max(d, acmeMinTimeout), acmeMaxTimeout)
}

// ErrACMEBusy is returned when a request is already running.
var ErrACMEBusy = errors.New("une demande de certificat Let's Encrypt est déjà en cours")

// acmeConfig is stored (replicated) in the settings table. Secrets are
// sealed with the data key.
type acmeConfig struct {
	Provider   string            `json:"provider"`
	Zone       string            `json:"zone"`
	Names      []string          `json:"names"`
	Directory  string            `json:"directory,omitempty"`
	MaxWait    int               `json:"maxWait,omitempty"` // seconds, 0 = depends on the provider
	Params     map[string]string `json:"params,omitempty"`  // non-secret fields of the provider
	CredsEnc   string            `json:"credsEnc,omitempty"`
	AccountEnc string            `json:"accountEnc,omitempty"` // PEM key of the ACME account
}

func (c acmeConfig) directory() string {
	if c.Directory == "" {
		return LetsEncrypt
	}
	return c.Directory
}

// ACMESettings is the view of the settings given to the UI (no secret).
type ACMESettings struct {
	Provider         string            `json:"provider"`
	Zone             string            `json:"zone"`
	Names            []string          `json:"names"`
	Directory        string            `json:"directory"`
	MaxWait          int               `json:"maxWait"`
	Params           map[string]string `json:"params"`
	CredentialsSaved bool              `json:"credentialsSaved"`
}

// ACMEInput is what the UI sends. An empty secret keeps the saved one
// (when the provider does not change).
type ACMEInput struct {
	Provider    string            `json:"provider"`
	Zone        string            `json:"zone"`
	Names       []string          `json:"names"`
	Directory   string            `json:"directory"`
	MaxWait     int               `json:"maxWait"`
	Credentials map[string]string `json:"credentials"`
}

// ACMEStatus is the progress of the current request and the result of the
// last one.
type ACMEStatus struct {
	Running     bool       `json:"running"`
	Step        string     `json:"step,omitempty"` // current step, or the one that failed
	StepInfo    string     `json:"stepInfo,omitempty"`
	StepUntil   *time.Time `json:"stepUntil,omitempty"` // end of a wait
	LastAttempt *time.Time `json:"lastAttempt,omitempty"`
	LastSuccess *time.Time `json:"lastSuccess,omitempty"`
	LastError   string     `json:"lastError,omitempty"`
}

// ACMEError is a validation error of a field of the settings.
type ACMEError struct{ Field, Msg string }

func (e ACMEError) Error() string { return e.Msg }

func (m *Manager) loadACME(ctx context.Context) (acmeConfig, error) {
	var c acmeConfig
	_, err := m.db.GetSetting(ctx, acmeConfigKey, &c)
	return c, err
}

// ACMESettings returns the saved settings (zero values when none).
func (m *Manager) ACMESettings(ctx context.Context) (ACMESettings, error) {
	c, err := m.loadACME(ctx)
	if err != nil {
		return ACMESettings{}, err
	}
	s := ACMESettings{Provider: c.Provider, Zone: c.Zone, Names: c.Names, Directory: c.directory(), MaxWait: c.MaxWait,
		Params: c.Params, CredentialsSaved: c.CredsEnc != ""}
	if s.Names == nil {
		s.Names = []string{}
	}
	if s.Params == nil {
		s.Params = map[string]string{}
	}
	return s, nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// cleanName lowercases and checks a DNS name ("*." allowed in front).
func cleanName(n string) (string, bool) {
	n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
	rest := strings.TrimPrefix(n, "*.")
	if rest == "" || len(rest) > 253 {
		return "", false
	}
	labels := strings.Split(rest, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return "", false
		}
	}
	return n, true
}

// challengeSub returns the name of the challenge record relative to the
// zone ("_acme-challenge.dhcp" for dhcp.example.org in example.org).
func challengeSub(name, zone string) (string, error) {
	name = strings.TrimPrefix(strings.ToLower(name), "*.")
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	switch {
	case zone == "":
		return "", errors.New("zone DNS pas réglée")
	case name == zone:
		return "_acme-challenge", nil
	case strings.HasSuffix(name, "."+zone):
		return "_acme-challenge." + strings.TrimSuffix(name, "."+zone), nil
	}
	return "", fmt.Errorf("le nom %s n'appartient pas à la zone %s", name, zone)
}

// SaveACME checks and stores the settings.
func (m *Manager) SaveACME(ctx context.Context, in ACMEInput) (ACMESettings, error) {
	if m.Info().Source == SourceFile {
		return ACMESettings{}, ACMEError{"provider", "le certificat est fourni par fichier dans /data/tls : retirez ces fichiers pour utiliser Let's Encrypt"}
	}
	cur, err := m.loadACME(ctx)
	if err != nil {
		return ACMESettings{}, err
	}
	info := providerInfo(in.Provider)
	if info == nil {
		return ACMESettings{}, ACMEError{"provider", "fournisseur DNS inconnu"}
	}
	zone, ok := cleanName(in.Zone)
	if !ok || strings.HasPrefix(zone, "*.") {
		return ACMESettings{}, ACMEError{"zone", "zone DNS invalide (ex. exemple.fr)"}
	}
	var names []string
	seen := map[string]bool{}
	for _, raw := range in.Names {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		n, ok := cleanName(raw)
		if !ok {
			return ACMESettings{}, ACMEError{"names", fmt.Sprintf("nom invalide : %q", raw)}
		}
		if _, err := challengeSub(n, zone); err != nil {
			return ACMESettings{}, ACMEError{"names", err.Error()}
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return ACMESettings{}, ACMEError{"names", "indiquez au moins un nom (ex. dhcpdns01.exemple.fr)"}
	}
	if len(names) > maxACMENames {
		return ACMESettings{}, ACMEError{"names", fmt.Sprintf("%d noms au maximum", maxACMENames)}
	}
	dir := strings.TrimSpace(in.Directory)
	if dir == "" {
		dir = LetsEncrypt
	}
	if u, err := url.Parse(dir); err != nil || u.Scheme != "https" || u.Host == "" {
		return ACMESettings{}, ACMEError{"directory", "annuaire ACME : adresse https:// attendue"}
	}
	if in.MaxWait != 0 && (in.MaxWait < int(MaxWaitMin/time.Second) || in.MaxWait > int(MaxWaitCeiling/time.Second)) {
		return ACMESettings{}, ACMEError{"maxWait", "attente de publication DNS : entre 10 s et 30 min"}
	}
	// Credentials: the saved ones are kept when the provider does not change.
	old := map[string]string{}
	if cur.Provider == info.Name {
		if old, err = m.acmeCreds(cur); err != nil {
			old = map[string]string{}
		}
	}
	params, secret := map[string]string{}, map[string]string{}
	for _, f := range info.Fields {
		v := strings.TrimSpace(in.Credentials[f.Name])
		if v == "" {
			v = old[f.Name]
		}
		switch {
		case v == "":
			return ACMESettings{}, ACMEError{"credentials." + f.Name, fmt.Sprintf("%s : « %s » obligatoire", info.Title, f.Title)}
		case len(v) > 300 || strings.ContainsAny(v, " \r\n\t\"'"):
			return ACMESettings{}, ACMEError{"credentials." + f.Name, fmt.Sprintf("%s : « %s » invalide", info.Title, f.Title)}
		case f.Choices != nil && !contains(f.Choices, v):
			return ACMESettings{}, ACMEError{"credentials." + f.Name, fmt.Sprintf("%s : « %s » inconnu", info.Title, f.Title)}
		}
		if f.Secret {
			secret[f.Name] = v
		} else {
			params[f.Name] = v
		}
	}
	raw, err := json.Marshal(secret)
	if err != nil {
		return ACMESettings{}, err
	}
	c := acmeConfig{Provider: info.Name, Zone: zone, Names: names, MaxWait: in.MaxWait, Params: params,
		CredsEnc: m.box.Seal(raw, aadACMECreds), AccountEnc: cur.AccountEnc}
	if dir != LetsEncrypt {
		c.Directory = dir
	}
	if c.directory() != cur.directory() {
		c.AccountEnc = "" // another directory: another account
	}
	if err := m.db.PutSetting(ctx, acmeConfigKey, c); err != nil {
		return ACMESettings{}, err
	}
	return m.ACMESettings(ctx)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// acmeCreds returns the provider fields, secrets decrypted.
func (m *Manager) acmeCreds(c acmeConfig) (map[string]string, error) {
	if c.CredsEnc == "" {
		return nil, errors.New("identifiants du fournisseur DNS pas encore saisis")
	}
	out := map[string]string{}
	for k, v := range c.Params {
		out[k] = v
	}
	raw, err := m.box.Open(c.CredsEnc, aadACMECreds)
	if err != nil {
		return nil, fmt.Errorf("identifiants DNS illisibles : %w", err)
	}
	var s map[string]string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("identifiants DNS illisibles : %w", err)
	}
	for k, v := range s {
		out[k] = v
	}
	return out, nil
}

// ACMEStatus returns the progress (this node) and the last result.
func (m *Manager) ACMEStatus(ctx context.Context) ACMEStatus {
	var st ACMEStatus
	_, _ = m.db.GetSetting(ctx, acmeStatusKey, &st)
	m.acmeMu.Lock()
	defer m.acmeMu.Unlock()
	if m.acmeRunning {
		p := m.acmeProgress
		p.Running, p.LastAttempt, p.LastSuccess, p.LastError = true, st.LastAttempt, st.LastSuccess, ""
		return p
	}
	st.Running = false
	return st
}

// StartACME starts a request in the background (on the node that may
// change the configuration: the API calls it on the primary).
func (m *Manager) StartACME(ctx context.Context) error {
	if m.Info().Source == SourceFile {
		return errors.New("le certificat est fourni par fichier dans /data/tls : retirez ces fichiers pour utiliser Let's Encrypt")
	}
	c, err := m.loadACME(ctx)
	if err != nil {
		return err
	}
	if c.Provider == "" || len(c.Names) == 0 || c.CredsEnc == "" {
		return errors.New("enregistrez d'abord les réglages Let's Encrypt")
	}
	m.acmeMu.Lock()
	if m.acmeRunning {
		m.acmeMu.Unlock()
		return ErrACMEBusy
	}
	m.acmeRunning = true
	m.acmeProgress = ACMEStatus{Step: StepAccount}
	base := m.runCtx
	m.acmeMu.Unlock()
	if base == nil {
		base = context.Background()
	}
	go func() {
		defer func() {
			m.acmeMu.Lock()
			m.acmeRunning = false
			m.acmeMu.Unlock()
		}()
		jctx, cancel := context.WithTimeout(base, acmeTimeout(c))
		defer cancel()
		m.runACME(jctx)
	}()
	return nil
}

// WaitACME waits for the end of the running request (tests).
func (m *Manager) WaitACME() {
	for {
		m.acmeMu.Lock()
		r := m.acmeRunning
		m.acmeMu.Unlock()
		if !r {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *Manager) progress(step, info string, until time.Time) {
	m.acmeMu.Lock()
	defer m.acmeMu.Unlock()
	m.acmeProgress.Step, m.acmeProgress.StepInfo, m.acmeProgress.StepUntil = step, info, nil
	if !until.IsZero() {
		m.acmeProgress.StepUntil = &until
	}
}

// errACMEInterrupted ends a request when Leazone stops: not a failure of the
// request, so a renewal does not wait before the next try.
var errACMEInterrupted = errors.New("demande interrompue par l'arrêt de Leazone : relancez-la (un renouvellement reprend seul)")

// runACME does one request and stores its result.
func (m *Manager) runACME(ctx context.Context) {
	start := time.Now()
	c, err := m.loadACME(ctx)
	var chain, keyPEM string
	var account *ecdsa.PrivateKey
	newAccount := false
	if err == nil {
		chain, keyPEM, account, newAccount, err = m.obtain(ctx, c)
	}
	m.acmeMu.Lock()
	step := m.acmeProgress.Step
	m.acmeMu.Unlock()

	// Store the result where the configuration may be written.
	wctx := context.WithoutCancel(ctx)
	if m.beginWrite != nil {
		done, werr := m.beginWrite()
		if werr != nil {
			m.log.Warn("Let's Encrypt: result not stored, this node is no longer primary", "err", werr)
			return
		}
		defer done()
	}
	var st ACMEStatus
	_, _ = m.db.GetSetting(wctx, acmeStatusKey, &st)
	st.LastAttempt, st.Step, st.StepInfo, st.StepUntil, st.LastError = &start, "", "", nil, ""
	if newAccount {
		// Keep the account for the next tries and renewals, even when this one
		// failed: Let's Encrypt limits the new accounts (same directory only).
		if cur, lerr := m.loadACME(wctx); lerr == nil && cur.directory() == c.directory() {
			der, _ := x509.MarshalECPrivateKey(account)
			cur.AccountEnc = m.box.Seal(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), aadACMEAccount)
			if perr := m.db.PutSetting(wctx, acmeConfigKey, cur); perr != nil {
				m.log.Warn("Let's Encrypt: account not stored", "err", perr)
			}
		}
	}
	if err == nil {
		err = m.store(wctx, chain, keyPEM, SourceACME)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			err = errACMEInterrupted
		}
		st.Step, st.LastError = step, err.Error()
		m.log.Warn("Let's Encrypt certificate request failed", "step", step, "err", err)
	} else {
		now := time.Now()
		st.LastSuccess = &now
		info := m.Info()
		m.log.Info("Let's Encrypt certificate obtained", "names", info.DNSNames, "notAfter", info.NotAfter.Format(time.DateOnly))
	}
	if perr := m.db.PutSetting(wctx, acmeStatusKey, st); perr != nil {
		m.log.Warn("Let's Encrypt: status not stored", "err", perr)
	}
	if m.OnACME != nil {
		m.OnACME(wctx, c.Names, err)
	}
}

// account returns the ACME account key (created when there is none).
func (m *Manager) account(c acmeConfig) (key *ecdsa.PrivateKey, created bool, err error) {
	if c.AccountEnc != "" {
		raw, err := m.box.Open(c.AccountEnc, aadACMEAccount)
		if err != nil {
			return nil, false, fmt.Errorf("clé du compte ACME illisible : %w", err)
		}
		b, _ := pem.Decode(raw)
		if b == nil {
			return nil, false, errors.New("clé du compte ACME illisible")
		}
		key, err = x509.ParseECPrivateKey(b.Bytes)
		return key, false, err
	}
	key, err = newKey()
	return key, true, err
}

// obtain runs the ACME exchange: account, order, DNS-01 challenge for each
// name, CSR, certificate chain (PEM). The account is returned with an error
// too once it is registered: the next try must use it again.
func (m *Manager) obtain(ctx context.Context, c acmeConfig) (chain, keyPEM string, account *ecdsa.PrivateKey, created bool, err error) {
	creds, err := m.acmeCreds(c)
	if err != nil {
		return "", "", nil, false, err
	}
	dns, err := newProvider(c.Provider, creds, c.Zone, m.acmeBases, m.acmeDNSClient)
	if err != nil {
		return "", "", nil, false, err
	}
	m.progress(StepAccount, "", time.Time{})
	account, created, err = m.account(c)
	if err != nil {
		return "", "", nil, false, err
	}
	hc := m.acmeHTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	cl := &acme.Client{Key: account, DirectoryURL: c.directory(), HTTPClient: hc, UserAgent: "leazone"}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", "", nil, false, fmt.Errorf("compte ACME : %w", err)
	}
	if account.Curve != elliptic.P384() {
		// An account made up to 1.13.1 gets a new key. If the answer is lost, or
		// the new key not stored, the next request has the old one and registers
		// again: an account carries nothing else.
		if to, err := newKey(); err != nil {
			return "", "", nil, false, err
		} else if err := cl.AccountKeyRollover(ctx, to); err != nil {
			m.log.Warn("Let's Encrypt: account key not changed", "err", err)
		} else {
			account, created = to, true
		}
	}
	m.progress(StepOrder, "", time.Time{})
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(c.Names...))
	if err != nil {
		return "", "", account, created, fmt.Errorf("commande ACME : %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := m.authorize(ctx, cl, dns, c, u); err != nil {
			return "", "", account, created, err
		}
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return "", "", account, created, fmt.Errorf("ACME : commande : %w", err)
	}
	m.progress(StepIssue, "", time.Time{})
	key, err := newKey()
	if err != nil {
		return "", "", account, created, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: strings.TrimPrefix(c.Names[0], "*.")}, DNSNames: c.Names}, key)
	if err != nil {
		return "", "", account, created, err
	}
	ders, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return "", "", account, created, fmt.Errorf("ACME : certificat : %w", err)
	}
	var out bytes.Buffer
	for _, d := range ders {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", account, created, err
	}
	return out.String(), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})), account, created, nil
}

// authorize validates one name with the DNS-01 challenge. The TXT record
// is removed right after, so a name and its wildcard (same record) follow
// one another.
func (m *Manager) authorize(ctx context.Context, cl *acme.Client, dns dnsProvider, c acmeConfig, authzURL string) error {
	z, err := cl.GetAuthorization(ctx, authzURL)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	var ch *acme.Challenge
	for _, x := range z.Challenges {
		if x.Type == "dns-01" {
			ch = x
		}
	}
	if ch == nil {
		return errors.New("ACME : pas de défi DNS-01 proposé")
	}
	value, err := cl.DNS01ChallengeRecord(ch.Token)
	if err != nil {
		return err
	}
	name := z.Identifier.Value
	sub, err := challengeSub(name, c.Zone)
	if err != nil {
		return err
	}
	m.progress(StepDNS, name, time.Time{})
	// Before Present: it can fail after the record was added.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), acmeCleanupTimeout)
		defer cancel()
		if err := dns.CleanUp(cctx, sub, value); err != nil {
			m.log.Warn("Let's Encrypt: challenge record not removed", "name", sub, "err", err)
		}
	}()
	if err := dns.Present(ctx, sub, value); err != nil {
		return err
	}
	maxWait, fixed := waits(c.MaxWait, dns)
	check, step := m.acmeDNSCheck, m.acmeCheckStep
	if m.acmeFixedWait > 0 {
		maxWait, fixed = m.acmeFixedWait, m.acmeFixedWait
	} else if check == nil {
		check = realDNSCheck
	}
	if step == 0 {
		step = checkStep
	}
	report := func(info string, until time.Time) {
		m.progress(StepPropagation, strings.TrimSpace(name+" : "+info), until)
	}
	if err := waitPublication(ctx, check, step, c.Zone, strings.TrimPrefix(name, "*."), value, maxWait, fixed, report); err != nil {
		return err
	}
	m.progress(StepValidation, name, time.Time{})
	if _, err := cl.Accept(ctx, ch); err != nil {
		return fmt.Errorf("ACME : défi refusé : %w", err)
	}
	if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("ACME : validation de %s : %w", name, err)
	}
	return nil
}

// acmeRenewIfNeeded starts a renewal of a Let's Encrypt certificate that
// expires soon, see acmeRenewBefore (not more than once every 6 hours after
// a failure, more often for a short-lived one).
func (m *Manager) acmeRenewIfNeeded(ctx context.Context) {
	info := m.Info()
	if info.Source != SourceACME || time.Until(info.NotAfter) >= info.acmeRenewBefore() {
		return
	}
	var st ACMEStatus
	_, _ = m.db.GetSetting(ctx, acmeStatusKey, &st)
	if st.LastError != "" && st.LastError != errACMEInterrupted.Error() && st.LastAttempt != nil && time.Since(*st.LastAttempt) < min(acmeRetryAfter, info.acmeRenewBefore()/4) {
		return
	}
	m.log.Info("renewing the Let's Encrypt certificate", "notAfter", info.NotAfter.Format(time.DateOnly))
	if err := m.StartACME(ctx); err != nil && !errors.Is(err, ErrACMEBusy) {
		m.log.Warn("Let's Encrypt renewal not started", "err", err)
	}
}
