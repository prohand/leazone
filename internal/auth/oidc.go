package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

/*
OpenID Connect client: authorization code flow with PKCE (S256), state and
nonce. A login is remembered in the memory of this node for 10 minutes, is
bound to the browser that started it by a random cookie, and is used once.
After a failover the new primary does not know it: the user starts again.
*/

const (
	// SSOTimeout is how long the user has to log in at the provider.
	SSOTimeout = 10 * time.Minute
	// ssoHTTPTimeout bounds each request to the provider.
	ssoHTTPTimeout = 10 * time.Second
	// ssoMaxAnswer bounds each answer of the provider.
	ssoMaxAnswer = 1 << 20
	// ssoDiscoveryTTL is how long the discovery document is kept, and
	// ssoDiscoveryRetry how long a failure is.
	ssoDiscoveryTTL   = 10 * time.Minute
	ssoDiscoveryRetry = 5 * time.Second
	// ssoFreshLeeway: a login asked with prompt=login may be this much older
	// than the request (rounding, slow pages).
	ssoFreshLeeway = 30 * time.Second
)

// asymmetricAlgs are the accepted signatures: never "none" nor an HMAC,
// which anyone who knows the client secret (or a public key) could forge.
var asymmetricAlgs = []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA}

// SSO error codes, shown in plain French by the interface (lib/sso.ts).
const (
	SSOOff             = "off"              // turned off or changed meanwhile
	SSOExpired         = "expired"          // unknown, used or expired login (also after a failover)
	SSOBrowser         = "browser"          // not the browser that started the login
	SSOCancelled       = "cancelled"        // refused by the user or by the provider
	SSOProvider        = "provider"         // error answered by the provider
	SSOUnreachable     = "unreachable"      // provider down, or not trusted (certificate)
	SSOClientRefused   = "client_refused"   // wrong client id or secret
	SSOBadToken        = "bad_token"        // the ID token failed the checks
	SSOGroupsOverage   = "groups_overage"   // Entra ID: too many groups for the token
	SSONotLinked       = "not_linked"       // no local account
	SSODisabled        = "disabled"         // local account disabled
	SSONoAccess        = "no_access"        // no role for these groups
	SSOUsernameTaken   = "username_taken"   // automatic creation: name already used
	SSOBadUsername     = "bad_username"     // automatic creation: unusable name
	SSOOtherName       = "other_name"       // automatic creation: another name was refused before
	SSOUnlinked        = "unlinked"         // automatic creation: the identity had an account
	SSOName            = "name"             // what the user is told for the three names above (see Public)
	SSOWrongAccount    = "wrong_account"    // step-up with another identity
	SSONotFresh        = "not_fresh"        // step-up without a proof of a new login
	SSONoMFA           = "no_mfa"           // step-up without the second factor
	SSOSessionEnded    = "session_ended"    // step-up or link: the session is over
	SSOLinkedElsewhere = "linked_elsewhere" // link: identity of another user
	SSOAlreadyLinked   = "already_linked"   // link: the user already has one
	SSONotPrimary      = "not_primary"      // needs a write, on a read-only node
	SSORateLimited     = "rate_limited"
	SSOInternal        = "internal"
)

// SSOError is a refused login at the provider: a code for the user, a
// detail for the journal (never a token nor a secret).
type SSOError struct {
	Code   string
	Detail string
}

func (e *SSOError) Error() string { return "sso: " + e.Code + " (" + e.Detail + ")" }

// Public is the code for the user. Why a user name is refused would tell which
// accounts exist: only the audit log has it.
func (e *SSOError) Public() string {
	switch e.Code {
	case SSOUsernameTaken, SSOBadUsername, SSOOtherName:
		return SSOName
	case SSOUnlinked:
		return SSONotLinked
	}
	return e.Code
}

func ssoErr(code, format string, a ...any) *SSOError {
	return &SSOError{Code: code, Detail: cleanText(fmt.Sprintf(format, a...), 300)}
}

// cleanText makes a text of the provider safe to store and show.
func cleanText(v string, max int) string {
	return SanitizeName(strings.Map(func(r rune) rune {
		if isControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(v, "")), max)
}

// SSO purposes: a login started for one cannot be used for another.
const (
	SSOLogin  = "login"
	SSOLinkup = "link"
	SSOStepUp = "stepup"
)

// SSOPending is a login under way at the provider.
type SSOPending struct {
	Purpose     string
	Next        string // page to open afterwards (already checked)
	RedirectURI string
	// UserID and SessionHash: the signed-in user (link, step-up). For a
	// login, SessionHash is the session of this browser to replace.
	UserID      string
	SessionHash string

	issuer, clientID string
	nonce, verifier  string
	browserHash      string // hash of the cookie of the browser
	started          time.Time
}

type ssoProvider struct {
	key   string
	at    time.Time
	err   *SSOError
	oidc  *oidc.Provider
	meta  ssoMetadata
	http  *http.Client
	style oauth2.AuthStyle
}

type ssoMetadata struct {
	JWKS        string   `json:"jwks_uri"`
	Algs        []string `json:"id_token_signing_alg_values_supported"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	PKCE        []string `json:"code_challenge_methods_supported"`
	Claims      []string `json:"claims_supported"`
	IssParam    bool     `json:"authorization_response_iss_parameter_supported"`
}

// ssoState is the memory of the SSO client of this node.
type ssoState struct {
	mu      sync.Mutex // changes of the settings
	pending *ceremonyStore[*SSOPending]
	flight  singleflight.Group

	provMu   sync.Mutex
	provider *ssoProvider
}

func newSSOState() *ssoState {
	return &ssoState{pending: newChallengeStore[*SSOPending](SSOTimeout)}
}

// limitBody bounds the answers: the OpenID library reads them whole.
type limitBody struct{ next http.RoundTripper }

func (l limitBody) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "Leazone")
	resp, err := l.next.RoundTrip(r)
	if err == nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, ssoMaxAnswer), resp.Body}
	}
	return resp, err
}

func ssoHTTPClient(ca *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: ssoHTTPTimeout,
		Transport: limitBody{&http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout:    5 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			IdleConnTimeout:        30 * time.Second,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: ca},
		}},
		// The code and the client secret must not follow a redirect to
		// another server.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			first := via[0].URL
			if len(via) >= 3 || req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
				return fmt.Errorf("redirection vers %s://%s refusée", req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}
}

// explainHTTP turns a connection error into a French sentence.
func explainHTTP(err error) string {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var dns *net.DNSError
	var ue *url.Error
	switch {
	case errors.As(err, &unknown):
		return "certificat du fournisseur signé par une autorité inconnue : ajoutez le certificat de votre autorité"
	case errors.As(err, &host):
		return "le certificat du fournisseur ne correspond pas à son adresse"
	case errors.As(err, &invalid):
		return "certificat du fournisseur invalide ou expiré"
	case errors.As(err, &dns):
		return "nom introuvable dans le DNS : " + dns.Name
	case errors.As(err, &ue) && ue.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "le fournisseur ne répond pas (délai dépassé)"
	case errors.As(err, &ue):
		return "connexion au fournisseur impossible : " + ue.Err.Error()
	}
	return ""
}

func httpsURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// discover reads and checks the discovery document of a provider.
func (s *Service) discover(ctx context.Context, issuer, caPEM string) (*ssoProvider, *SSOError) {
	pool, err := CheckCA(caPEM)
	if err != nil {
		return nil, ssoErr(SSOUnreachable, "%s", err)
	}
	p := &ssoProvider{http: ssoHTTPClient(pool)}
	prov, err := oidc.NewProvider(oidc.ClientContext(ctx, p.http), issuer)
	if err != nil {
		var mm *oidc.IssuerMismatchError
		if errors.As(err, &mm) {
			return nil, ssoErr(SSOUnreachable, "le fournisseur annonce l'émetteur « %s » : copiez exactement cette valeur (« / » final compris)", mm.Discovered)
		}
		if msg := explainHTTP(err); msg != "" {
			return nil, ssoErr(SSOUnreachable, "%s", msg)
		}
		// The error holds the answer of the server: not repeated.
		if status, _, ok := strings.Cut(err.Error(), ": "); ok && len(status) < 40 && status[0] >= '3' && status[0] <= '5' {
			return nil, ssoErr(SSOUnreachable, "pas de configuration OpenID Connect à cette adresse (réponse %s)", status)
		}
		return nil, ssoErr(SSOUnreachable, "pas de configuration OpenID Connect lisible à cette adresse")
	}
	if err := prov.Claims(&p.meta); err != nil {
		return nil, ssoErr(SSOUnreachable, "configuration OpenID Connect illisible")
	}
	ep := prov.Endpoint()
	if !httpsURL(ep.AuthURL) || !httpsURL(ep.TokenURL) || !httpsURL(p.meta.JWKS) {
		return nil, ssoErr(SSOUnreachable, "les adresses annoncées par le fournisseur doivent être en https://")
	}
	if len(p.meta.Algs) > 0 && !slices.ContainsFunc(p.meta.Algs, func(a string) bool { return slices.Contains(asymmetricAlgs, a) }) {
		return nil, ssoErr(SSOUnreachable, "le fournisseur ne signe pas les jetons avec une clé publique (%s) : choisissez une clé de signature RSA ou ECDSA (Authentik : « Clé de signature »)",
			strings.Join(p.meta.Algs, ", "))
	}
	// Chosen from the document rather than guessed: a guess sends the code twice.
	switch m := p.meta.AuthMethods; {
	case len(m) == 0 || slices.Contains(m, "client_secret_basic"):
		p.style = oauth2.AuthStyleInHeader
	default:
		p.style = oauth2.AuthStyleInParams
	}
	p.oidc = prov
	return p, nil
}

// provider returns the provider of st, from memory when known.
func (s *Service) provider(ctx context.Context, st SSOSettings) (*ssoProvider, *SSOError) {
	key := st.Issuer + "\n" + st.CAPEM
	cached := func() *ssoProvider {
		s.sso.provMu.Lock()
		defer s.sso.provMu.Unlock()
		p := s.sso.provider
		if p == nil || p.key != key {
			return nil
		}
		ttl := ssoDiscoveryTTL
		if p.err != nil {
			ttl = ssoDiscoveryRetry
		}
		if time.Since(p.at) > ttl {
			return nil
		}
		return p
	}
	if p := cached(); p != nil {
		return p, p.err
	}
	v, _, _ := s.sso.flight.Do(key, func() (any, error) {
		if p := cached(); p != nil {
			return p, nil
		}
		// Shared by several requests: not cancelled with the first one.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ssoHTTPTimeout)
		defer cancel()
		p, serr := s.discover(ctx, st.Issuer, st.CAPEM)
		if serr != nil {
			p = &ssoProvider{err: serr}
		}
		p.key, p.at = key, time.Now()
		s.sso.provMu.Lock()
		s.sso.provider = p
		s.sso.provMu.Unlock()
		return p, nil
	})
	p := v.(*ssoProvider)
	return p, p.err
}

func (s *Service) oauthConfig(st SSOSettings, p *ssoProvider, redirectURI string) (*oauth2.Config, error) {
	c := &oauth2.Config{ClientID: st.ClientID, Endpoint: p.oidc.Endpoint(), RedirectURL: redirectURI, Scopes: st.Scopes}
	c.Endpoint.AuthStyle = p.style
	if st.Secret == "" {
		c.Endpoint.AuthStyle = oauth2.AuthStyleInParams
		return c, nil
	}
	secret, err := s.box.Open(st.Secret, ssoSecretAAD(st.Issuer))
	if err != nil {
		return nil, fmt.Errorf("sso client secret: %w", err)
	}
	c.ClientSecret = string(secret)
	return c, nil
}

func randomToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes(32)) }

// BeginSSO starts a login: it returns the address of the provider to open
// and the value of the cookie that binds the login to this browser.
func (s *Service) BeginSSO(ctx context.Context, p SSOPending, clientIP string) (addr, browser string, err error) {
	st, err := s.SSO(ctx)
	if err != nil {
		return "", "", err
	}
	if !st.Enabled {
		return "", "", ssoErr(SSOOff, "connexion par le fournisseur désactivée")
	}
	prov, serr := s.provider(ctx, st)
	if serr != nil {
		return "", "", serr
	}
	cfg, err := s.oauthConfig(st, prov, p.RedirectURI)
	if err != nil {
		return "", "", err
	}
	browser = randomToken()
	p.issuer, p.clientID = st.Issuer, st.ClientID
	p.nonce, p.verifier, p.browserHash, p.started = randomToken(), oauth2.GenerateVerifier(), hashToken(browser), s.Now()
	owner, user := ipKey(clientIP), ""
	if p.Purpose != SSOLogin {
		owner, user = p.UserID, p.UserID
	}
	state := s.sso.pending.put(owner, "sso", user, &p)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(p.nonce), oauth2.S256ChallengeOption(p.verifier)}
	if p.Purpose == SSOStepUp {
		// The user must log in again, not only have a session over there.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	if st.TrustMFA && len(st.ACRValues) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(st.ACRValues, " ")))
	}
	return cfg.AuthCodeURL(state, opts...), browser, nil
}

// TakeSSO returns the login of a state value, once, for the browser that
// started it.
func (s *Service) TakeSSO(state, browser string) (*SSOPending, *SSOError) {
	c, ok := s.sso.pending.pop(state)
	if !ok {
		return nil, ssoErr(SSOExpired, "connexion inconnue, déjà utilisée ou expirée")
	}
	if browser == "" || subtle.ConstantTimeCompare([]byte(hashToken(browser)), []byte(c.data.browserHash)) != 1 {
		return nil, ssoErr(SSOBrowser, "cookie de connexion absent ou différent")
	}
	return c.data, nil
}

// SSOIdentity is a verified account of the provider.
type SSOIdentity struct {
	Issuer  string
	Subject string
	// Name is the user name proposed by the provider, Label the one shown.
	// Neither identifies anybody: see Issuer and Subject.
	Name   string
	Label  string
	Groups []string
	// Overage: the provider left the groups out (too many of them).
	Overage bool
	// MFA: the provider is trusted for the second factor, and what it says
	// does not contradict it.
	MFA bool
	// Fresh: the user logged in at the provider for this very request.
	Fresh bool
	// trust is the mfaTrust of the settings MFA comes from.
	trust string
}

// username derives a local user name ("Marie.Dupont@corp.fr" -> marie.dupont).
func (id *SSOIdentity) username() (string, bool) {
	name, _, _ := strings.Cut(id.Name, "@")
	return LoginName(name)
}

// flexList reads a claim that is a string or a list of strings.
type flexList []string

func (l *flexList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = flexList{one}
		return nil
	}
	var many []any
	if err := json.Unmarshal(b, &many); err != nil {
		return nil // another type: ignored
	}
	for _, v := range many {
		if str, ok := v.(string); ok {
			*l = append(*l, str)
		}
	}
	return nil
}

// FinishSSO exchanges the code of the provider's answer and verifies the ID
// token: signature (asymmetric only), issuer, audience, authorized party,
// expiry and nonce. iss is the optional parameter of RFC 9207.
func (s *Service) FinishSSO(ctx context.Context, p *SSOPending, code, iss string) (*SSOIdentity, error) {
	st, err := s.SSO(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled || st.Issuer != p.issuer || st.ClientID != p.clientID {
		return nil, ssoErr(SSOOff, "réglages modifiés pendant la connexion")
	}
	prov, serr := s.provider(ctx, st)
	if serr != nil {
		return nil, serr
	}
	if (iss != "" || prov.meta.IssParam) && iss != st.Issuer {
		return nil, ssoErr(SSOBadToken, "réponse d'un autre fournisseur (iss)")
	}
	if code == "" {
		return nil, ssoErr(SSOProvider, "réponse sans code")
	}
	cfg, err := s.oauthConfig(st, prov, p.RedirectURI)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, prov.http), 2*ssoHTTPTimeout)
	defer cancel()
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(p.verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			// Only the standard error code: the answer may repeat the request.
			c := SSOProvider
			if re.ErrorCode == "invalid_client" || re.ErrorCode == "unauthorized_client" || (re.ErrorCode == "" && re.Response.StatusCode == http.StatusUnauthorized) {
				c = SSOClientRefused
			}
			return nil, ssoErr(c, "échange du code refusé : %s %s", re.Response.Status, re.ErrorCode)
		}
		if msg := explainHTTP(err); msg != "" {
			return nil, ssoErr(SSOUnreachable, "%s", msg)
		}
		return nil, ssoErr(SSOProvider, "réponse illisible à l'échange du code")
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, ssoErr(SSOBadToken, "réponse sans ID token")
	}
	algs := asymmetricAlgs
	if len(prov.meta.Algs) > 0 {
		algs = slices.DeleteFunc(slices.Clone(asymmetricAlgs), func(a string) bool { return !slices.Contains(prov.meta.Algs, a) })
	}
	idt, err := prov.oidc.Verifier(&oidc.Config{ClientID: st.ClientID, SupportedSigningAlgs: algs, Now: s.Now}).Verify(ctx, raw)
	if err != nil {
		var exp *oidc.TokenExpiredError
		if errors.As(err, &exp) {
			return nil, ssoErr(SSOBadToken, "ID token expiré : vérifiez l'heure du serveur")
		}
		return nil, ssoErr(SSOBadToken, "ID token refusé : %s", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(p.nonce)) != 1 {
		return nil, ssoErr(SSOBadToken, "ID token d'une autre connexion (nonce)")
	}
	var c struct {
		AZP         string                     `json:"azp"`
		ACR         any                        `json:"acr"`
		AMR         flexList                   `json:"amr"`
		AuthTime    any                        `json:"auth_time"`
		Username    string                     `json:"preferred_username"`
		Email       string                     `json:"email"`
		HasGroups   any                        `json:"hasgroups"`
		ClaimsNames map[string]json.RawMessage `json:"_claim_names"`
	}
	if err := idt.Claims(&c); err != nil {
		return nil, ssoErr(SSOBadToken, "ID token illisible")
	}
	// The token may name other parties: this client must be the one it was
	// issued to.
	if (c.AZP != "" || len(idt.Audience) > 1) && c.AZP != st.ClientID {
		return nil, ssoErr(SSOBadToken, "ID token délivré à une autre application (azp)")
	}
	if idt.Subject == "" || len(idt.Subject) > 255 {
		return nil, ssoErr(SSOBadToken, "ID token sans identifiant (sub)")
	}
	id := &SSOIdentity{Issuer: st.Issuer, Subject: idt.Subject, Name: c.Username, Groups: groupsOf(idt, st.GroupsClaim)}
	if id.Name == "" {
		id.Name = c.Email
	}
	if id.Label = cleanText(id.Name, 100); id.Label == "" {
		id.Label = cleanText(id.Subject, 100)
	}
	_, distributed := c.ClaimsNames[st.GroupsClaim]
	id.Overage = len(id.Groups) == 0 && (distributed || c.HasGroups == true || c.HasGroups == "true")
	acr, _ := c.ACR.(string)
	id.MFA, id.trust = st.providerMFA(acr, c.AMR), st.mfaTrust()
	if at, _ := c.AuthTime.(float64); at > 0 && idt.IssuedAt.Unix() > 0 {
		// Both times come from the provider: no matter if its clock differs
		// from ours. The nonce proves that the token was issued after the start.
		age := idt.IssuedAt.Sub(time.Unix(int64(at), 0))
		id.Fresh = age >= -ssoFreshLeeway && age <= s.Now().Sub(p.started)+ssoFreshLeeway
	}
	return id, nil
}

// groupsOf reads the groups claim: its exact name first, else a path (Keycloak:
// realm_access.roles).
func groupsOf(t *oidc.IDToken, claim string) []string {
	var all map[string]json.RawMessage
	if t.Claims(&all) != nil {
		return nil
	}
	raw, ok := all[claim]
	for !ok {
		head, rest, more := strings.Cut(claim, ".")
		if !more || all[head] == nil {
			return nil
		}
		sub := map[string]json.RawMessage{}
		if json.Unmarshal(all[head], &sub) != nil {
			return nil
		}
		all, claim = sub, rest
		raw, ok = all[claim]
	}
	if bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var l flexList
	_ = json.Unmarshal(raw, &l)
	return l
}

// SSOTest is the result of a check of the provider.
type SSOTest struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings"`
}

// TestSSO checks a provider before it is used: discovery and signing keys.
// No secret is sent: only a real login verifies it.
func (s *Service) TestSSO(ctx context.Context, issuer, caPEM string) (SSOTest, error) {
	t := SSOTest{Warnings: []string{}}
	errs := map[string]string{}
	issuer, caPEM = strings.TrimSpace(issuer), strings.TrimSpace(caPEM)
	if err := CheckIssuer(issuer); err != nil {
		errs["issuer"] = err.Error()
	}
	if _, err := CheckCA(caPEM); err != nil {
		errs["caPem"] = err.Error()
	}
	if len(errs) > 0 {
		return t, ErrValidation(errs)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*ssoHTTPTimeout)
	defer cancel()
	p, serr := s.discover(ctx, issuer, caPEM)
	if serr != nil {
		t.Error = serr.Detail
		return t, nil
	}
	if msg := checkKeys(ctx, p); msg != "" {
		t.Error = msg
		return t, nil
	}
	t.OK = true
	if len(p.meta.PKCE) > 0 && !slices.Contains(p.meta.PKCE, "S256") {
		t.Warnings = append(t.Warnings, "Le fournisseur n'annonce pas PKCE (S256) : la connexion peut échouer.")
	}
	if len(p.meta.Claims) > 0 && !slices.Contains(p.meta.Claims, "auth_time") {
		t.Warnings = append(t.Warnings, "Le fournisseur n'annonce pas l'heure de connexion (auth_time) : les comptes sans mot de passe ni "+
			"second facteur local ne pourront peut-être pas confirmer leur identité pour les actions sensibles.")
	}
	return t, nil
}

// checkKeys reads the signing keys of the provider ("" = fine).
func checkKeys(ctx context.Context, p *ssoProvider) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.meta.JWKS, nil)
	if err != nil {
		return "adresse des clés de signature invalide"
	}
	resp, err := p.http.Do(req)
	if err != nil {
		if msg := explainHTTP(err); msg != "" {
			return "clés de signature : " + msg
		}
		return "clés de signature illisibles"
	}
	defer resp.Body.Close()
	var keys struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
		} `json:"keys"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&keys) != nil {
		return "clés de signature illisibles (réponse " + resp.Status + ")"
	}
	for _, k := range keys.Keys {
		if (k.Kty == "RSA" || k.Kty == "EC" || k.Kty == "OKP") && k.Use != "enc" {
			return ""
		}
	}
	return "le fournisseur ne publie aucune clé de signature : choisissez une clé RSA ou ECDSA (Authentik : « Clé de signature »)"
}
