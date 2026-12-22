package api

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
)

// First start: while no account exists, the web interface asks for the
// setup code (printed once per start in "docker logs") and creates the
// first admin account, or joins a cluster. Whoever reaches the port before
// the administrator cannot take the server without that code.

// Setup states reported by GET /auth/session and GET /setup.
const (
	setupRequired = "setup_required"
	// clusterSyncing: a node that joined a cluster and waits for the
	// accounts of the primary.
	clusterSyncing = "cluster_syncing"
)

func (s *Server) registerSetupRoutes() {
	s.handle("GET /setup", pub, s.getSetup)
	s.handle("POST /setup/admin", pub, s.setupAdmin)
	s.handle("POST /setup/join", pub, s.setupJoin)
}

// setupState returns setupRequired, clusterSyncing or "" (accounts exist).
func (s *Server) setupState(ctx context.Context) (string, error) {
	if s.hasUsers.Load() {
		return "", nil
	}
	n, err := s.auth.UserCount(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		s.hasUsers.Store(true)
		return "", nil
	}
	if s.cluster != nil {
		return clusterSyncing, nil
	}
	if s.setupCode == "" {
		return "", nil
	}
	return setupRequired, nil
}

func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) {
	st, err := s.setupState(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if st == "" {
		st = "done"
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": st})
}

// NormalizeSetupCode removes spaces and dashes and ignores case.
func NormalizeSetupCode(c string) string {
	c = strings.ToUpper(c)
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '\t':
			return -1
		case '0': // the code has no digit 0 or 1
			return 'O'
		case '1':
			return 'I'
		}
		return r
	}, c)
}

// errSetupDone: the first account already exists.
var errSetupDone = clientError{http.StatusConflict, TConflict, "L'installation est déjà faite : connectez-vous."}

// beginSetup checks that the setup is still open and the code is right.
// The caller holds s.setupMu.
func (s *Server) beginSetup(r *http.Request, code string) error {
	st, err := s.setupState(r.Context())
	if err != nil {
		return err
	}
	if st != setupRequired {
		return errSetupDone
	}
	// Same per-client counter as the logins: a client cannot try codes
	// faster than passwords.
	key := auth.IPKey(client(r).IP.String())
	release, err := s.auth.GuardEnter(r.Context(), key)
	if err != nil {
		return err
	}
	defer release()
	want := NormalizeSetupCode(s.setupCode)
	if subtle.ConstantTimeCompare([]byte(NormalizeSetupCode(code)), []byte(want)) != 1 {
		if err := s.auth.GuardFail(r.Context(), key); err != nil {
			return err
		}
		s.audit.RecordAnonymous(r.Context(), audit.Entry{IP: client(r).IP.String(), Action: "setup.code.failure", Result: audit.Failure})
		return auth.ErrValidation{"code": "Code incorrect. Il est affiché dans les journaux : docker logs leazone"}
	}
	return s.auth.GuardReset(r.Context(), key)
}

func (s *Server) setupAdmin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code     string `json:"code"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if err := s.beginSetup(r, in.Code); err != nil {
		s.fail(w, r, err)
		return
	}
	u, err := s.auth.CreateUser(r.Context(), in.Username, auth.RoleAdmin, in.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.hasUsers.Store(true)
	s.recordAs(r, u.Username, "user.create", u.Username, audit.Success, map[string]any{"role": "admin", "firstStart": true})
	m, err := s.auth.MFA(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.startSession(w, r, u, s.auth.LoginLevel(u, m), "password")
}

func (s *Server) setupJoin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code     string `json:"code"`
		JoinCode string `json:"joinCode"`
		NodeName string `json:"nodeName"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if err := s.beginSetup(r, in.Code); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.sys.JoinCluster(r.Context(), in.JoinCode, in.NodeName)
	if err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.recordAs(r, "", "cluster.join", res.Peer, audit.Success, map[string]any{"address": res.Address})
	writeJSON(w, http.StatusOK, res)
	s.restartSoon()
}
