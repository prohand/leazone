package api

import (
	"net/http"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/store"
)

// Every open access, for the administrators: taking one away needs no new
// verification, it is what one does in a hurry.

type accessSession struct {
	sessionResp
	UserID   string `json:"userId"`
	Username string `json:"username"`
}

type accessToken struct {
	tokenResp
	UserID   string `json:"userId"`
	Username string `json:"username"`
}

func (s *Server) listAccess(w http.ResponseWriter, r *http.Request) {
	users, err := s.auth.ListUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names := map[string]string{}
	for _, u := range users {
		names[u.ID] = u.Username
	}
	sessions, err := s.auth.AllSessions(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tokens, err := s.auth.AllTokens(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := current(r)
	outS, outT := []accessSession{}, []accessToken{}
	for _, se := range sessions {
		if se.Level == auth.LevelFull {
			outS = append(outS, accessSession{toSession(se, p), se.UserID, names[se.UserID]})
		}
	}
	for _, t := range tokens {
		outT = append(outT, accessToken{toToken(t), t.UserID, names[t.UserID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": outS, "tokens": outT})
}

func (s *Server) revokeAnySession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list, err := s.auth.AllSessions(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, se := range list {
		if se.PublicID == id {
			if err = s.auth.RevokeSessionByPublicID(r.Context(), se.UserID, id); err == nil {
				s.revoked(w, r, "session.revoke", se.UserID, map[string]any{"session": id})
				return
			}
			s.fail(w, r, err)
			return
		}
	}
	s.fail(w, r, store.ErrNotFound)
}

func (s *Server) revokeAnyToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list, err := s.auth.AllTokens(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, t := range list {
		if t.ID == id {
			if err = s.auth.RevokeToken(r.Context(), t.UserID, id); err == nil {
				s.revoked(w, r, "token.revoke", t.UserID, map[string]any{"id": id, "name": t.Name})
				return
			}
			s.fail(w, r, err)
			return
		}
	}
	s.fail(w, r, store.ErrNotFound)
}

func (s *Server) revoked(w http.ResponseWriter, r *http.Request, action, userID string, details map[string]any) {
	target := userID
	if u, err := s.auth.GetUser(r.Context(), userID); err == nil {
		target = u.Username
	}
	s.record(r, action, target, audit.Success, details)
	w.WriteHeader(http.StatusNoContent)
}
