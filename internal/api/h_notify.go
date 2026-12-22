package api

import (
	"errors"
	"net/http"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/notify"
)

func (s *Server) registerNotifyRoutes() {
	adm := auth.PermAdmin
	s.handle("GET /settings/notifications", need(adm), s.withNotify(s.getNotify))
	// Secrets and destinations of the alerts: step-up, like the other
	// security-sensitive settings.
	s.handle("PUT /settings/notifications", needStepUp(adm), s.withNotify(s.putNotify))
	// Sends to a saved channel only (local route: works on every node).
	s.handle("POST /settings/notifications/test", need(adm), s.withNotify(s.testNotify))
}

// withNotify answers 404 when the server was built without notifications.
func (s *Server) withNotify(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.notify == nil {
			problem(w, http.StatusNotFound, TNotFound, "Notifications indisponibles sur ce serveur.")
			return
		}
		h(w, r)
	}
}

type notifyView struct {
	Settings notify.Settings    `json:"settings"`
	Events   []notify.EventType `json:"events"`
}

func (s *Server) notifyView(r *http.Request) (notifyView, error) {
	set, err := s.notify.Settings(r.Context())
	return notifyView{Settings: set, Events: notify.EventTypes}, err
}

func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	v, err := s.notifyView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A webhook address is often a secret by itself. An API token never
	// changes these settings (step-up): it does not need it.
	if p := current(r); p == nil || p.Token != nil {
		v.Settings = v.Settings.Masked()
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	var in notify.Input
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	before, _ := s.notify.Settings(r.Context())
	out, err := s.notify.Save(r.Context(), in)
	var verr notify.ValidationError
	if errors.As(err, &verr) {
		s.fail(w, r, auth.ErrValidation(verr))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The views carry no secret (only whether one is set) once the webhook
	// addresses are masked.
	s.record(r, "settings.update", "notifications", audit.Success, map[string]any{"before": before.Masked(), "after": out.Masked()})
	writeJSON(w, http.StatusOK, notifyView{Settings: out, Events: notify.EventTypes})
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ChannelID string `json:"channelId"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	name, err := s.notify.Test(r.Context(), in.ChannelID)
	if errors.Is(err, notify.ErrUnknownChannel) {
		s.fail(w, r, auth.ErrValidation{"channelId": err.Error()})
		return
	}
	res := map[string]any{"ok": err == nil, "error": ""}
	details := map[string]any{"channel": name}
	result := audit.Success
	if err != nil {
		res["error"] = err.Error()
		details["error"] = err.Error()
		result = audit.Failure
	}
	s.record(r, "notify.test", name, result, details)
	writeJSON(w, http.StatusOK, res)
}
