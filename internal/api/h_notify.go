package api

import (
	"encoding/json"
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
	// Status: the deliveries of each channel, on this node.
	Status []notify.ChannelStatus `json:"status"`
}

func (s *Server) notifyView(r *http.Request) (notifyView, error) {
	set, err := s.notify.Settings(r.Context())
	if err != nil {
		return notifyView{}, err
	}
	st, err := s.notify.Status(r.Context())
	return notifyView{Settings: set, Events: notify.EventTypes, Status: st}, err
}

func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	v, err := s.notifyView(r)
	if err != nil {
		s.fail(w, r, err)
		return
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
	// The views carry no secret (only whether one is set), and hide a part of
	// the addresses.
	s.record(r, "settings.update", "notifications", audit.Success, map[string]any{"before": before, "after": out, "secretChanged": out.SecretChanged})
	v, err := s.notifyView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// maskNotifyRow masks the addresses in a row of the settings of the
// notifications (JSON whose "value" is JSON).
func maskNotifyRow(row string) string {
	var m map[string]any
	if json.Unmarshal([]byte(row), &m) != nil {
		return row
	}
	v, _ := m["value"].(string)
	var in any
	if json.Unmarshal([]byte(v), &in) != nil {
		return row
	}
	notify.MaskJSON(in)
	b, _ := json.Marshal(in)
	m["value"] = string(b)
	b, _ = json.Marshal(m)
	return string(b)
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
