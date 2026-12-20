package api

import (
	"net/http"

	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/update"
	"github.com/prohand/leazone/internal/version"
)

// New release check: the state of the last daily check and a button to ask
// now. Nothing is installed: the admin updates the image as usual.

func (s *Server) registerUpdateRoutes() {
	adm := auth.PermAdmin
	s.handle("GET /system/update", need(adm), s.getUpdate)
	s.handle("POST /system/update/check", need(adm), s.checkUpdate)
}

func (s *Server) updateState() update.State {
	if s.update == nil {
		return update.State{Current: version.Version}
	}
	return s.update.State()
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.updateState())
}

func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	if s.update == nil {
		writeJSON(w, http.StatusOK, s.updateState())
		return
	}
	writeJSON(w, http.StatusOK, s.update.Check(r.Context()))
}
