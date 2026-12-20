package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prohand/leazone/internal/devices"
)

// Devices seen on the network: when each MAC took its first lease.

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			s.fail(w, r, clientError{http.StatusBadRequest, TBadRequest, "days : nombre de jours entre 1 et 3650"})
			return
		}
		days = n
	}
	list, err := s.devices.List(r.Context(), time.Now().AddDate(0, 0, -days), devices.MaxList)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.devices.Get(r.Context(), r.PathValue("mac"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if d == nil {
		s.fail(w, r, clientError{http.StatusNotFound, TNotFound, "appareil jamais vu"})
		return
	}
	writeJSON(w, http.StatusOK, d)
}
