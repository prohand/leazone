package api

import (
	"net/http"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dnsupdate"
)

// ---- TSIG keys of the dynamic updates (RFC 2136) and zone transfers ----

var errNoTSIG = clientError{http.StatusNotFound, TNotFound, "mises à jour dynamiques non disponibles"}

func (s *Server) tsigStore() *dnsupdate.Store {
	if s.dns == nil {
		return nil
	}
	return s.dns.TSIG
}

func (s *Server) listTSIGKeys(w http.ResponseWriter, r *http.Request) {
	ks := s.tsigStore()
	if ks == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	list, err := ks.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) createTSIGKey(w http.ResponseWriter, r *http.Request) {
	ks := s.tsigStore()
	if ks == nil {
		s.fail(w, r, errNoTSIG)
		return
	}
	var in dnsupdate.KeyInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	k, secret, err := ks.Create(r.Context(), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	s.record(r, "dns.tsig.create", k.Name, audit.Success, map[string]any{"algorithm": k.Algorithm, "usage": k.Usage, "zones": k.Zones,
		"names": k.Names, "types": k.Types})
	// The secret is returned this once only: it is stored encrypted and
	// never read back by the API.
	writeJSON(w, http.StatusCreated, map[string]any{"item": k, "secret": secret})
}

func (s *Server) updateTSIGKey(w http.ResponseWriter, r *http.Request) {
	ks := s.tsigStore()
	if ks == nil {
		s.fail(w, r, errNoTSIG)
		return
	}
	var in dnsupdate.KeyInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	before, _ := ks.Get(r.Context(), r.PathValue("id"))
	k, err := ks.Update(r.Context(), r.PathValue("id"), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	details := map[string]any{"zones": k.Zones, "names": k.Names, "types": k.Types}
	if before != nil {
		details["before"] = map[string]any{"zones": before.Zones, "names": before.Names, "types": before.Types}
	}
	s.record(r, "dns.tsig.update", k.Name, audit.Success, details)
	writeJSON(w, http.StatusOK, k)
}

func (s *Server) deleteTSIGKey(w http.ResponseWriter, r *http.Request) {
	ks := s.tsigStore()
	if ks == nil {
		s.fail(w, r, errNoTSIG)
		return
	}
	k, err := ks.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := ks.Delete(r.Context(), k.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	s.record(r, "dns.tsig.delete", k.Name, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}
