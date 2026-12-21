package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnsmgr"
)

// ---- zone transfers: who may copy a zone, and secondary zones ----

func (s *Server) putZoneTransfer(w http.ResponseWriter, r *http.Request) {
	var in dnsconf.Transfer
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	old, err := s.dns.Store.Zone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	z, err := s.dns.Store.SetZoneTransfer(r.Context(), old.ID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	s.record(r, "dns.zone.transfer", z.Name, audit.Success, map[string]any{"before": s.transferDetails(r, old.Transfer),
		"after": s.transferDetails(r, z.Transfer)})
	writeJSON(w, http.StatusOK, z)
}

// transferDetails is a transfer rule with the names of its keys.
func (s *Server) transferDetails(r *http.Request, t dnsconf.Transfer) map[string]any {
	keys := make([]string, 0, len(t.Keys))
	for _, id := range t.Keys {
		keys = append(keys, s.tsigName(r, id))
	}
	return map[string]any{"networks": t.Networks, "keys": keys, "notify": t.Notify}
}

// tsigName returns the name of a key ("" = no key).
func (s *Server) tsigName(r *http.Request, id string) string {
	if ks := s.tsigStore(); ks != nil && id != "" {
		if k, err := ks.Get(r.Context(), id); err == nil {
			return k.Name
		}
	}
	return id
}

type secondaryResp struct {
	*dnsconf.SecondaryZone
	Status dnsmgr.SecondaryStatus `json:"status"` // on this node
}

func (s *Server) secondaryResp(z *dnsconf.SecondaryZone) secondaryResp {
	return secondaryResp{z, s.dns.SecondaryStatus(z.ID)}
}

func (s *Server) secondaryDetails(r *http.Request, z *dnsconf.SecondaryZone) map[string]any {
	return map[string]any{"primaries": z.Primaries, "tsigKey": s.tsigName(r, z.TSIGKeyID)}
}

func (s *Server) listSecondaryZones(w http.ResponseWriter, r *http.Request) {
	list, err := s.dns.Store.SecondaryZones(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]secondaryResp, 0, len(list))
	for _, z := range list {
		out = append(out, s.secondaryResp(z))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) getSecondaryZone(w http.ResponseWriter, r *http.Request) {
	z, err := s.dns.Store.SecondaryZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.secondaryResp(z))
}

func (s *Server) createSecondaryZone(w http.ResponseWriter, r *http.Request) {
	var in dnsconf.SecondaryInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	z, err := s.dns.Store.CreateSecondaryZone(r.Context(), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	s.record(r, "dns.secondary.create", z.Name, audit.Success, s.secondaryDetails(r, z))
	writeJSON(w, http.StatusCreated, s.secondaryResp(z))
}

func (s *Server) updateSecondaryZone(w http.ResponseWriter, r *http.Request) {
	var in dnsconf.SecondaryInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	old, err := s.dns.Store.SecondaryZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	z, err := s.dns.Store.UpdateSecondaryZone(r.Context(), old.ID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	details := s.secondaryDetails(r, z)
	details["before"] = s.secondaryDetails(r, old)
	s.record(r, "dns.secondary.update", z.Name, audit.Success, details)
	writeJSON(w, http.StatusOK, s.secondaryResp(z))
}

func (s *Server) deleteSecondaryZone(w http.ResponseWriter, r *http.Request) {
	z, err := s.dns.Store.SecondaryZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.dns.Store.DeleteSecondaryZone(r.Context(), z.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	s.record(r, "dns.secondary.delete", z.Name, audit.Success, s.secondaryDetails(r, z))
	w.WriteHeader(http.StatusNoContent)
}

// refreshSecondaryZone copies the zone again on this node. It answers after
// 20 s at most: a longer copy goes on, and the status says so.
func (s *Server) refreshSecondaryZone(w http.ResponseWriter, r *http.Request) {
	z, err := s.dns.Store.SecondaryZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.dns.RefreshSecondary(ctx, z.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDNS(r)
	resp := s.secondaryResp(z)
	result := audit.Success
	if resp.Status.Error != "" {
		result = audit.Failure
	}
	s.record(r, "dns.secondary.refresh", z.Name, result, map[string]any{"serial": resp.Status.Serial, "error": resp.Status.Error})
	writeJSON(w, http.StatusOK, resp)
}

// maxCopiedRecords bounds an answer of listSecondaryRecords.
const maxCopiedRecords = 5000

func (s *Server) listSecondaryRecords(w http.ResponseWriter, r *http.Request) {
	z, err := s.dns.Store.SecondaryZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limit := maxCopiedRecords
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			s.fail(w, r, dnsconf.Validation{"limit": "nombre attendu"})
			return
		}
		limit = min(n, limit)
	}
	items, total := s.dns.SecondaryRecords(z.ID, r.URL.Query().Get("search"), limit)
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}
