package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/history"
	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/querylog"
)

// HistoryHeader gives the entry of the configuration history that the
// request created: the UI offers to undo it.
const HistoryHeader = "X-Leazone-History"

func (s *Server) registerHistoryRoutes() {
	// Read like the audit log. An undo is a configuration change: on the
	// primary, and with a confirmation of identity when the same change asks
	// for one by hand (see history.Result.StepUp).
	s.handle("GET /history", need(auth.PermAdmin), s.listHistory)
	s.handle("GET /history/{id}", need(auth.PermAdmin), s.getHistory)
	s.handle("POST /history/{id}/undo", need(auth.PermConfigWrite), s.undoHistory)
	s.handle("POST /history/{id}/revert", need(auth.PermConfigWrite), s.revertHistory)
}

type responseHeader struct{}

// tracked marks the writes of a handler as one user action. The audit
// record names it (see record); what a failed handler left is saved too.
func (s *Server) tracked(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.history == nil {
			h(w, r)
			return
		}
		ctx := history.Begin(r.Context(), current(r).actor(), client(r).IP.String())
		ctx = context.WithValue(ctx, responseHeader{}, w.Header())
		defer func() {
			if err := s.history.End(ctx); err != nil {
				s.log.Error("history write failed", append(logAttrs(r), "err", err)...)
			}
		}()
		h(w, r.WithContext(ctx))
	}
}

// remember saves the changes of the request in the history, under the name
// of its audit entry.
func (s *Server) remember(r *http.Request, action, target string) {
	if s.history == nil {
		return
	}
	id, err := s.history.Record(r.Context(), action, target)
	if err != nil {
		// Like the audit log: the change is made, only its trace is missing.
		s.log.Error("history write failed", append(logAttrs(r), "err", err)...)
		return
	}
	if h, ok := r.Context().Value(responseHeader{}).(http.Header); ok && id != "" {
		h.Set(HistoryHeader, id)
	}
}

func (s *Server) listHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	kind := q.Get("kind")
	if _, ok := history.Kinds[kind]; kind != "" && !ok {
		s.fail(w, r, auth.ErrValidation{"kind": "filtre inconnu"})
		return
	}
	items, next, err := s.history.List(r.Context(), history.Query{Limit: limit, Cursor: q.Get("cursor"), Q: q.Get("q"), Kind: kind})
	if errors.Is(err, history.ErrBadCursor) {
		err = auth.ErrValidation{"cursor": err.Error()}
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var nc *string
	if next != "" {
		nc = &next
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "nextCursor": nc})
}

func (s *Server) getHistory(w http.ResponseWriter, r *http.Request) {
	e, changes, err := s.history.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*history.Entry
		Changes []history.Change `json:"changes"`
	}{e, changes})
}

func (s *Server) undoHistory(w http.ResponseWriter, r *http.Request)   { s.undo(w, r, false) }
func (s *Server) revertHistory(w http.ResponseWriter, r *http.Request) { s.undo(w, r, true) }

func (s *Server) undo(w http.ResponseWriter, r *http.Request, revert bool) {
	var in struct {
		DryRun bool   `json:"dryRun"`
		Last   string `json:"last"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p := current(r)
	// Leases of the scopes that go away, read before: their DNS records go
	// with them, as when the scope is deleted by hand.
	before, err := s.dhcp.Conf.Scopes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.history.Undo(r.Context(), history.Request{ID: r.PathValue("id"), Revert: revert, DryRun: in.DryRun, Last: in.Last,
		Elevated: p.Session != nil && s.auth.Elevated(p.Session)})
	if errors.Is(err, history.ErrStepUp) {
		s.elevated(w, p) // answers why
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if in.DryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	s.applyUndone(r, res, before)
	action := history.ActionUndo
	if revert {
		action = history.ActionRevert
	}
	s.record(r, action, res.Target, audit.Success, map[string]any{"entry": r.PathValue("id"), "action": res.Action,
		"count": res.Count, "rows": res.Rows})
	writeJSON(w, http.StatusOK, res)
}

// applyUndone reloads what the rows put back by an undo configure, like the
// handlers of the same changes.
func (s *Server) applyUndone(r *http.Request, res *history.Result, before []*dhcpconf.Scope) {
	ctx := context.WithoutCancel(r.Context())
	touched := func(tables ...string) bool {
		return slices.ContainsFunc(tables, func(t string) bool { return len(res.Tables[t]) > 0 })
	}
	setting := func(key string) bool { _, ok := res.Tables["settings"][key]; return ok }
	for _, sc := range before {
		if exists, ok := res.Tables["dhcp_scopes"][sc.ID]; ok && !exists {
			s.endLeases(ctx, sc, s.boundLeases(sc.ID))
		}
	}
	for id, exists := range res.Tables["block_lists"] {
		if !exists && s.blocking != nil {
			s.blocking.Forget(id)
		}
	}
	if touched("block_lists", "block_rules", "block_policies") || setting("blocking") || setting("blocking_services") || setting("modules") {
		s.reloadBlocking(r)
	}
	if touched("zones", "secondary_zones", "dns_views", "records", "forwarders", "interface_settings", "dhcp_scopes", "dhcp6_scopes") || setting("dns") || setting("modules") {
		s.reloadDNS(r)
	}
	if touched("interface_settings", "vlans", "dhcp_scopes", "dhcp_reservations", "dhcp6_scopes", "dhcp6_reservations") {
		s.reloadDHCP(r)
	}
	if s.blocking != nil && (touched("block_lists") || setting("modules")) {
		if m, err := modules.Get(ctx, s.db); err == nil && m.Blocking {
			s.blocking.Wake() // download the lists that came back
		}
	}
	if setting("logs") && s.qlog != nil {
		if st, err := querylog.LoadSettings(ctx, s.db); err == nil {
			s.qlog.SetSettings(st)
		}
	}
	if setting("dhcpv6") && s.dhcp6 != nil {
		if c, err := dhcp6.Load(ctx, s.db); err == nil {
			s.dhcp6.Apply(c)
		}
	}
}

// boundLeases returns the leases in use of a scope.
func (s *Server) boundLeases(scope string) []dhcpsrv.Lease {
	return slices.DeleteFunc(s.dhcp.Engine.Leases(), func(l dhcpsrv.Lease) bool {
		return l.ScopeID != scope || l.State != dhcpsrv.StateBound
	})
}

// endLeases removes the DNS records of the leases of a scope that goes away.
func (s *Server) endLeases(ctx context.Context, sc *dhcpconf.Scope, leases []dhcpsrv.Lease) {
	if s.dhcp.Engine.Hooks == nil {
		return
	}
	for _, l := range leases {
		s.dhcp.Engine.Hooks.Ended(ctx, sc, l)
	}
}
