package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/cluster"
	"github.com/prohand/leazone/internal/cluster/repl"
	"github.com/prohand/leazone/internal/notify"
)

// Problem types of the cluster.
const (
	TNotPrimary = "urn:leazone:not-primary"
	TReadOnly   = "urn:leazone:read-only"
)

func init() {
	titles[TNotPrimary] = "Nœud secondaire"
	titles[TReadOnly] = "Configuration en lecture seule"
}

// bufferedWriter holds the response until the change is replicated.
type bufferedWriter struct {
	h      http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedWriter) Header() http.Header         { return b.h }
func (b *bufferedWriter) Write(p []byte) (int, error) { return b.body.Write(p) }
func (b *bufferedWriter) WriteHeader(code int)        { b.status = code }

// failedReader ends a body read before its handler: its error, if any.
type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return 0, io.EOF
}

// clusterWrite runs a config change on the primary only, and answers once
// the change is safe (applied by the secondary or committed at the witness).
func (s *Server) clusterWrite(w http.ResponseWriter, r *http.Request, h http.HandlerFunc) {
	// The whole body first: a client that sends it slowly must not hold the
	// role change below.
	limit := int64(maxBody)
	if r.URL.Path == "/api/v1/restore" {
		limit = maxBackup + 4096
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), failedReader{err}))
	// The node stays primary (and journaling) until the handler has
	// committed: a role change waits for it.
	done, err := s.cluster.BeginWrite()
	if err != nil {
		var np cluster.NotPrimaryError
		if errors.As(err, &np) {
			problemJSON(w, http.StatusConflict, struct {
				Problem
				PrimaryURL string `json:"primaryUrl"`
			}{Problem{Type: TNotPrimary, Title: titles[TNotPrimary], Status: http.StatusConflict, Detail: err.Error()}, np.PrimaryURL})
			return
		}
		problem(w, http.StatusConflict, TReadOnly, err.Error())
		return
	}
	bw := &bufferedWriter{h: http.Header{}, status: http.StatusOK}
	func() {
		defer done() // even if the handler panics: a step-down would wait forever
		h(bw, r)
	}()
	if bw.status < 400 {
		s.cluster.AfterWrite(context.WithoutCancel(r.Context()))
	}
	for k, v := range bw.h {
		w.Header()[k] = v
	}
	w.WriteHeader(bw.status)
	_, _ = w.Write(bw.body.Bytes())
}

func (s *Server) registerClusterRoutes() {
	adm := auth.PermAdmin
	s.handle("GET /cluster", need(auth.PermRead), s.getCluster)
	s.handle("GET /cluster/settings", need(auth.PermRead), s.getClusterSettings)
	s.handle("PUT /cluster/settings", needStepUp(adm), s.putClusterSettings)
	s.handle("POST /cluster/resync", need(adm), s.clusterResync)
	s.handle("POST /cluster/failback", needStepUp(adm), s.clusterFailback)
	s.handle("POST /cluster/promote", needStepUp(adm), s.clusterPromote)
	s.handle("POST /cluster/key", needStepUp(adm), s.changeClusterKey)
	s.handle("DELETE /cluster/key", needStepUp(adm), s.cancelClusterKey)
	s.handle("GET /cluster/conflicts", need(adm), s.listConflicts)
	// A conflict row is written back as is, in any replicated table (users,
	// tokens, second factors, security policy): step-up, like reapply-all.
	// Dismissing drops the only record of a lost change: step-up too.
	s.handle("POST /cluster/conflicts/{id}/reapply", needStepUp(adm), s.reapplyConflict)
	s.handle("DELETE /cluster/conflicts/{id}", needStepUp(adm), s.dismissConflict)
	s.handle("DELETE /cluster/conflicts", needStepUp(adm), s.dismissAllConflicts)
	s.handle("POST /cluster/conflicts/reapply", needStepUp(adm), s.reapplyAllConflicts)
}

var errStandalone = clientError{http.StatusConflict, TConflict, "haute disponibilité non configurée (nœud seul)"}

func (s *Server) getCluster(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "role": "standalone", "writable": true, "nodes": []any{},
			"gaps": []any{}, "history": []any{}, "conflicts": 0})
		return
	}
	writeJSON(w, http.StatusOK, s.cluster.Status(r.Context()))
}

func (s *Server) getClusterSettings(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeJSON(w, http.StatusOK, cluster.DefaultSettings())
		return
	}
	writeJSON(w, http.StatusOK, s.cluster.Settings())
}

func (s *Server) putClusterSettings(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	var in cluster.Settings
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.cluster.SetSettings(r.Context(), in); err != nil {
		var se cluster.SettingsError
		if errors.As(err, &se) {
			s.fail(w, r, auth.ErrValidation(se))
			return
		}
		s.fail(w, r, err)
		return
	}
	s.record(r, "cluster.settings.update", "cluster", audit.Success, map[string]any{"settings": in})
	writeJSON(w, http.StatusOK, s.cluster.Settings())
}

func (s *Server) clusterOp(w http.ResponseWriter, r *http.Request, action string, fn func(context.Context) error) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	if err := fn(context.WithoutCancel(r.Context())); err != nil {
		s.record(r, action, "cluster", audit.Failure, map[string]any{"error": err.Error()})
		s.fail(w, r, clientError{http.StatusConflict, TConflict, err.Error()})
		return
	}
	s.record(r, action, "cluster", audit.Success, nil)
	writeJSON(w, http.StatusOK, s.cluster.Status(r.Context()))
}

func (s *Server) clusterResync(w http.ResponseWriter, r *http.Request) {
	s.clusterOp(w, r, "cluster.resync", func(ctx context.Context) error { return s.cluster.Resync(ctx) })
}

func (s *Server) clusterFailback(w http.ResponseWriter, r *http.Request) {
	s.clusterOp(w, r, "cluster.failback", func(ctx context.Context) error { return s.cluster.Failback(ctx) })
}

func (s *Server) clusterPromote(w http.ResponseWriter, r *http.Request) {
	s.clusterOp(w, r, "cluster.promote", func(ctx context.Context) error { return s.cluster.Promote(ctx) })
}

// changeClusterKey starts a change of the cluster key. The answer comes at once:
// the state of the cluster tells how far it is.
func (s *Server) changeClusterKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		WithoutPeer    bool `json:"withoutPeer"`
		WithoutWitness bool `json:"withoutWitness"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	action := "cluster.key.change"
	if in.WithoutPeer || in.WithoutWitness {
		action = "cluster.key.change_without"
	}
	s.clusterOp(w, r, action, func(ctx context.Context) error {
		return s.cluster.ChangeKey(ctx, in.WithoutPeer, in.WithoutWitness)
	})
}

func (s *Server) cancelClusterKey(w http.ResponseWriter, r *http.Request) {
	s.clusterOp(w, r, "cluster.key.cancel", func(ctx context.Context) error { return s.cluster.CancelKeyChange(ctx) })
}

func (s *Server) listConflicts(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	list, err := s.cluster.Conflicts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i, c := range list {
		if c.Table == "settings" && c.PK == notify.SettingsKey {
			list[i].Row = maskNotifyRow(c.Row)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

// conflictNames names changes for the audit log ("table key (operation)", at
// most 200 of them).
func conflictNames(list []repl.Conflict) []string {
	out := []string{}
	for _, c := range list {
		if len(out) == 200 {
			return append(out, "…")
		}
		out = append(out, c.Table+" "+c.PK+" ("+c.Op+")")
	}
	return out
}

func (s *Server) reapplyConflict(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	ctx, id := context.WithoutCancel(r.Context()), r.PathValue("id")
	details := map[string]any{"id": id}
	if list, err := s.cluster.Conflicts(ctx); err == nil {
		list = slices.DeleteFunc(list, func(c repl.Conflict) bool { return c.ID != id })
		details["changes"] = conflictNames(list)
	}
	if err := s.cluster.Reapply(ctx, id); err != nil {
		details["error"] = err.Error()
		s.record(r, "cluster.conflict.reapply", "cluster", audit.Failure, details)
		s.fail(w, r, clientError{http.StatusConflict, TConflict, err.Error()})
		return
	}
	s.record(r, "cluster.conflict.reapply", "cluster", audit.Success, details)
	writeJSON(w, http.StatusOK, s.cluster.Status(r.Context()))
}

func (s *Server) reapplyAllConflicts(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	before, _ := s.cluster.Conflicts(ctx)
	n, err := s.cluster.ReapplyAll(ctx)
	if err != nil {
		s.record(r, "cluster.conflict.reapply_all", "conflicts", audit.Failure, map[string]any{"error": err.Error()})
		s.fail(w, r, clientError{http.StatusConflict, TConflict, "rien n'a été réappliqué : " + err.Error()})
		return
	}
	// What was pending before and no longer is. The others give an access.
	pending := map[string]bool{}
	for _, c := range before {
		pending[c.ID] = c.Status == "pending"
	}
	left := 0
	after, _ := s.cluster.Conflicts(ctx)
	after = slices.DeleteFunc(after, func(c repl.Conflict) bool {
		if c.Status == "pending" {
			left++
		}
		return !pending[c.ID] || c.Status != "reapplied"
	})
	s.record(r, "cluster.conflict.reapply_all", "conflicts", audit.Success, map[string]any{"count": n, "left": left, "changes": conflictNames(after)})
	writeJSON(w, http.StatusOK, map[string]int{"reapplied": n, "left": left})
}

func (s *Server) dismissAllConflicts(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	n, err := s.cluster.DismissAll(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "cluster.conflict.dismiss_all", "conflicts", audit.Success, map[string]any{"count": n})
	writeJSON(w, http.StatusOK, map[string]int{"dismissed": n})
}

func (s *Server) dismissConflict(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		s.fail(w, r, errStandalone)
		return
	}
	if err := s.cluster.Dismiss(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "cluster.conflict.dismiss", r.PathValue("id"), audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}
