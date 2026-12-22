package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/backup"
)

func (s *Server) registerBackupRoutes() {
	s.handle("POST /backup", needStepUp(auth.PermAdmin), s.createBackup)
	s.handle("POST /restore", needStepUp(auth.PermAdmin), s.restoreBackup)
	s.handle("GET /backups", need(auth.PermAdmin), s.listBackups)
	s.handle("GET /backups/{name}", needStepUp(auth.PermAdmin), s.getBackup)

	// Copies outside the server. Step-up: they send the backups and use
	// saved secrets.
	adm, sensitive := need(auth.PermAdmin), needStepUp(auth.PermAdmin)
	s.handle("GET /backup/destinations", adm, s.withOffsite(s.listDestinations))
	s.handle("POST /backup/destinations", sensitive, s.withOffsite(s.saveDestination))
	s.handle("PUT /backup/destinations/{id}", sensitive, s.withOffsite(s.saveDestination))
	s.handle("DELETE /backup/destinations/{id}", sensitive, s.withOffsite(s.deleteDestination))
	// Local route: a secondary node must be able to check its own access
	// (network, mounted folder) before it has to take over.
	s.handle("POST /backup/destinations/test", sensitive, s.withOffsite(s.testDestination))
	s.handle("POST /backup/destinations/{id}/send", sensitive, s.withOffsite(s.sendDestination))
	s.handle("GET /backup/destinations/{id}/files", adm, s.withOffsite(s.listDestinationFiles))
	s.handle("GET /backup/destinations/{id}/files/{name}", sensitive, s.withOffsite(s.getDestinationFile))
}

// backupErr maps backup errors to problems.
func (s *Server) backupErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, backup.ErrShort):
		s.fail(w, r, auth.ErrValidation{"password": err.Error()})
	case errors.Is(err, backup.ErrPassword):
		s.fail(w, r, auth.ErrValidation{"password": err.Error()})
	case errors.Is(err, backup.ErrOldFormat):
		s.fail(w, r, auth.ErrValidation{"acceptOldFormat": err.Error()})
	case errors.Is(err, backup.ErrFormat), errors.Is(err, backup.ErrNewerSchema), errors.Is(err, backup.ErrNoAdmin):
		s.fail(w, r, auth.ErrValidation{"content": err.Error()})
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	data, err := s.backup.Create(r.Context(), in.Password)
	if err != nil {
		s.backupErr(w, r, err)
		return
	}
	s.record(r, "backup.create", s.cfg.NodeName, audit.Success, map[string]any{"bytes": len(data)})
	name := "leazone-backup-" + time.Now().Format("20060102-1504") + ".yaml"
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(data)
}

// maxBackup is the largest backup accepted for a restore.
const maxBackup = 32 << 20

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Content  string `json:"content"`
		DryRun   bool   `json:"dryRun"`
		// See backup.RestoreOptions.
		KeepTokens      bool `json:"keepTokens"`
		AcceptOldFormat bool `json:"acceptOldFormat"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBackup+4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.fail(w, r, clientError{http.StatusBadRequest, TBadRequest, "JSON invalide ou fichier trop gros (32 Mo maximum)"})
		return
	}
	// Restoring takes a while (Argon2id, many rows): do not stop half way
	// if the browser goes away.
	ctx := context.WithoutCancel(r.Context())
	res, err := s.backup.RestoreWith(ctx, []byte(in.Content), in.Password,
		backup.RestoreOptions{DryRun: in.DryRun, KeepTokens: in.KeepTokens, AcceptOldFormat: in.AcceptOldFormat})
	if err != nil {
		s.backupErr(w, r, err)
		return
	}
	if !in.DryRun {
		if s.afterRestore != nil {
			s.afterRestore(ctx)
		}
		s.record(r, "backup.restore", res.Node, audit.Success, map[string]any{"createdAt": res.CreatedAt,
			"version": res.Version, "tables": res.Tables, "users": res.Users, "tsigKeys": res.TSIGKeys, "tsigScopes": res.TSIGScopes,
			"settings": res.Settings, "transfers": res.Transfers, "tokens": res.Tokens, "revokedTokens": res.RevokedTokens, "oldFormat": res.OldFormat})
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	files, err := backup.ListAuto(s.cfg.DataDir)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.sys.BackupPassword(r.Context()) != "", "items": files})
}

func (s *Server) getBackup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !backup.ValidAutoName(name) {
		problem(w, http.StatusNotFound, TNotFound, "")
		return
	}
	data, err := os.ReadFile(filepath.Join(backup.AutoDir(s.cfg.DataDir), name))
	if err != nil {
		problem(w, http.StatusNotFound, TNotFound, "")
		return
	}
	s.record(r, "backup.download", name, audit.Success, nil)
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(data)
}
