package api

import (
	"errors"
	"net/http"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/offsite"
)

// withOffsite answers 404 when the server was built without destinations.
func (s *Server) withOffsite(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.offsite == nil {
			problem(w, http.StatusNotFound, TNotFound, "Copies de sauvegarde indisponibles sur ce serveur.")
			return
		}
		h(w, r)
	}
}

func (s *Server) offsiteErr(w http.ResponseWriter, r *http.Request, err error) {
	var verr offsite.ValidationError
	var remote offsite.RemoteError
	switch {
	case errors.As(err, &verr):
		s.fail(w, r, auth.ErrValidation(verr))
	case errors.Is(err, offsite.ErrNotFound), errors.Is(err, offsite.ErrMissing):
		problem(w, http.StatusNotFound, TNotFound, err.Error())
	case errors.Is(err, offsite.ErrBusy), errors.Is(err, offsite.ErrNoPassword):
		problem(w, http.StatusConflict, TConflict, err.Error())
	case errors.As(err, &remote):
		problem(w, http.StatusBadGateway, TUpstream, err.Error())
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) listDestinations(w http.ResponseWriter, r *http.Request) {
	items, err := s.offsite.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "sends": s.offsite.Sends(), "autoBackup": s.sys.BackupPassword(r.Context()) != ""})
}

// destinationDetails is the audit record of a destination: no secret, no
// long certificate.
func destinationDetails(v offsite.View) map[string]any {
	d := map[string]any{"type": v.Type, "name": v.Name, "enabled": v.Enabled, "keep": v.Keep}
	switch v.Type {
	case offsite.TypeS3:
		d["endpoint"], d["region"], d["bucket"], d["prefix"], d["accessKey"], d["customCA"] = v.Endpoint, v.Region, v.Bucket, v.Prefix, v.AccessKey, v.CA != ""
	case offsite.TypeSFTP:
		d["host"], d["port"], d["user"], d["path"], d["hostKey"] = v.Host, v.Port, v.User, v.Path, v.Fingerprint
	default:
		d["path"] = v.Path
	}
	return d
}

func (s *Server) saveDestination(w http.ResponseWriter, r *http.Request) {
	var in offsite.Input
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	v, err := s.offsite.Save(r.Context(), id, in)
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	status, action := http.StatusOK, "backup.destination.update"
	if id == "" {
		status, action = http.StatusCreated, "backup.destination.create"
	}
	details := destinationDetails(v)
	details["secretChanged"] = in.Secret != ""
	s.record(r, action, v.Name, audit.Success, details)
	writeJSON(w, status, v)
}

func (s *Server) deleteDestination(w http.ResponseWriter, r *http.Request) {
	name, err := s.offsite.Delete(r.Context(), r.PathValue("id"))
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	s.record(r, "backup.destination.delete", name, audit.Success, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testDestination(w http.ResponseWriter, r *http.Request) {
	var in offsite.Input
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	res, name, err := s.offsite.Test(r.Context(), in.ID, in)
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	details, result := map[string]any{"type": in.Type}, audit.Success
	if in.Type == offsite.TypeSFTP {
		details["host"] = in.Host
	}
	if !res.OK {
		details["error"], result = res.Error, audit.Failure
	}
	s.record(r, "backup.destination.test", name, result, details)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) sendDestination(w http.ResponseWriter, r *http.Request) {
	name, err := s.offsite.SendNow(r.Context(), r.PathValue("id"))
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	s.record(r, "backup.destination.send", name, audit.Success, nil)
	w.WriteHeader(http.StatusAccepted) // the result is in the state of the destination
}

func (s *Server) listDestinationFiles(w http.ResponseWriter, r *http.Request) {
	files, err := s.offsite.Files(r.Context(), r.PathValue("id"))
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": files})
}

func (s *Server) getDestinationFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := s.offsite.Read(r.Context(), r.PathValue("id"), name)
	if err != nil {
		s.offsiteErr(w, r, err)
		return
	}
	s.record(r, "backup.download", name, audit.Success, map[string]any{"destination": r.PathValue("id")})
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`) // name checked by Read
	_, _ = w.Write(data)
}
