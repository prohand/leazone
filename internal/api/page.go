package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/prohand/leazone/internal/auth"
)

// writePage answers a list, or the part of it asked with offset and limit: a
// script need not read ten thousand lines to find one. total counts the lines
// that match the search. Without them, the whole list as before.
func writePage[T any](s *Server, w http.ResponseWriter, r *http.Request, list []T, text func(T) string) {
	q := r.URL.Query()
	errs := auth.ErrValidation{}
	num := func(name string) int {
		v := q.Get(name)
		if v == "" {
			return 0
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errs[name] = "nombre attendu"
		}
		return n
	}
	offset, limit := num("offset"), num("limit")
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	out := []T{}
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	for _, x := range list {
		if search == "" || text == nil || strings.Contains(strings.ToLower(text(x)), search) {
			out = append(out, x)
		}
	}
	total := len(out)
	out = out[min(offset, total):]
	if limit > 0 {
		out = out[:min(limit, len(out))]
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": total})
}
