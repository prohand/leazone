package api

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

// acceptsGzip reads the Accept-Encoding header: gzip (or "*") is listed,
// with a weight other than 0. Nothing is compressed without the header.
func acceptsGzip(r *http.Request) bool {
	star := false
	for _, item := range strings.Split(strings.Join(r.Header.Values("Accept-Encoding"), ","), ",") {
		name, params, _ := strings.Cut(item, ";")
		ok := true
		if k, v, found := strings.Cut(params, "="); found && strings.EqualFold(strings.TrimSpace(k), "q") {
			q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			ok = err == nil && q > 0
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip":
			return ok
		case "*":
			star = ok
		}
	}
	return star
}

// gzipped returns a file of the interface compressed, nil when that does not
// make it smaller. Each file is compressed once and kept: only call it for
// files that exist (they are embedded in the binary, so few).
func (s *Server) gzipped(name string) []byte {
	f, _ := s.gz.LoadOrStore(name, sync.OnceValue(func() []byte {
		raw, err := fs.ReadFile(s.ui, name)
		if err != nil {
			return nil
		}
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, _ = zw.Write(raw)
		if err := zw.Close(); err != nil || b.Len() >= len(raw) {
			return nil
		}
		return bytes.Clone(b.Bytes())
	}))
	return f.(func() []byte)()
}

// serveGzip answers with the compressed form of an existing text file of the
// interface, when the browser accepts it (false: nothing written). Never for
// API answers: compressing secrets next to chosen text reveals them (BREACH).
func (s *Server) serveGzip(w http.ResponseWriter, r *http.Request, name string) bool {
	ext := path.Ext(name)
	if ext != ".js" && ext != ".css" && ext != ".svg" {
		return false
	}
	w.Header().Set("Vary", "Accept-Encoding")
	ctype := mime.TypeByExtension(ext) // like http.FileServer
	if ctype == "" || !acceptsGzip(r) {
		return false
	}
	b := s.gzipped(name)
	if b == nil {
		return false
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
	return true
}
