package api

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

const (
	dohPath = "/dns-query"
	dohType = "application/dns-message"
	// maxDoHQuery is far above a real query (a name and some options), and is
	// read before anything is known of the client.
	maxDoHQuery = 4096
)

// doh answers DNS over HTTPS (RFC 8484), for the clients of the DNS server: no
// session, and not the addresses allowed for the interface but the networks
// allowed to use this DNS server.
func (s *Server) doh(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != dohPath || s.dns == nil {
			next.ServeHTTP(w, r)
			return
		}
		from := client(r).IP.Unmap().WithZone("")
		on, allowed := s.dns.Engine.DoH(from)
		if !on {
			next.ServeHTTP(w, r)
			return
		}
		if !allowed {
			http.Error(w, "DNS over HTTPS is not offered to this network", http.StatusForbidden)
			return
		}
		var raw []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query().Get("dns")
			if len(q) > base64.RawURLEncoding.EncodedLen(maxDoHQuery) {
				http.Error(w, "query too large", http.StatusRequestEntityTooLarge)
				return
			}
			raw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(q, "="))
		case http.MethodPost:
			if r.Header.Get("Content-Type") != dohType {
				http.Error(w, "expected "+dohType, http.StatusUnsupportedMediaType)
				return
			}
			raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxDoHQuery))
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
			return
		}
		m := new(dns.Msg)
		if err != nil || m.Unpack(raw) != nil {
			http.Error(w, "not a DNS query", http.StatusBadRequest)
			return
		}
		resp := s.dns.Engine.AnswerHTTPS(r.Context(), m, from, localAddr(r))
		if resp == nil {
			http.Error(w, "query not accepted here", http.StatusBadRequest)
			return
		}
		out, err := resp.Pack()
		if err != nil {
			http.Error(w, "answer not available", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", dohType)
		// The answer depends on the client (views): no shared cache.
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(out)
	})
}

// localAddr is the address of this server that received the request.
func localAddr(r *http.Request) netip.Addr {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(interface{ String() string })
	if a == nil {
		return netip.Addr{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}
