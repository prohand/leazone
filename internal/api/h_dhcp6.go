package api

import (
	"net/http"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dhcp6"
)

// DHCPv6 service: interfaces, DNS servers and search list for the IPv6
// clients. The addresses are in h_dhcp6_scopes.go.

type dhcp6View struct {
	Settings dhcp6.Config `json:"settings"`
	Status   dhcp6.Status `json:"status"`
}

func (s *Server) dhcp6View(r *http.Request) (dhcp6View, error) {
	c, err := dhcp6.Load(r.Context(), s.db)
	if err != nil {
		return dhcp6View{}, err
	}
	v := dhcp6View{Settings: c, Status: dhcp6.Status{Enabled: c.Enabled, Interfaces: []dhcp6.IfaceStatus{}}}
	if s.dhcp6 != nil {
		v.Status = s.dhcp6.Status()
	}
	return v, nil
}

func (s *Server) getDHCP6(w http.ResponseWriter, r *http.Request) {
	v, err := s.dhcp6View(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putDHCP6(w http.ResponseWriter, r *http.Request) {
	var in dhcp6.Config
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Relays == nil { // left out (older interface): kept
		old, err := dhcp6.Load(r.Context(), s.db)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		in.Relays = old.Relays
	}
	c, errs := dhcp6.Normalize(in)
	if len(errs) > 0 {
		s.fail(w, r, auth.ErrValidation(errs))
		return
	}
	if err := dhcp6.Save(r.Context(), s.db, c); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.dhcp6 != nil {
		s.dhcp6.Apply(c)
	}
	s.record(r, "dhcp.v6.update", "dhcpv6", audit.Success, map[string]any{"enabled": c.Enabled, "interfaces": c.Interfaces,
		"dnsServers": c.DNSServers, "domains": c.Domains, "relays": c.Relays})
	s.getDHCP6(w, r)
}
