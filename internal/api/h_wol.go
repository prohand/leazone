package api

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/wol"
)

// wakeSend sends the magic packet (replaced in tests).
var wakeSend = wol.Send

type wakeInput struct {
	MAC     string `json:"mac"`
	ScopeID string `json:"scopeId"`
}

// wake sends a Wake-on-LAN packet to the broadcast address of the client's
// scope network (directed broadcast), or to 255.255.255.255 without a scope.
func (s *Server) wake(w http.ResponseWriter, r *http.Request) {
	var in wakeInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	in.MAC = strings.ToLower(strings.TrimSpace(in.MAC))
	if _, err := wol.Packet(in.MAC); err != nil {
		s.fail(w, r, dhcpconf.Validation{"mac": "adresse MAC invalide (ex. : aa:bb:cc:dd:ee:ff)"})
		return
	}
	dst := wol.Broadcast(netip.Prefix{})
	scopeName := ""
	if in.ScopeID != "" {
		sc, err := s.dhcp.Conf.Scope(r.Context(), in.ScopeID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		p, err := netip.ParsePrefix(sc.Network)
		if err != nil {
			s.fail(w, r, store.ErrNotFound)
			return
		}
		dst, scopeName = wol.Broadcast(p), sc.Name
	}
	if err := wakeSend(r.Context(), in.MAC, dst); err != nil {
		s.record(r, "dhcp.wake", in.MAC, audit.Failure, map[string]any{"to": dst.String(), "error": err.Error()})
		s.fail(w, r, clientError{http.StatusBadGateway, TUpstream, "envoi impossible vers " + dst.String() + " : " + err.Error()})
		return
	}
	s.record(r, "dhcp.wake", in.MAC, audit.Success, map[string]any{"to": dst.String(), "scope": scopeName})
	writeJSON(w, http.StatusOK, map[string]any{"sentTo": dst.String()})
}
