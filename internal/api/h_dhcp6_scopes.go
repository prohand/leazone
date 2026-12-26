package api

import (
	"cmp"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/store"
)

// DHCPv6 with address assignment: IPv6 scopes, reservations and leases.

func (s *Server) registerDHCP6Routes() {
	read, cfg, lw := auth.PermRead, auth.PermConfigWrite, auth.PermLeasesWrite
	s.handle("GET /dhcp/v6", need(read), s.getDHCP6)
	s.handle("PUT /dhcp/v6", need(cfg), s.putDHCP6)
	s.handle("GET /dhcp/v6/scopes", need(read), s.listScopes6)
	s.handle("POST /dhcp/v6/scopes", need(cfg), s.createScope6)
	s.handle("GET /dhcp/v6/scopes/{id}", need(read), s.getScope6)
	s.handle("PUT /dhcp/v6/scopes/{id}", need(cfg), s.updateScope6)
	s.handle("DELETE /dhcp/v6/scopes/{id}", needStepUp(cfg), s.deleteScope6)
	s.handle("GET /dhcp/v6/reservations", need(read), s.wholeList(s.listReservations6))
	s.handle("POST /dhcp/v6/reservations", need(lw), s.createReservation6)
	s.handle("PUT /dhcp/v6/reservations/{id}", need(lw), s.updateReservation6)
	s.handle("DELETE /dhcp/v6/reservations/{id}", need(lw), s.deleteReservation6)
	s.handle("GET /dhcp/v6/leases", need(read), s.wholeList(s.listLeases6))
	s.handle("DELETE /dhcp/v6/leases/{scope}/{ip}", need(lw), s.releaseLease6)
	s.handle("POST /dhcp/v6/leases/{scope}/{ip}/reserve", need(lw), s.reserveLease6)
}

type scopeResp6 struct {
	*dhcp6.Scope
	Size         int      `json:"size"`
	Used         int      `json:"used"`
	ActiveLeases int      `json:"activeLeases"`
	ReverseZones []string `json:"reverseZones"`
	// Interface of this node on the network; "" when only relays reach it.
	Interface string `json:"interface"`
}

func (s *Server) scopeResp6(sc *dhcp6.Scope, usage map[string]dhcpsrv.Usage) scopeResp6 {
	u := usage[sc.ID]
	return scopeResp6{Scope: sc, Size: u.Size, Used: u.Used, ActiveLeases: u.Active, ReverseZones: reverseNames(sc.Prefix()),
		Interface: s.dhcp.Engine6.LinkOf(sc)}
}

func (s *Server) listScopes6(w http.ResponseWriter, r *http.Request) {
	scopes, err := s.dhcp.Conf6.Scopes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	usage := s.dhcp.Engine6.Usage()
	out := make([]scopeResp6, 0, len(scopes))
	for _, sc := range scopes {
		out = append(out, s.scopeResp6(sc, usage))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) getScope6(w http.ResponseWriter, r *http.Request) {
	sc, err := s.dhcp.Conf6.Scope(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.scopeResp6(sc, s.dhcp.Engine6.Usage()))
}

func (s *Server) createScope6(w http.ResponseWriter, r *http.Request) { s.saveScope6(w, r, "") }
func (s *Server) updateScope6(w http.ResponseWriter, r *http.Request) {
	s.saveScope6(w, r, r.PathValue("id"))
}

func (s *Server) saveScope6(w http.ResponseWriter, r *http.Request, id string) {
	var in dhcp6.ScopeInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	sc, err := s.dhcp.Conf6.SaveScope(r.Context(), id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	domain := ""
	if sc.DDNSEnabled {
		domain = sc.DDNSDomain
	}
	s.scopeChanged(r, sc.Network, domain)
	action, code := "dhcp.v6.scope.update", http.StatusOK
	if id == "" {
		action, code = "dhcp.v6.scope.create", http.StatusCreated
	}
	s.record(r, action, sc.Name, audit.Success, map[string]any{"network": sc.Network, "enabled": sc.Enabled})
	writeJSON(w, code, s.scopeResp6(sc, s.dhcp.Engine6.Usage()))
}

func (s *Server) deleteScope6(w http.ResponseWriter, r *http.Request) {
	sc, err := s.dhcp.Conf6.Scope(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.dhcp.Conf6.DeleteScope(r.Context(), sc.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDHCP(r) // also removes the DNS records of its leases
	s.record(r, "dhcp.v6.scope.delete", sc.Name, audit.Success, map[string]any{"network": sc.Network})
	w.WriteHeader(http.StatusNoContent)
}

// ---- reservations ----

func (s *Server) listReservations6(w http.ResponseWriter, r *http.Request) {
	list, err := s.dhcp.Conf6.Reservations(r.Context(), r.URL.Query().Get("scope"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []*dhcp6.Reservation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) createReservation6(w http.ResponseWriter, r *http.Request) {
	s.saveReservation6(w, r, "")
}

func (s *Server) updateReservation6(w http.ResponseWriter, r *http.Request) {
	s.saveReservation6(w, r, r.PathValue("id"))
}

func (s *Server) saveReservation6(w http.ResponseWriter, r *http.Request, id string) {
	var in dhcp6.ReservationInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	kept := ""
	if old, err := s.dhcp.Conf6.Reservation(r.Context(), id); err == nil {
		kept = old.IP
	}
	if !s.reservableIP(w, r, in.IP, kept) {
		return
	}
	res, err := s.dhcp.Conf6.SaveReservation(r.Context(), id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDHCP(r)
	action, code := "dhcp.v6.reservation.update", http.StatusOK
	if id == "" {
		action, code = "dhcp.v6.reservation.create", http.StatusCreated
	}
	s.record(r, action, res.IP, audit.Success, reservationDetails6(res))
	writeJSON(w, code, res)
}

func reservationDetails6(res *dhcp6.Reservation) map[string]any {
	return map[string]any{"scope": res.ScopeName, "duid": res.DUID, "mac": res.MAC, "hostname": res.Hostname}
}

func (s *Server) deleteReservation6(w http.ResponseWriter, r *http.Request) {
	res, err := s.dhcp.Conf6.Reservation(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.dhcp.Conf6.DeleteReservation(r.Context(), res.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadDHCP(r)
	s.record(r, "dhcp.v6.reservation.delete", res.IP, audit.Success, reservationDetails6(res))
	w.WriteHeader(http.StatusNoContent)
}

// ---- leases ----

type leaseResp6 struct {
	ScopeID    string    `json:"scopeId"`
	ScopeName  string    `json:"scopeName"`
	IP         string    `json:"ip"`
	DUID       string    `json:"duid"`
	IAID       string    `json:"iaid"`
	MAC        string    `json:"mac"` // "" when unknown
	Hostname   string    `json:"hostname"`
	DeviceName string    `json:"deviceName"`
	State      string    `json:"state"`
	Starts     time.Time `json:"starts"`
	Ends       time.Time `json:"ends"`
	Relay      string    `json:"relay"`
	Reserved   bool      `json:"reserved"`
	DNSName    *string   `json:"dnsName"`
	ServedBy   string    `json:"servedBy,omitempty"`
}

func (s *Server) listLeases6(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := s.dhcp.Conf6.Reservations(r.Context(), "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reserved := map[string]bool{}
	for _, x := range res {
		reserved[x.ScopeID+"|"+x.IP] = true
	}
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	now := time.Now()
	served := s.servedBy()
	names := s.deviceNames(r.Context())
	out := []leaseResp6{}
	for _, l := range s.dhcp.Engine6.Leases() {
		sc := s.dhcp.Engine6.Scope(l.ScopeID)
		if sc == nil || (q.Get("scope") != "" && l.ScopeID != q.Get("scope")) || (q.Get("mac") != "" && l.ClaimedMAC() != q.Get("mac")) {
			continue
		}
		if st := q.Get("state"); st != "" && l.State != st {
			continue
		}
		if q.Get("all") != "true" && q.Get("state") == "" && !l.Active(now) {
			continue
		}
		ip := l.IP.String()
		lr := leaseResp6{ScopeID: l.ScopeID, ScopeName: sc.Name, IP: ip, DUID: l.DUID, IAID: l.IAID, MAC: l.ClaimedMAC(), Hostname: l.Hostname,
			DeviceName: cmp.Or(names[l.DeviceMAC()], names[ip]), State: l.State, Starts: l.Starts, Ends: l.Ends, Relay: l.Relay,
			Reserved: reserved[l.ScopeID+"|"+ip], ServedBy: served(l.Owner)}
		if l.DNSName != "" {
			n := l.DNSName
			lr.DNSName = &n
		}
		if search != "" && !strings.Contains(strings.ToLower(ip+" "+lr.DUID+" "+lr.MAC+" "+lr.Hostname+" "+lr.DeviceName+" "+lr.ServedBy), search) {
			continue
		}
		out = append(out, lr)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) releaseLease6(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	l, err := s.dhcp.Engine6.Release(r.Context(), r.PathValue("scope"), ip)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "dhcp.v6.lease.release", ip.String(), audit.Success, map[string]any{"duid": l.DUID, "mac": l.ClaimedMAC(), "hostname": l.Hostname})
	w.WriteHeader(http.StatusNoContent)
}

// reserveLease6 pins the address of a lease to its device.
func (s *Server) reserveLease6(w http.ResponseWriter, r *http.Request) {
	ip, _ := netip.ParseAddr(r.PathValue("ip"))
	for _, l := range s.dhcp.Engine6.Leases() {
		if l.ScopeID != r.PathValue("scope") || l.IP != ip || l.DUID == "" {
			continue
		}
		if !s.reservableIP(w, r, ip.String(), "") {
			return
		}
		host := ""
		if sc := s.dhcp.Engine6.Scope(l.ScopeID); sc != nil {
			host = leaseHostname(l.Hostname, l.DNSName, sc.DDNSEnabled && sc.DDNSDomain != "")
		}
		res, err := s.dhcp.Conf6.SaveReservation(r.Context(), "", dhcp6.ReservationInput{ScopeID: l.ScopeID, IP: ip.String(),
			DUID: l.DUID, MAC: l.DeviceMAC(), Hostname: host, Description: "créée depuis un bail"})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.reloadDHCP(r)
		d := reservationDetails6(res)
		d["fromLease"] = true
		s.record(r, "dhcp.v6.reservation.create", res.IP, audit.Success, d)
		writeJSON(w, http.StatusCreated, res)
		return
	}
	s.fail(w, r, store.ErrNotFound)
}
