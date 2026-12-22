package api

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/devices"
	"github.com/prohand/leazone/internal/devices/oui"
	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/store"
)

// Devices seen on the network: when each MAC took its first lease.

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			s.fail(w, r, clientError{http.StatusBadRequest, TBadRequest, "days : nombre de jours entre 1 et 3650"})
			return
		}
		days = n
	}
	list, err := s.devices.List(r.Context(), time.Now().AddDate(0, 0, -days), devices.MaxList)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.devices.Get(r.Context(), r.PathValue("mac"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if d == nil {
		s.fail(w, r, clientError{http.StatusNotFound, TNotFound, "appareil jamais vu"})
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- inventory: every device known, active or not ----

// inventoryMax bounds the list (the most recently active are kept).
const inventoryMax = 10000

// dnsActive: a device that asked a DNS question within this delay is active.
const dnsActive = time.Hour

type inventoryItem struct {
	// ID: MAC address, or IP address when the MAC is not known.
	ID       string   `json:"id"`
	MAC      string   `json:"mac"`
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Note     string   `json:"note"`
	Tags     []string `json:"tags"`
	// IPs: addresses held now, else the last one known.
	IPs          []string   `json:"ips"`
	Manufacturer string     `json:"manufacturer"`
	RandomMAC    bool       `json:"randomMac"`
	ScopeID      string     `json:"scopeId"`
	ScopeName    string     `json:"scopeName"`
	VLANID       *int       `json:"vlanId"`
	FirstSeen    *time.Time `json:"firstSeen"`
	LastSeen     *time.Time `json:"lastSeen"`
	Active       bool       `json:"active"`
	Reserved     bool       `json:"reserved"`
	// Source: "dhcp" (has or had a lease), "reservation" (never seen with a
	// lease), "dns" (fixed address, seen by its DNS questions), "label"
	// (named by a user, not seen by this node).
	Source string `json:"source"`

	first, last time.Time
	holdsLease  bool
}

func (d *inventoryItem) seen(at time.Time) {
	if at.After(d.last) {
		d.last = at
	}
}

func (d *inventoryItem) addIP(ip string) {
	if ip != "" && !slices.Contains(d.IPs, ip) {
		d.IPs = append(d.IPs, ip)
	}
}

// inventory builds the list of devices from what is known already: seen
// devices, leases, reservations, DNS questions and labels.
func (s *Server) inventory(ctx context.Context) ([]*inventoryItem, error) {
	now := time.Now()
	labels, err := s.devices.Labels(ctx)
	if err != nil {
		return nil, err
	}
	known, err := s.devices.Known(ctx, 2*inventoryMax)
	if err != nil {
		return nil, err
	}
	items := map[string]*inventoryItem{}
	get := func(id, mac, source string) *inventoryItem {
		d := items[id]
		if d == nil {
			d = &inventoryItem{ID: id, MAC: mac, Source: source, IPs: []string{}, Tags: []string{}}
			items[id] = d
		}
		return d
	}
	for _, k := range known {
		d := get(k.MAC, k.MAC, "dhcp")
		d.first, d.Hostname, d.ScopeID = k.FirstSeen, k.LastHostname, k.LastScopeID
		d.addIP(k.LastIP)
		if d.seen(k.LastSeen); k.LastSeen.IsZero() {
			d.seen(k.FirstSeen)
		}
	}

	var scopes []*dhcpconf.Scope
	owner := map[string]string{} // address -> MAC of the device using it
	if s.dhcp != nil {
		if scopes, err = s.dhcp.Conf.Scopes(ctx); err != nil {
			return nil, err
		}
		leases := s.dhcp.Engine.Leases()
		// Oldest first: the values of the latest lease are kept.
		slices.SortStableFunc(leases, func(a, b dhcpsrv.Lease) int { return a.Starts.Compare(b.Starts) })
		for _, l := range leases {
			if l.MAC == "" || l.State == dhcpsrv.StateOffered || l.State == dhcpsrv.StateDeclined {
				continue
			}
			d := get(l.MAC, l.MAC, "dhcp")
			d.seen(l.Starts)
			active := l.State == dhcpsrv.StateBound && l.Active(now)
			if active && !d.holdsLease {
				d.holdsLease, d.Active, d.IPs = true, true, []string{}
			}
			if active || !d.holdsLease {
				if !active {
					d.IPs = []string{}
				}
				d.addIP(l.IP.String())
				d.ScopeID = l.ScopeID
				if l.Hostname != "" {
					d.Hostname = l.Hostname
				}
			}
			if active {
				owner[l.IP.String()] = l.MAC
			}
		}
		res, err := s.dhcp.Conf.Reservations(ctx, "")
		if err != nil {
			return nil, err
		}
		for _, x := range res {
			if x.MAC == "" {
				continue
			}
			d := get(x.MAC, x.MAC, "reservation")
			d.Reserved = true
			if len(d.IPs) == 0 {
				d.addIP(x.IP)
				d.ScopeID = x.ScopeID
			}
			if d.Hostname == "" {
				d.Hostname = x.Hostname
			}
			// A reserved address used without a lease (set by hand on the
			// device) is the reserved device.
			if owner[x.IP] == "" {
				owner[x.IP] = x.MAC
			}
		}
	}

	if s.dhcp != nil {
		// DHCPv6: the devices whose MAC address is known. The others appear
		// by their address when they use the DNS.
		for _, l := range s.dhcp.Engine6.Leases() {
			mac := l.DeviceMAC()
			if mac == "" || l.State != dhcp6.StateBound || !l.Active(now) {
				continue
			}
			d := get(mac, mac, "dhcp")
			d.seen(l.Starts)
			d.Active = true
			d.addIP(l.IP.String())
			d.Hostname = cmp.Or(d.Hostname, l.Hostname)
			owner[l.IP.String()] = mac
		}
	}

	own := s.ownAddresses()
	var seen map[netip.Addr][]string
	for ip, at := range s.activity.Recent(now) {
		if own[ip] {
			continue
		}
		mac := owner[ip.String()]
		if mac == "" {
			mac = confirmedMAC(ip, &seen)
		}
		id, source := mac, "dhcp"
		if mac == "" {
			id = ip.String()
		}
		if items[id] == nil {
			source = "dns"
		}
		d := get(id, mac, source)
		if source == "dns" || ip.Is6() {
			d.addIP(ip.String())
		}
		d.seen(at)
		d.Active = d.Active || now.Sub(at) < dnsActive
	}

	out := make([]*inventoryItem, 0, len(items))
	for id, l := range labels {
		if l.Name == "" && l.Note == "" && len(l.Tags) == 0 {
			continue
		}
		mac, ip := id, ""
		if a, err := netip.ParseAddr(id); err == nil {
			mac, ip = "", a.String()
		}
		d := get(id, mac, "label")
		d.Name, d.Note, d.Tags = l.Name, l.Note, l.Tags
		d.addIP(ip)
	}
	byID := map[string]*dhcpconf.Scope{}
	for _, sc := range scopes {
		byID[sc.ID] = sc
	}
	for _, d := range items {
		// Forgotten by a user, and not seen since.
		if l := labels[d.ID]; !l.ForgottenAt.IsZero() && !d.last.After(l.ForgottenAt) && !d.Active && !d.Reserved {
			continue
		}
		sc := byID[d.ScopeID]
		if sc == nil && len(d.IPs) > 0 {
			sc = scopeOf(scopes, d.IPs[0])
		}
		d.ScopeID = ""
		if sc != nil {
			d.ScopeID, d.ScopeName, d.VLANID = sc.ID, sc.Name, sc.VLANID
		}
		if d.MAC != "" {
			d.RandomMAC, d.Manufacturer = oui.Local(d.MAC), oui.Manufacturer(d.MAC)
		}
		if !d.first.IsZero() {
			d.FirstSeen = &d.first
		}
		if !d.last.IsZero() {
			last := d.last.UTC()
			d.LastSeen = &last
		}
		sortIPs(d.IPs)
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b *inventoryItem) int {
		return cmp.Or(b.last.Compare(a.last), strings.Compare(a.ID, b.ID))
	})
	return out, nil
}

// scopeOf returns the scope whose network holds an address, nil if none.
func scopeOf(scopes []*dhcpconf.Scope, ip string) *dhcpconf.Scope {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	for _, sc := range scopes {
		if sc.Prefix().Contains(a) {
			return sc
		}
	}
	return nil
}

// sortIPs sorts addresses, IPv4 first.
func sortIPs(list []string) {
	slices.SortFunc(list, func(a, b string) int {
		x, _ := netip.ParseAddr(a)
		y, _ := netip.ParseAddr(b)
		return x.Compare(y)
	})
}

// ownAddresses are the addresses of this host: its own questions are not
// those of a device.
func (s *Server) ownAddresses() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if s.dhcp == nil || s.dhcp.Ifaces == nil {
		return out
	}
	for _, it := range s.dhcp.Ifaces.Interfaces() {
		for _, a := range it.Addresses {
			out[a.Prefix.Addr().WithZone("")] = true
		}
	}
	return out
}

func (s *Server) listInventory(w http.ResponseWriter, r *http.Request) {
	list, err := s.inventory(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	total := len(list)
	if total > inventoryMax {
		list = list[:inventoryMax]
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "total": total})
}

// inventoryItem returns one device of the inventory.
func (s *Server) inventoryItem(ctx context.Context, id string) (*inventoryItem, error) {
	key, ok := devices.ParseID(id)
	if !ok {
		return nil, clientError{http.StatusBadRequest, TBadRequest, "appareil : adresse MAC ou IP attendue"}
	}
	list, err := s.inventory(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range list {
		if d.ID == key {
			return d, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Server) getInventoryItem(w http.ResponseWriter, r *http.Request) {
	d, err := s.inventoryItem(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// putDevice saves the name, note and tags of a device.
func (s *Server) putDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := devices.ParseID(r.PathValue("id"))
	if !ok {
		s.fail(w, r, clientError{http.StatusBadRequest, TBadRequest, "appareil : adresse MAC ou IP attendue"})
		return
	}
	var in devices.Label
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	l, err := s.devices.SetLabel(r.Context(), id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "dhcp.device.update", id, audit.Success, map[string]any{"name": l.Name, "tags": l.Tags})
	writeJSON(w, http.StatusOK, l)
}

// forgetDevice hides a device that is no longer there and drops its label.
func (s *Server) forgetDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.inventoryItem(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch {
	case d.Active:
		err = dhcpconf.ErrConflict{Msg: "cet appareil est actif : il reviendrait aussitôt dans la liste"}
	case d.Reserved:
		err = dhcpconf.ErrConflict{Msg: "cet appareil a une réservation : supprimez-la d'abord"}
	default:
		err = s.devices.Forget(r.Context(), d.ID)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, "dhcp.device.forget", d.ID, audit.Success, map[string]any{"name": d.Name, "hostname": d.Hostname})
	w.WriteHeader(http.StatusNoContent)
}

// deviceNames returns the names given by the users to devices (by MAC or IP
// address); none on error (names are a comfort, never a reason to fail).
func (s *Server) deviceNames(ctx context.Context) map[string]string {
	names, err := s.devices.Names(ctx)
	if err != nil {
		s.log.Warn("device names", "err", err)
	}
	return names
}
