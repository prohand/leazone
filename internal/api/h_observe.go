package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/devices"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/querylog"
	"github.com/prohand/leazone/internal/stats"
)

func (s *Server) registerObserveRoutes() {
	s.handle("GET /dashboard", need(auth.PermRead), s.getDashboard)
	s.handle("GET /stats", need(auth.PermRead), s.getStats)
	s.handle("GET /events", need(auth.PermRead), s.events)
	s.handle("GET /logs/dns", need(auth.PermRead), s.dnsLog)
	s.handle("GET /logs/dhcp", need(auth.PermRead), s.dhcpLog)
	s.handle("GET /logs/settings", need(auth.PermRead), s.getLogSettings)
	s.handle("PUT /logs/settings", need(auth.PermConfigWrite), s.putLogSettings)
	s.handle("GET /logs/status", need(auth.PermRead), s.logStatus)
	s.handle("POST /logs/purge", needStepUp(auth.PermAdmin), s.purgeLogs)
}

// ---- dashboard ----

type dashScope struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Network string  `json:"network"`
	VLANID  *int    `json:"vlanId"`
	Size    int     `json:"size"`
	Used    int     `json:"used"`
	Percent float64 `json:"percent"`
	// AlertThreshold is the scope's alert level (percent); Alert is
	// percent >= AlertThreshold, as in the scope usage.
	AlertThreshold int  `json:"alertThreshold"`
	Alert          bool `json:"alert"`
}

type dashboard struct {
	GeneratedAt   time.Time     `json:"generatedAt"`
	Node          string        `json:"node"`
	UptimeSeconds int64         `json:"uptimeSeconds"`
	DNS           stats.Summary `json:"dns"`
	// ClientNames maps the top clients to the name given to the device, else
	// to the host name of their active DHCP lease.
	ClientNames map[string]string `json:"clientNames"`
	DHCP        struct {
		ActiveLeases int         `json:"activeLeases"`
		Scopes       []dashScope `json:"scopes"`
	} `json:"dhcp"`
	HA *dashHA `json:"ha"`
	// Forwarders: health now and over the last 24 hours.
	Forwarders []dashForwarder `json:"forwarders"`
	// Setup: state used by the first steps checklist and the listener alert.
	Setup    dashSetup `json:"setup"`
	Blocking *struct {
		Percent float64 `json:"percent"`
		Blocked uint64  `json:"blocked"`
		Queries uint64  `json:"queries"`
		Paused  bool    `json:"paused"`
	} `json:"blocking"`
}

type dashSetup struct {
	// SelfSignedCertificate: the browser sees the self-signed certificate
	// (false behind a trusted proxy, which shows its own).
	SelfSignedCertificate bool                    `json:"selfSignedCertificate"`
	DNSListeners          []dnssrv.ListenerStatus `json:"dnsListeners"`
	// Recursive: names are resolved without forwarders.
	Recursive bool `json:"recursive"`
}

type dashHA struct {
	Role             string `json:"role"`
	PeerOnline       bool   `json:"peerOnline"`
	WitnessReachable bool   `json:"witnessReachable"`
	Gaps             int    `json:"gaps"`
	// WitnessMode: container, ping or none.
	WitnessMode string `json:"witnessMode"`
	// WitnessChecked: this node has contacted the witness (a secondary
	// does not contact a witness container until it needs the role).
	WitnessChecked bool `json:"witnessChecked"`
	// LastSync: last change applied from the primary (on a secondary) or
	// last one a peer applied (on the primary).
	LastSync *time.Time `json:"lastSync"`
	Nodes    []dashNode `json:"nodes"`
	// UnknownLeases: active leases given before the version that records
	// the serving node.
	UnknownLeases int `json:"unknownLeases"`
}

type dashNode struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	Online bool   `json:"online"`
	Self   bool   `json:"self"`
	// Leases: active leases last given or renewed by this node.
	Leases int `json:"leases"`
}

type dashForwarder struct {
	ID string `json:"id"`
	// Config: the forwarder as configured (address, protocol...), so a
	// forwarder added or changed elsewhere shows at once.
	Config      *dnsconf.Forwarder `json:"config"`
	Healthy     bool               `json:"healthy"`
	LatencyMs   float64            `json:"latencyMs"`
	Error       string             `json:"error"`
	LastCheckAt *time.Time         `json:"lastCheckAt"`
	UpPct24h    *float64           `json:"upPct24h"`
	AvgMs24h    *float64           `json:"avgMs24h"`
	Series      []stats.FwdPoint   `json:"series"`
}

func (s *Server) buildDashboard(r *http.Request) (*dashboard, error) {
	ctx := r.Context()
	d := &dashboard{GeneratedAt: time.Now().UTC(), Node: s.cfg.NodeName}
	d.Setup.SelfSignedCertificate = s.tls != nil && s.tls.SelfSigned() && !client(r).ViaProxy
	d.Setup.DNSListeners = []dnssrv.ListenerStatus{}
	if s.dns != nil {
		if set, err := s.dns.Store.Settings(ctx); err == nil {
			d.Setup.Recursive = set.Recursive
		}
	}
	if s.stats != nil {
		d.UptimeSeconds = int64(time.Since(s.stats.Started()).Seconds())
		d.DNS = s.stats.Summary(10)
	}
	d.DHCP.Scopes = []dashScope{}
	d.ClientNames = map[string]string{}
	if s.dhcp != nil {
		d.ClientNames = s.clientNames(ctx, d.DNS.TopClients)
		scopes, err := s.dhcp.Conf.Scopes(ctx)
		if err != nil {
			return nil, err
		}
		usage := s.dhcp.Engine.Usage()
		for _, sc := range scopes {
			u := usageOf(sc, usage[sc.ID])
			d.DHCP.ActiveLeases += u.ActiveLeases
			d.DHCP.Scopes = append(d.DHCP.Scopes, dashScope{ID: sc.ID, Name: sc.Name, Network: sc.Network, VLANID: sc.VLANID,
				Size: u.Size, Used: u.Used, Percent: u.Percent, AlertThreshold: u.AlertThreshold, Alert: u.Alert})
		}
	}
	if s.cluster != nil {
		v := s.cluster.Status(ctx)
		d.HA = &dashHA{Role: string(v.Role), WitnessReachable: v.Witness.Reachable, Gaps: len(v.Gaps), WitnessMode: v.Witness.Mode,
			WitnessChecked: v.Witness.LastOK != nil || v.Witness.Error != "", Nodes: []dashNode{}}
		owned := map[string]int{}
		if s.dhcp != nil {
			now := time.Now()
			for _, l := range s.dhcp.Engine.Leases() {
				if l.Active(now) {
					owned[l.Owner]++
				}
			}
		}
		ids := map[string]bool{}
		for _, n := range v.Nodes {
			if !n.Self && n.Online {
				d.HA.PeerOnline = true
			}
			if n.LastSync != nil && (d.HA.LastSync == nil || n.LastSync.After(*d.HA.LastSync)) {
				d.HA.LastSync = n.LastSync
			}
			ids[n.ID] = true
			d.HA.Nodes = append(d.HA.Nodes, dashNode{Name: n.Name, Role: string(n.Role), Online: n.Online, Self: n.Self, Leases: owned[n.ID]})
		}
		for id, c := range owned {
			if !ids[id] {
				d.HA.UnknownLeases += c
			}
		}
	}
	d.Forwarders = []dashForwarder{}
	if s.dns != nil {
		if ls := s.dns.Engine.Listeners(); ls != nil {
			d.Setup.DNSListeners = ls
		}
		configs := map[string]*dnsconf.Forwarder{}
		list, err := s.dns.Store.Forwarders(ctx)
		if err != nil {
			return nil, err
		}
		for _, f := range list {
			configs[f.ID] = f
		}
		health := s.dns.Engine.Health()
		var hist map[string]stats.FwdReport
		if s.stats != nil {
			// The state now counts as a sample (checked forwarders only).
			var live []stats.FwdSample
			for _, h := range health {
				if h.LastCheckAt != nil && configs[h.ID] != nil {
					live = append(live, stats.FwdSample{ID: h.ID, Healthy: h.Healthy, LatencyMs: h.LastLatencyMs})
				}
			}
			hist = map[string]stats.FwdReport{}
			for _, f := range s.stats.Forwarders24h(live...) {
				hist[f.ID] = f
			}
		}
		for _, h := range health {
			cfg := configs[h.ID]
			if cfg == nil {
				continue // deleted since the engine loaded it
			}
			if !managesConfig(r) {
				cfg = cfg.Public()
			}
			f := dashForwarder{ID: h.ID, Config: cfg, Healthy: h.Healthy, LatencyMs: h.LastLatencyMs, Error: h.LastError, LastCheckAt: h.LastCheckAt,
				Series: []stats.FwdPoint{}}
			if rep, ok := hist[h.ID]; ok {
				f.UpPct24h, f.AvgMs24h, f.Series = rep.UpPct, rep.AvgMs, rep.Series
			}
			d.Forwarders = append(d.Forwarders, f)
		}
		sort.Slice(d.Forwarders, func(i, j int) bool { return d.Forwarders[i].ID < d.Forwarders[j].ID })
	}
	if s.blocking != nil && s.blocking.Engine.Enabled() {
		st := s.blocking.Engine.Status(0)
		d.Blocking = &struct {
			Percent float64 `json:"percent"`
			Blocked uint64  `json:"blocked"`
			Queries uint64  `json:"queries"`
			Paused  bool    `json:"paused"`
		}{st.Percent, st.Blocked, st.Queries, st.Paused}
	}
	return d, nil
}

// clientNames names the given clients (see hostNames).
func (s *Server) clientNames(ctx context.Context, clients []stats.Count) map[string]string {
	want := map[string]bool{}
	for _, c := range clients {
		want[c.Name] = true
	}
	return s.hostNames(ctx, want)
}

// neighbors reads the neighbor table (NDP) of the host: the MAC addresses
// that answer for each IPv6 address (tests replace it).
var neighbors = func() map[netip.Addr][]string {
	out := map[netip.Addr][]string{}
	list, err := netlink.NeighList(0, netlink.FAMILY_V6)
	if err != nil {
		return out // no table: nothing to compare with
	}
	for _, n := range list {
		if a, ok := netip.AddrFromSlice(n.IP); ok && len(n.HardwareAddr) == 6 && n.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) == 0 {
			out[a] = append(out[a], n.HardwareAddr.String())
		}
	}
	return out
}

// hostNames maps the wanted IP addresses to the name of the device: the one
// given by a user (page Appareils), else the host name of its active DHCP
// lease. Addresses without a name are left out.
func (s *Server) hostNames(ctx context.Context, want map[string]bool) map[string]string {
	out := map[string]string{}
	if len(want) == 0 {
		return out
	}
	names := s.deviceNames(ctx)
	var seen map[netip.Addr][]string
	guessed := map[string]bool{} // named after the MAC address written in the IP
	for ip := range want {
		n := names[ip]
		if a, err := netip.ParseAddr(ip); n == "" && err == nil {
			// The MAC address written in an IPv6 address is only what the host
			// chose to write: not when the network shows another one.
			if mac := devices.MACOf(a); names[mac] != "" {
				if seen == nil {
					seen = neighbors()
				}
				if macs := seen[a]; len(macs) == 0 || slices.Contains(macs, mac) {
					n = names[mac]
					guessed[ip] = n != ""
				}
			}
		}
		if n != "" {
			out[ip] = n
		}
	}
	if s.dhcp == nil {
		return out
	}
	now := time.Now()
	lease := func(ip, mac, hostname string) {
		if guessed[ip] && mac != "" {
			delete(out, ip) // the lease tells the MAC address
		}
		if n := cmp.Or(names[mac], out[ip], hostname); want[ip] && n != "" {
			out[ip] = n
		}
	}
	for _, l := range s.dhcp.Engine.Leases() {
		if l.Active(now) {
			lease(l.IP.String(), l.MAC, l.Hostname)
		}
	}
	for _, l := range s.dhcp.Engine6.Leases() {
		if l.Active(now) {
			lease(l.IP.String(), l.MAC, l.Hostname)
		}
	}
	return out
}

func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request) {
	d, err := s.sharedDashboard(r, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// events streams the dashboard every 2 s and lease changes (SSE).
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	done, ok := s.streams.open(current(r).User.ID)
	if !ok {
		writeProblem(w, Problem{Type: TRateLimited, Status: http.StatusTooManyRequests, Detail: errTooManyStreams.Error(), RetryAfter: 60})
		return
	}
	defer done()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: do not buffer
	w.WriteHeader(http.StatusOK)
	send := func(event string, data any) bool {
		b := []byte("{}")
		if data != nil {
			var err error
			if b, err = json.Marshal(data); err != nil {
				return false
			}
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	ctx := r.Context()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var lastLeases uint64
	if s.dhcp != nil {
		lastLeases = s.dhcp.Engine.Version()
	}
	lastPing := time.Now()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-s.stopping:
				return
			case <-tick.C:
			}
		}
		// The session or the token may have ended, or the network may no
		// longer be allowed.
		if !first {
			if !s.addressAllowed(r) {
				return
			}
			if p, err := s.authenticate(r); err != nil || p == nil {
				return
			}
		}
		d, err := s.sharedDashboard(r, 1500*time.Millisecond)
		if err == nil && !send("dashboard", d) {
			return
		}
		if s.dhcp != nil {
			if v := s.dhcp.Engine.Version(); v != lastLeases {
				lastLeases = v
				if !send("leases", nil) {
					return
				}
			}
		}
		if time.Since(lastPing) > 15*time.Second {
			lastPing = time.Now()
			if !send("ping", nil) {
				return
			}
		}
	}
}

// ---- logs ----

func parseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, v)
}

// failSearch is fail for a log search: one that took too long is not an
// internal error.
func (s *Server) failSearch(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, querylog.ErrSlowSearch) {
		err = clientError{status: http.StatusServiceUnavailable, typ: TRateLimited, msg: "Recherche trop longue : choisissez une période plus courte ou un filtre plus précis."}
	}
	s.fail(w, r, err)
}

func (s *Server) dnsLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := querylog.DNSFilter{Q: q.Get("q"), Type: q.Get("type"), Rcode: q.Get("rcode"), Source: q.Get("source")}
	f.CNAME, _ = strconv.ParseBool(q.Get("cname"))
	errs := dnsconf.Validation{}
	if c := strings.TrimSpace(q.Get("client")); c != "" {
		p, err := config.ParsePrefixOrAddr(c)
		if err != nil {
			errs["client"] = "adresse ou réseau invalide"
		}
		f.Client = p
	}
	var err error
	if f.From, err = parseTime(q.Get("from")); err != nil {
		errs["from"] = "date invalide"
	}
	if f.To, err = parseTime(q.Get("to")); err != nil {
		errs["to"] = "date invalide"
	}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	leave, err := logGate.enter(r.Context(), gateKey(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer leave()
	items, next, err := s.qlog.DNS(r.Context(), f)
	if err != nil {
		s.failSearch(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.withClientNames(r.Context(), items), "nextCursor": next})
}

// dnsLogItem is a DNS log entry with the host name of its client.
type dnsLogItem struct {
	querylog.DNSEntry
	// ClientName: name given to the device, else host name of the client's
	// active DHCP lease (now, not at the time of the query); empty when it
	// has none.
	ClientName string `json:"clientName,omitempty"`
}

func (s *Server) withClientNames(ctx context.Context, entries []querylog.DNSEntry) []dnsLogItem {
	want := map[string]bool{}
	for _, e := range entries {
		want[e.Client] = true
	}
	names := s.hostNames(ctx, want)
	out := make([]dnsLogItem, len(entries))
	for i, e := range entries {
		out[i] = dnsLogItem{DNSEntry: e, ClientName: names[e.Client]}
	}
	return out
}

func (s *Server) dhcpLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := querylog.DHCPFilter{Q: q.Get("q"), Event: q.Get("event"), Scope: q.Get("scope")}
	errs := dnsconf.Validation{}
	var err error
	if f.From, err = parseTime(q.Get("from")); err != nil {
		errs["from"] = "date invalide"
	}
	if f.To, err = parseTime(q.Get("to")); err != nil {
		errs["to"] = "date invalide"
	}
	if len(errs) > 0 {
		s.fail(w, r, errs)
		return
	}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	leave, err := logGate.enter(r.Context(), gateKey(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer leave()
	items, next, err := s.qlog.DHCP(r.Context(), f)
	if err != nil {
		s.failSearch(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "nextCursor": next})
}

func (s *Server) getLogSettings(w http.ResponseWriter, r *http.Request) {
	st, err := querylog.LoadSettings(r.Context(), s.db)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) putLogSettings(w http.ResponseWriter, r *http.Request) {
	in := querylog.DefaultSettings()
	old, oldErr := querylog.LoadSettings(r.Context(), s.db)
	if oldErr == nil {
		in.HistoryDays = old.HistoryDays // a script written before this field does not reset it
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.Validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	// Turning logging off or shortening the retention erases history, like
	// the purge: it needs the same step-up.
	if oldErr == nil && logsWeakened(old, in) && !s.elevated(w, current(r)) {
		return
	}
	if err := s.db.PutSetting(r.Context(), querylog.SettingsKey, in); err != nil {
		s.fail(w, r, err)
		return
	}
	s.qlog.SetSettings(in)
	s.record(r, "logs.settings.update", "logs", audit.Success, map[string]any{"after": in})
	writeJSON(w, http.StatusOK, in)
}

// logsWeakened reports whether the new settings keep less than the old ones.
func logsWeakened(old, in querylog.Settings) bool {
	return (old.DNSQueries && !in.DNSQueries) || (old.DHCPEvents && !in.DHCPEvents) ||
		in.RetentionDays < old.RetentionDays || in.MaxSizeMB < old.MaxSizeMB || in.HistoryDays < old.HistoryDays
}

func (s *Server) logStatus(w http.ResponseWriter, r *http.Request) {
	leave, err := logGate.enter(r.Context(), gateKey(r)) // counts whole tables
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer leave()
	st, err := s.qlog.Status(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) purgeLogs(w http.ResponseWriter, r *http.Request) {
	if err := s.qlog.Purge(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.stats != nil {
		// The statistics in memory would save the names again.
		s.stats.ForgetNames()
	}
	s.record(r, "logs.purge", s.cfg.NodeName, audit.Success, nil)
	s.logStatus(w, r)
}
