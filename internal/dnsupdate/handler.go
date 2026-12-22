package dnsupdate

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

// Handler applies the dynamic updates of the DNS server (dnssrv.Updater).
// The server has already checked the TSIG signature.
type Handler struct {
	DNS  *dnsconf.Store
	Keys *Store
	Log  *slog.Logger
	// BeginWrite, when set (cluster), tells whether this node may change
	// the configuration (primary) and holds that right until done.
	BeginWrite func() (done func(), err error)
	// AfterWrite, when set, waits until the change is replicated.
	AfterWrite func(ctx context.Context)
	// Reload applies the new records to the DNS engine.
	Reload func(ctx context.Context) error
	// Audit records an entry of the audit log (nil: none). throttle is set
	// for refusals and for a flood of updates: at most one entry per
	// AuditWindow for that key.
	Audit func(ctx context.Context, e audit.Entry, throttle string)

	mu      sync.Mutex
	applied map[string]*budget // by key name: entries of accepted updates
}

// Accepted updates written to the audit log one by one: auditBurst at once,
// then one every auditEvery. A key that sends more has them grouped, like the
// refusals: changing the same records back and forth must not fill the disk.
const (
	auditBurst = 200
	auditEvery = 10 * time.Second
	// What an entry keeps of the changes of one update.
	auditChanges   = 20
	auditChangeLen = 200
)

// budget is a number of entries left, given back with time.
type budget struct {
	left float64
	at   time.Time
}

// detailed reports whether one more accepted update of a key has its own
// audit entry.
func (h *Handler) detailed(key string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.applied[key]
	if b == nil {
		if h.applied == nil {
			h.applied = map[string]*budget{}
		}
		b = &budget{left: auditBurst, at: now}
		h.applied[key] = b
	}
	b.left = min(auditBurst, b.left+float64(now.Sub(b.at))/float64(auditEvery))
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// auditedChanges are the changes as written in the audit log: the first ones,
// shortened, and how many there were when some are left out.
func auditedChanges(details map[string]any, changes []string) {
	out := make([]string, 0, min(len(changes), auditChanges))
	for _, c := range changes[:min(len(changes), auditChanges)] {
		if len(c) > auditChangeLen {
			c = strings.ToValidUTF8(c[:auditChangeLen], "") + "…"
		}
		out = append(out, c)
	}
	details["changes"] = out
	if len(changes) > len(out) {
		details["changeCount"] = len(changes)
	}
}

// Update implements dnssrv.Updater.
func (h *Handler) Update(ctx context.Context, keyName string, r *dns.Msg, client netip.Addr) int {
	// Zone section: one zone, type SOA, class IN (RFC 2136 §3.1).
	if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeSOA || r.Question[0].Qclass != dns.ClassINET {
		return dns.RcodeFormatError
	}
	zoneName := strings.ToLower(strings.TrimSuffix(r.Question[0].Name, "."))
	actor := "tsig:" + strings.TrimSuffix(keyName, ".")
	entry := audit.Entry{Actor: actor, IP: client.String(), Action: "dns.update", Target: zoneName, Result: audit.Failure,
		Details: map[string]any{}}
	zoneID := ""
	refuse := func(rcode int, reason string) int {
		h.Log.Info("DNS update refused", "key", keyName, "zone", zoneName, "client", client, "rcode", dns.RcodeToString[rcode],
			"reason", reason)
		entry.Details["rcode"], entry.Details["reason"] = dns.RcodeToString[rcode], reason
		// Not the zone name nor the reason, which hold text of the client: a
		// new one each time would write an entry each time.
		h.audit(ctx, entry, actor+"|"+zoneID+"|"+dns.RcodeToString[rcode])
		return rcode
	}
	key, err := h.Keys.ByName(ctx, keyName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return refuse(dns.RcodeRefused, "clé supprimée")
		}
		h.Log.Error("DNS update", "err", err)
		return dns.RcodeServerFailure
	}
	z, err := h.DNS.ZoneByName(ctx, zoneName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return refuse(dns.RcodeNotAuth, "zone inconnue de Leazone")
		}
		h.Log.Error("DNS update", "err", err)
		return dns.RcodeServerFailure
	}
	zoneID = z.ID
	if key.Usage != UsageUpdate || !slices.Contains(key.Zones, z.ID) {
		return refuse(dns.RcodeRefused, "clé non autorisée pour cette zone")
	}
	// Only the primary of a cluster changes the configuration.
	done := func() {}
	if h.BeginWrite != nil {
		d, err := h.BeginWrite()
		if err != nil {
			return refuse(dns.RcodeRefused, "nœud secondaire : envoyez la mise à jour au primaire ("+err.Error()+")")
		}
		done = d
	}
	res, err := func() (*dnsconf.UpdateResult, error) {
		defer done()
		return h.DNS.ApplyUpdate(ctx, z.ID, r.Answer, r.Ns, key.Allows)
	}()
	if err != nil {
		h.Log.Error("DNS update", "zone", zoneName, "err", err)
		return dns.RcodeServerFailure
	}
	if res.Rcode != dns.RcodeSuccess {
		return refuse(res.Rcode, res.Reason)
	}
	if len(res.Changes) == 0 {
		return dns.RcodeSuccess // nothing to change (prerequisites only, or already done)
	}
	wctx := context.WithoutCancel(ctx)
	if h.AfterWrite != nil {
		h.AfterWrite(wctx)
	}
	if h.Reload != nil {
		if err := h.Reload(wctx); err != nil {
			h.Log.Error("DNS reload after update", "err", err)
		}
	}
	h.Log.Info("DNS update applied", "key", keyName, "zone", zoneName, "client", client, "changes", len(res.Changes))
	entry.Result = audit.Success
	auditedChanges(entry.Details, res.Changes)
	throttle := ""
	if !h.detailed(keyName, time.Now()) {
		throttle = actor + "|applied"
	}
	h.audit(wctx, entry, throttle)
	return dns.RcodeSuccess
}

func (h *Handler) audit(ctx context.Context, e audit.Entry, throttle string) {
	if h.Audit != nil {
		h.Audit(ctx, e, throttle)
	}
}

// AuditWindow is the throttle window of the audit entries (see Audit): a misconfigured client retrying in a loop writes one entry.
const AuditWindow = 10 * time.Minute
