package dnsupdate

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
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
	// Audit records an entry of the audit log (nil: none). throttle is
	// set for refusals: at most one entry per AuditWindow for that key.
	Audit func(ctx context.Context, e audit.Entry, throttle string)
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
	refuse := func(rcode int, reason string) int {
		h.Log.Info("DNS update refused", "key", keyName, "zone", zoneName, "client", client, "rcode", dns.RcodeToString[rcode],
			"reason", reason)
		entry.Details["rcode"], entry.Details["reason"] = dns.RcodeToString[rcode], reason
		h.audit(ctx, entry, actor+"|"+zoneName+"|"+reason)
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
	entry.Details["changes"] = res.Changes
	h.audit(wctx, entry, "")
	return dns.RcodeSuccess
}

func (h *Handler) audit(ctx context.Context, e audit.Entry, throttle string) {
	if h.Audit != nil {
		h.Audit(ctx, e, throttle)
	}
}

// AuditWindow is the throttle window of the refused updates in the audit
// log: a misconfigured client retrying in a loop writes one entry.
const AuditWindow = 10 * time.Minute
