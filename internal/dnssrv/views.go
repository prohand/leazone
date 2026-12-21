package dnssrv

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/dnsconf"
)

// Views (split-horizon): a client belongs to one view at most, the one with
// the most specific network that contains it. Each view gets its own full
// set of zones, so that lookups, wildcards and DNSSEC (signatures and denial
// of existence) work inside a view as they do without views.

type viewSet struct {
	nets  []viewNet           // longest prefix first
	zones map[string]*zoneSet // by view id, only the views used by a record
}

type viewNet struct {
	prefix   netip.Prefix
	id, name string
}

// of returns the view of client (the zero viewNet for none).
func (vs *viewSet) of(client netip.Addr) viewNet {
	client = client.Unmap()
	for _, n := range vs.nets {
		if n.prefix.Contains(client) {
			return n
		}
	}
	return viewNet{}
}

// SetViews sets the views used by the next Load.
func (e *Engine) SetViews(v []*dnsconf.View) { e.viewsCfg.Store(&v) }

// zonesFor returns the zones as client sees them.
func (st *state) zonesFor(client netip.Addr) *zoneSet {
	if len(st.views.zones) > 0 {
		if zs := st.views.zones[st.views.of(client).id]; zs != nil {
			return zs
		}
	}
	return st.zones
}

// buildViews builds the zones of every view. zs holds those without view:
// they are shared, except the ones with records of the view.
func buildViews(views []*dnsconf.View, zones []*dnsconf.Zone, recs map[string][]*dnsconf.Record, zs *zoneSet, sg *signing) viewSet {
	out := viewSet{zones: map[string]*zoneSet{}}
	for _, v := range views {
		for _, n := range v.Networks {
			if p, err := netip.ParsePrefix(n); err == nil {
				out.nets = append(out.nets, viewNet{p, v.ID, v.Name})
			}
		}
		var mine []*dnsconf.Zone
		viewRecs := map[string][]*dnsconf.Record{}
		for _, z := range zones {
			if l := recordsOf(recs[z.ID], v.ID); l != nil {
				mine = append(mine, z)
				viewRecs[z.ID] = l
			}
		}
		if len(mine) == 0 {
			continue
		}
		set := buildZones(mine, viewRecs, sg)
		for name, z := range zs.zones {
			if set.zones[name] == nil {
				set.zones[name] = z
			}
		}
		out.zones[v.ID] = set
	}
	slices.SortStableFunc(out.nets, func(a, b viewNet) int { return b.prefix.Bits() - a.prefix.Bits() })
	return out
}

// recordsOf returns the records of a zone seen in a view, nil when it has
// none of its own. The A, AAAA and CNAME records of the view replace the
// default ones of the same name.
func recordsOf(recs []*dnsconf.Record, view string) []*dnsconf.Record {
	own := map[string]bool{}
	for _, r := range recs {
		if r.ViewID == view {
			own[strings.ToLower(r.Name)] = true
		}
	}
	if len(own) == 0 {
		return nil
	}
	var out []*dnsconf.Record
	for _, r := range recs {
		switch {
		case r.ViewID == view:
		case r.ViewID != "", own[strings.ToLower(r.Name)] && slices.Contains(dnsconf.ViewTypes, r.Type):
			continue
		}
		out = append(out, r)
	}
	return out
}

// defaultRecords leaves out the records limited to a view.
func defaultRecords(recs map[string][]*dnsconf.Record) map[string][]*dnsconf.Record {
	out := make(map[string][]*dnsconf.Record, len(recs))
	for id, list := range recs {
		if slices.ContainsFunc(list, func(r *dnsconf.Record) bool { return r.ViewID != "" }) {
			list = slices.DeleteFunc(slices.Clone(list), func(r *dnsconf.Record) bool { return r.ViewID != "" })
		}
		out[id] = list
	}
	return out
}
