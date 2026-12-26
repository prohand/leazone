// Package ddns registers DHCP leases in DNS: an A or AAAA record in the
// scope's DNS domain and a PTR record in the reverse zone, removed when the
// lease ends. Manual records are never replaced, and a name held by another
// active client is not taken over.
package ddns

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/dhcp6"
	"github.com/prohand/leazone/internal/dhcpconf"
	"github.com/prohand/leazone/internal/dhcpsrv"
	"github.com/prohand/leazone/internal/dnsconf"
)

// Reloader applies DNS changes to the running server.
type Reloader interface{ ReloadSoon() }

// Updater implements dhcpsrv.Hooks, and dhcp6.Hooks through V6.
type Updater struct {
	DNS  *dnsconf.Store
	DHCP *dhcpconf.Store
	// DHCP6: IPv6 scopes and reservations (nil: none).
	DHCP6  *dhcp6.ConfStore
	Reload Reloader
	Log    *slog.Logger
	// Active tells whether a lease owner still holds a bound lease.
	Active func(owner string) bool
	// Shares tells whether owner may take a name that other, a lease of the
	// other address family, has: they are the same device (nil: never).
	Shares func(other, owner string) bool
	// Follow is called when owner is refused a name that other, another lease
	// of the same address family, holds: they may be one device that changed
	// network (nil: nothing is done). It must not block.
	Follow func(other, owner string)
	// Settle is called when owner is refused a name that others (the leases of
	// one device) have here, while the peer gave it to owner: both nodes must
	// keep the same one (nil: nothing is done). It must not block.
	Settle func(others []string, owner string)
}

// V6 registers the DHCPv6 leases.
type V6 struct{ *Updater }

// v6Prefix marks the owners of the DHCPv6 leases.
const v6Prefix = "v6|"

// Owner6 is the DNS owner key of a DHCPv6 lease.
func Owner6(l dhcp6.Lease) string { return v6Prefix + l.ScopeID + "|" + l.Key() }

func isV6(owner string) bool { return strings.HasPrefix(owner, v6Prefix) }

// named is what the registration needs of a lease, IPv4 or IPv6.
type named struct {
	owner, scopeID string
	ip             netip.Addr
	mac            string // of the device, as far as this node can tell
	hostname       string
	domain         string // "" when the scope registers nothing
	// reserved: host name of the reservation of this address when it is for
	// this client, else "".
	reserved string
	// byPeer: the other node gave the name to this lease.
	byPeer bool
}

func (l named) typ() string {
	if l.ip.Is4() {
		return "A"
	}
	return "AAAA"
}

// EngineHolders returns the Active and Shares functions of a node.
func EngineHolders(v4 *dhcpsrv.Engine, v6 *dhcp6.Engine) (active func(string) bool, shares func(string, string) bool) {
	return holders(func(owner string) *dhcpsrv.Lease {
		scope, key, _ := strings.Cut(owner, "|")
		return v4.Holder(scope, key)
	}, func(owner string) *dhcp6.Lease {
		scope, key, _ := strings.Cut(strings.TrimPrefix(owner, v6Prefix), "|")
		return v6.Holder(scope, key)
	})
}

// EngineFollow returns the Follow function of a node.
func EngineFollow(v4 *dhcpsrv.Engine) func(other, owner string) {
	return func(other, owner string) {
		if isV6(other) || isV6(owner) {
			return // no way to ask whether an IPv6 address is still used
		}
		fs, fk, _ := strings.Cut(other, "|")
		ts, tk, _ := strings.Cut(owner, "|")
		v4.NameFollows(fs, fk, ts, tk)
	}
}

// EngineSettle returns the Settle function of a node. Each node may have given
// a name to another device while they were cut from each other, or heard of the
// two devices in another order.
func EngineSettle(v4 *dhcpsrv.Engine, v6 *dhcp6.Engine) func(others []string, owner string) {
	type engine interface {
		PassName(scope, key string, next func())
		NameAgain(scope, key string)
		TellName(scope, key string)
	}
	// of returns the engine and the key of an owner, the node that gave its
	// lease, and the MAC address of an IPv4 device.
	of := func(owner string) (e engine, scope, key, node, mac string) {
		scope, key, _ = strings.Cut(strings.TrimPrefix(owner, v6Prefix), "|")
		if isV6(owner) {
			if l := v6.Holder(scope, key); l != nil {
				return v6, scope, key, l.Owner, ""
			}
		} else if l := v4.Holder(scope, key); l != nil {
			return v4, scope, key, l.Owner, l.MAC
		}
		return nil, "", "", "", ""
	}
	return func(others []string, owner string) {
		hw, sw, kw, nw, mw := of(owner)
		if hw == nil {
			return
		}
		keep := false
		next := func() { hw.NameAgain(sw, kw) }
		var tell []func()
		for _, other := range others {
			ho, so, ko, no, mo := of(other)
			if ho == nil {
				continue
			}
			if mo != "" && mo == mw {
				return // one device that changed network: see Follow
			}
			// A node that gave both leases knew them both: its choice holds, the
			// name is not taken from the device that had it first. Else any rule
			// does, if it is the same on both nodes: IPv4 first, as in plan.
			if no == nw {
				keep = keep || no == v4.NodeID
			} else {
				keep = keep || !isV6(other) && isV6(owner) || isV6(other) == isV6(owner) && other < owner
			}
			tell = append(tell, func() { ho.TellName(so, ko) })
			after := next
			next = func() { ho.PassName(so, ko, after) }
		}
		if !keep {
			next()
			return
		}
		for _, f := range tell {
			f()
		}
	}
}

// Holders is EngineHolders for two lists of leases.
func Holders(v4 func() []dhcpsrv.Lease, v6 func() []dhcp6.Lease) (active func(string) bool, shares func(string, string) bool) {
	return holders(func(owner string) *dhcpsrv.Lease {
		for _, l := range v4() {
			if l.State == dhcpsrv.StateBound && l.Active(time.Now()) && Owner(l.ScopeID, l) == owner {
				return &l
			}
		}
		return nil
	}, func(owner string) *dhcp6.Lease {
		for _, l := range v6() {
			if l.State == dhcp6.StateBound && l.Active(time.Now()) && Owner6(l) == owner {
				return &l
			}
		}
		return nil
	})
}

// holders: find4 and find6 return the bound lease of an owner, nil if none.
func holders(find4 func(string) *dhcpsrv.Lease, find6 func(string) *dhcp6.Lease) (active func(string) bool, shares func(string, string) bool) {
	active = func(owner string) bool {
		if isV6(owner) {
			return find6(owner) != nil
		}
		return find4(owner) != nil
	}
	shares = func(other, owner string) bool {
		o4, o6 := owner, other
		if isV6(owner) {
			o4, o6 = other, owner
		}
		l4, l6 := find4(o4), find6(o6)
		if l4 == nil || l6 == nil {
			return false
		}
		// An IPv4 identifier made of the DUID (RFC 4361) proves nothing: any
		// host can copy it. Without the MAC address of the IPv6 device, the
		// name stays with the first of the two leases.
		mac := l6.DeviceMAC()
		return mac != "" && mac == l4.MAC
	}
	return active, shares
}

// recordTTL is short so clients follow address changes quickly.
const recordTTL = 300

// Owner is the DNS owner key of a lease.
func Owner(scopeID string, l dhcpsrv.Lease) string { return scopeID + "|" + l.Key() }

// forbiddenNames are never registered for a client that names itself:
// clients look them up to find a proxy configuration (WPAD), an IPv6
// tunnel (ISATAP) or the local host, so a client registering them could
// intercept the traffic of the others. A reservation created by the admin
// may still use them.
var forbiddenNames = map[string]bool{"wpad": true, "isatap": true, "localhost": true}

// ForbiddenName reports whether a client-chosen host name is refused.
func ForbiddenName(host string) bool { return forbiddenNames[strings.ToLower(host)] }

// Bound registers the lease and returns the FQDN ("" when nothing registered).
// When the records of the lease are already the ones wanted (a renewal, the
// same client re-binding), nothing is written and DNS is not reloaded.
func (u *Updater) Bound(ctx context.Context, sc *dhcpconf.Scope, l dhcpsrv.Lease) string {
	x := named{owner: Owner(sc.ID, l), scopeID: sc.ID, ip: l.IP, mac: l.MAC, hostname: l.Hostname, byPeer: l.Named != nil && *l.Named}
	if sc.DDNSEnabled {
		x.domain = sc.DDNSDomain
	}
	if x.domain != "" {
		if r, err := u.DHCP.ReservationAt(ctx, sc.ID, l.IP.String()); err == nil &&
			(r.MAC != "" && r.MAC == l.MAC || r.ClientID != "" && r.ClientID == l.ClientID) {
			x.reserved = r.Hostname
		}
	}
	return u.bound(ctx, x)
}

// Bound registers a DHCPv6 lease.
func (u V6) Bound(ctx context.Context, sc *dhcp6.Scope, l dhcp6.Lease) string {
	x := named{owner: Owner6(l), scopeID: sc.ID, ip: l.IP, mac: l.DeviceMAC(), hostname: l.Hostname, byPeer: l.Named != nil && *l.Named}
	if sc.DDNSEnabled {
		x.domain = sc.DDNSDomain
	}
	if x.domain != "" {
		if r, err := u.DHCP6.ReservationAt(ctx, sc.ID, l.IP.String()); err == nil && r.Holds(&l) {
			x.reserved = r.Hostname
		}
	}
	return u.bound(ctx, x)
}

func (u *Updater) bound(ctx context.Context, l named) string {
	owner := l.owner
	fqdn, want := u.plan(ctx, l)
	if have, err := u.DNS.DHCPOwnerRecords(ctx, owner); err == nil && sameRecords(have, want) {
		return fqdn
	}
	// The client may have changed its name: drop what it had before.
	if _, err := u.DNS.DeleteDHCPOwner(ctx, owner); err != nil {
		u.Log.Warn("DDNS cleanup", "err", err)
	}
	defer u.Reload.ReloadSoon()
	for i, r := range want {
		if err := u.DNS.PutDHCPRecord(ctx, r.ZoneID, r.Name, r.Type, r.TTL, r.Data, owner); err != nil {
			u.Log.Warn("DDNS "+r.Type+" record", "err", err)
			if i == 0 {
				return "" // no address record: nothing registered
			}
		}
	}
	if fqdn != "" {
		u.Log.Info("DDNS registered", "name", fqdn, "ip", l.ip)
	}
	return fqdn
}

// plan computes the records a lease should have (address first, then PTR)
// and its FQDN; none when the lease gets no name.
func (u *Updater) plan(ctx context.Context, l named) (string, []dnsconf.DHCPRecord) {
	// A reservation with a host name wins over what the client sends.
	host, reserved, owner := l.hostname, l.reserved != "", l.owner
	if reserved {
		host = l.reserved
	}
	if host == "" || l.domain == "" {
		return "", nil
	}
	if !reserved && ForbiddenName(host) {
		u.Log.Warn("DDNS: reserved name refused for a client", "name", host, "ip", l.ip, "mac", l.mac)
		return "", nil
	}
	// The name of a reservation belongs to it, even while the reserved
	// device is off: a client naming itself "nas" must not take it.
	if !reserved && u.reservedName(ctx, l, host) {
		u.Log.Warn("DDNS: name of a reservation refused for a client", "name", host, "ip", l.ip, "mac", l.mac)
		return "", nil
	}
	// The zone is created with the scope (on the primary): never create
	// config from here, this also runs on secondaries.
	zone, err := u.DNS.ZoneByName(ctx, l.domain)
	if err != nil {
		u.Log.Warn("DDNS zone missing", "zone", l.domain, "err", err)
		return "", nil
	}
	owners, err := u.DNS.Owners(ctx, zone.ID, host)
	if err != nil {
		return "", nil
	}
	has := slices.ContainsFunc(owners, func(o dnsconf.RecordOwner) bool { return o.Owner == owner })
	for _, o := range owners {
		if o.Source == "manual" {
			u.Log.Info("DDNS: name kept by a manual record", "name", host+"."+zone.Name, "ip", l.ip)
			return "", nil
		}
		if o.Owner == owner {
			continue
		}
		if isV6(o.Owner) != isV6(owner) && (u.Shares != nil && u.Shares(o.Owner, owner) || reserved && u.reservedOwner(ctx, l.domain, host, o.Owner)) {
			continue // the IPv4 and IPv6 addresses of one device
		}
		if has && isV6(o.Owner) && !isV6(owner) {
			continue // the IPv4 lease keeps a name it already has
		}
		if reserved {
			// The reservation takes its name back from a client that
			// registered it before the reservation existed.
			if _, err := u.DNS.DeleteDHCPOwner(ctx, o.Owner); err != nil {
				u.Log.Warn("DDNS cleanup", "err", err)
			}
			continue
		}
		if u.Active != nil && u.Active(o.Owner) {
			u.Log.Info("DDNS: name already used by another client", "name", host+"."+zone.Name, "ip", l.ip)
			if u.Follow != nil && isV6(o.Owner) == isV6(owner) {
				u.Follow(o.Owner, owner)
			}
			if u.Settle != nil && l.byPeer {
				u.Settle(u.others(owners, owner), owner)
			}
			return "", nil
		}
	}
	// A name the administrator gives with the "*" of the zone, or in a view
	// only, looks free: a client gets it with a reservation.
	if !reserved && len(u.reservationsNamed(ctx, l.domain, host)) == 0 {
		by, err := u.DNS.Shadows(ctx, zone.ID, host)
		if err != nil {
			return "", nil
		}
		if by != "" {
			u.Log.Warn("DDNS: name already answered by a manual record (wildcard or view) refused for a client",
				"name", host+"."+zone.Name, "record", by, "ip", l.ip, "mac", l.mac)
			return "", nil
		}
	}
	ttl := uint32(recordTTL)
	if zone.TTL < ttl {
		ttl = zone.TTL
	}
	fqdn := host + "." + zone.Name + "."
	want := []dnsconf.DHCPRecord{{ZoneID: zone.ID, Name: host, Type: l.typ(), TTL: ttl, Data: dnsconf.RecordData{IP: l.ip.String()}}}
	// PTR in the reverse zone (created with the scope).
	if rz, rel, ok := u.reverse(ctx, l.ip); ok {
		want = append(want, dnsconf.DHCPRecord{ZoneID: rz.ID, Name: rel, Type: "PTR", TTL: ttl, Data: dnsconf.RecordData{Target: fqdn}})
	}
	return fqdn, want
}

// others lists the active leases, except owner, among those that have a name.
func (u *Updater) others(owners []dnsconf.RecordOwner, owner string) []string {
	var out []string
	for _, o := range owners {
		if o.Owner != owner && !slices.Contains(out, o.Owner) && u.Active(o.Owner) {
			out = append(out, o.Owner)
		}
	}
	return out
}

// reservedName reports whether host is the name of a reservation in a scope
// that registers names in the domain of the lease. The device the
// reservation is for may use it with its other address family.
func (u *Updater) reservedName(ctx context.Context, l named, host string) bool {
	v6 := isV6(l.owner)
	for _, r := range u.reservationsNamed(ctx, l.domain, host) {
		if r.v6 == v6 || l.mac == "" || r.mac != l.mac {
			return true
		}
	}
	return false
}

// reservedOwner reports whether the owner's records come from a reservation
// that has this name too: the administrator gave it to both families.
func (u *Updater) reservedOwner(ctx context.Context, domain, host, owner string) bool {
	recs, err := u.DNS.DHCPOwnerRecords(ctx, owner)
	if err != nil {
		return false
	}
	for _, r := range u.reservationsNamed(ctx, domain, host) {
		for _, rec := range recs {
			if r.v6 == isV6(owner) && rec.Data.IP == r.ip {
				return true
			}
		}
	}
	return false
}

type namedRes struct {
	v6      bool
	ip, mac string
}

// reservationsNamed lists the reservations with this host name in the
// scopes, IPv4 and IPv6, that register names in domain.
func (u *Updater) reservationsNamed(ctx context.Context, domain, host string) []namedRes {
	var out []namedRes
	res, _ := u.DHCP.ReservationsNamed(ctx, domain, host)
	for _, r := range res {
		out = append(out, namedRes{ip: r.IP, mac: r.MAC})
	}
	if u.DHCP6 == nil {
		return out
	}
	res6, _ := u.DHCP6.ReservationsNamed(ctx, domain, host)
	for _, r := range res6 {
		out = append(out, namedRes{v6: true, ip: r.IP, mac: r.MAC})
	}
	return out
}

// sameRecords reports whether two record lists hold the same records.
func sameRecords(a, b []dnsconf.DHCPRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		found := false
		for _, y := range b {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// reverse finds the reverse zone holding ip and the relative PTR name.
func (u *Updater) reverse(ctx context.Context, ip netip.Addr) (*dnsconf.Zone, string, bool) {
	for _, c := range reverseNames(ip) {
		if z, err := u.DNS.ZoneByName(ctx, c.zone); err == nil {
			return z, c.name, true
		}
	}
	return nil, "", false
}

// reverseName is a place where the PTR record of an address may be.
type reverseName struct{ zone, name string }

// reverseNames lists the reverse zones that may hold ip, the longest first,
// down to a /8, or to a /16 for an IPv6 address.
func reverseNames(ip netip.Addr) []reverseName {
	var labels, rel []string
	last := 3 // labels of the shortest zone
	if ip.Is6() {
		full, err := dnsconf.ReverseZone(netip.PrefixFrom(ip, 124)) // without the last digit
		if err != nil {
			return nil
		}
		b := ip.As16()
		labels, rel, last = strings.Split(full, "."), []string{fmt.Sprintf("%x", b[15]&0xf)}, 6
	} else {
		b := ip.As4()
		labels, rel = []string{fmt.Sprint(b[2]), fmt.Sprint(b[1]), fmt.Sprint(b[0]), "in-addr", "arpa"}, []string{fmt.Sprint(b[3])}
	}
	var out []reverseName
	for ; len(labels) >= last; labels = labels[1:] {
		out = append(out, reverseName{strings.Join(labels, "."), strings.Join(rel, ".")})
		rel = append(rel, labels[0])
	}
	return out
}

// Ended removes the records of a lease that ended. Records the same client
// registered since for another address (a newer lease) are kept.
func (u *Updater) Ended(ctx context.Context, sc *dhcpconf.Scope, l dhcpsrv.Lease) {
	u.ended(ctx, Owner(sc.ID, l), l.IP)
}

// Ended removes the records of a DHCPv6 lease.
func (u V6) Ended(ctx context.Context, _ *dhcp6.Scope, l dhcp6.Lease) { u.ended(ctx, Owner6(l), l.IP) }

func (u *Updater) ended(ctx context.Context, owner string, ip netip.Addr) {
	n, err := u.DNS.DeleteDHCPOwnerAt(ctx, owner, ip)
	if err != nil {
		u.Log.Warn("DDNS removal", "err", err)
		return
	}
	if n > 0 {
		u.Log.Info("DDNS removed", "ip", ip, "records", n)
		u.Reload.ReloadSoon()
	}
}
