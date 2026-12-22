// Package dhcp6 is the DHCPv6 server. It gives the IPv6 clients their DNS
// servers and domain search list (stateless, RFC 3736: addresses come from
// SLAAC, the router sets the "O" flag so that the clients ask Leazone) and,
// on the networks that have an IPv6 scope, their addresses (stateful,
// RFC 8415: the router sets the "M" flag).
//
// Without any enabled scope, Solicit and Request messages are ignored and
// counted. Prefix delegation and temporary addresses are not done.
package dhcp6

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/store"
)

// SettingsKey is the key of the settings (replicated settings table).
const SettingsKey = "dhcpv6"

// Limits.
const (
	MaxInterfaces = 32
	MaxDNS        = 8
	MaxDomains    = 6
	MaxRelays     = 64
	DefaultHours  = 24
)

// Config is the DHCPv6 setup, shared by the nodes.
type Config struct {
	Enabled bool `json:"enabled"`
	// Interfaces: names of the interfaces (or VLAN interfaces) to serve.
	Interfaces []string `json:"interfaces"`
	// DNSServers: IPv6 addresses given to the clients. Empty: the IPv6
	// addresses (global or ULA) of this node on the receiving interface.
	DNSServers []string `json:"dnsServers"`
	// Domains: DNS search list.
	Domains []string `json:"domains"`
	// RefreshHours: how often the clients ask again (option 32).
	RefreshHours int `json:"refreshHours"`
	// Relays: IPv6 addresses the relays send from. When there are some, the
	// messages of any other relay are ignored; empty: see relayTrust.
	Relays []string `json:"relays"`
}

// Default is the setup before any change.
func Default() Config {
	return Config{Interfaces: []string{}, DNSServers: []string{}, Domains: []string{}, RefreshHours: DefaultHours, Relays: []string{}}
}

// Normalize cleans a setup and lists what is wrong (field -> French message).
func Normalize(c Config) (Config, map[string]string) {
	errs := map[string]string{}
	out := Config{Enabled: c.Enabled, Interfaces: []string{}, DNSServers: []string{}, Domains: []string{}, RefreshHours: c.RefreshHours,
		Relays: []string{}}
	seen := map[string]bool{}
	for _, n := range c.Interfaces {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if len(n) > 15 || strings.ContainsAny(n, " /\\:") {
			errs["interfaces"] = "nom d'interface invalide : " + n
		}
		out.Interfaces = append(out.Interfaces, n)
	}
	if len(out.Interfaces) > MaxInterfaces {
		errs["interfaces"] = fmt.Sprintf("%d interfaces au plus", MaxInterfaces)
	}
	if c.Enabled && len(out.Interfaces) == 0 {
		errs["interfaces"] = "choisissez au moins une interface"
	}
	for _, s := range c.DNSServers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Zone() != "" {
			errs["dnsServers"] = "adresse IPv6 invalide : " + s
			continue
		}
		out.DNSServers = append(out.DNSServers, a.String())
	}
	if len(out.DNSServers) > MaxDNS {
		errs["dnsServers"] = fmt.Sprintf("%d serveurs au plus", MaxDNS)
	}
	for _, d := range c.Domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		if _, ok := dns.IsDomainName(d); !ok || len(d) > 200 || strings.ContainsAny(d, " *") {
			errs["domains"] = "nom de domaine invalide : " + d
			continue
		}
		out.Domains = append(out.Domains, d)
	}
	if len(out.Domains) > MaxDomains {
		errs["domains"] = fmt.Sprintf("%d domaines au plus", MaxDomains)
	}
	for _, s := range c.Relays {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Zone() != "" {
			errs["relays"] = "adresse IPv6 invalide : " + s
			continue
		}
		if a := a.String(); !slices.Contains(out.Relays, a) {
			out.Relays = append(out.Relays, a)
		}
	}
	if len(out.Relays) > MaxRelays {
		errs["relays"] = fmt.Sprintf("%d relais au plus", MaxRelays)
	}
	if out.RefreshHours == 0 {
		out.RefreshHours = DefaultHours
	}
	if out.RefreshHours < 1 || out.RefreshHours > 168 {
		errs["refreshHours"] = "entre 1 et 168 heures"
	}
	return out, errs
}

// Load reads the saved setup (Default when none).
func Load(ctx context.Context, db *store.DB) (Config, error) {
	c := Default()
	if _, err := db.GetSetting(ctx, SettingsKey, &c); err != nil {
		return Default(), err
	}
	c, _ = Normalize(c)
	return c, nil
}

// Save stores a setup already checked by Normalize.
func Save(ctx context.Context, db *store.DB, c Config) error {
	return db.PutSetting(ctx, SettingsKey, c)
}
