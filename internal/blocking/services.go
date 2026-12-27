package blocking

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/ids"
)

// ServicesKey is the key of the blocked services and safe search in the
// replicated settings table: like the notifications, they reach the other
// node (even one still on an older version, which ignores them) and the
// backups without a table of their own.
const ServicesKey = "blocking_services"

// MaxServiceRules is the largest number of rules.
const MaxServiceRules = 100

// TargetAll is the target kind of a rule for every client.
const TargetAll = "all"

// ServiceSet is what a rule does: services blocked, searches filtered.
type ServiceSet struct {
	Services   []string   `json:"services"` // ids of the catalogue
	SafeSearch SafeSearch `json:"safeSearch"`
}

// ServiceRule applies a ServiceSet to a target, at some hours or always.
//
// Rules add up (every rule that applies counts), next to the policies which
// only turn the block lists on or off. A policy "off" still wins over a rule
// for a wider target: a computer left out of the blocking stays out.
type ServiceRule struct {
	ID         string `json:"id"`
	TargetKind string `json:"targetKind"` // all, interface, vlan, network
	Target     string `json:"target"`
	Enabled    bool   `json:"enabled"`
	ServiceSet
	Schedule *Schedule `json:"schedule"` // nil = always
	Comment  string    `json:"comment"`
}

// ServiceConfig is the whole setting. Global is the one-click part: every
// client, always.
type ServiceConfig struct {
	Global ServiceSet     `json:"global"`
	Rules  []*ServiceRule `json:"rules"`
}

func (s *ServiceSet) validate(errs map[string]string) {
	out := []string{}
	for _, id := range s.Services {
		if _, ok := serviceByID[id]; !ok {
			errs["services"] = "service inconnu : " + strconv.Quote(id)
			continue
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	s.Services = out
	switch s.SafeSearch.YouTube {
	case "", YouTubeModerate, YouTubeStrict:
	default:
		errs["safeSearch.youtube"] = "moderate ou strict"
	}
}

func (r *ServiceRule) validate() error {
	errs := dnsconf.Validation{}
	if r.TargetKind == TargetAll {
		r.Target = ""
	} else {
		validateTarget(r.TargetKind, &r.Target, errs)
	}
	r.ServiceSet.validate(errs)
	if len(r.Services) == 0 && r.SafeSearch.empty() && len(errs) == 0 {
		errs["services"] = "choisissez au moins un service ou une recherche sécurisée"
	}
	r.Comment = strings.TrimSpace(r.Comment)
	if utf8.RuneCountInString(r.Comment) > 200 {
		errs["comment"] = "200 caractères maximum"
	}
	if r.Schedule != nil {
		r.Schedule.validate(errs)
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

// Services returns the blocked services and the safe search rules.
func (s *Store) Services(ctx context.Context) (ServiceConfig, error) {
	var c ServiceConfig
	_, err := s.db.GetSetting(ctx, ServicesKey, &c)
	if c.Global.Services == nil {
		c.Global.Services = []string{}
	}
	if c.Rules == nil {
		c.Rules = []*ServiceRule{}
	}
	c.Rules = slices.DeleteFunc(c.Rules, func(r *ServiceRule) bool { return r == nil })
	for _, r := range c.Rules {
		if r.Services == nil {
			r.Services = []string{}
		}
	}
	return c, err
}

// changeServices reads, changes and stores the setting.
func (s *Store) changeServices(ctx context.Context, change func(*ServiceConfig) error) error {
	s.svcMu.Lock()
	defer s.svcMu.Unlock()
	c, err := s.Services(ctx)
	if err != nil {
		return err
	}
	if err := change(&c); err != nil {
		return err
	}
	return s.db.PutSetting(ctx, ServicesKey, c)
}

// SetGlobalServices replaces what applies to every client at all times.
func (s *Store) SetGlobalServices(ctx context.Context, in ServiceSet) (ServiceSet, error) {
	errs := dnsconf.Validation{}
	if in.validate(errs); len(errs) > 0 {
		return in, errs
	}
	return in, s.changeServices(ctx, func(c *ServiceConfig) error {
		c.Global = in
		return nil
	})
}

// SaveServiceRule creates (id == "") or updates a rule.
func (s *Store) SaveServiceRule(ctx context.Context, id string, r ServiceRule) (*ServiceRule, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	err := s.changeServices(ctx, func(c *ServiceConfig) error {
		if id == "" {
			if len(c.Rules) >= MaxServiceRules {
				return dnsconf.ErrConflict{Msg: strconv.Itoa(MaxServiceRules) + " règles au maximum"}
			}
			r.ID = ids.New()
			c.Rules = append(c.Rules, &r)
			return nil
		}
		i := slices.IndexFunc(c.Rules, func(x *ServiceRule) bool { return x.ID == id })
		if i < 0 {
			return ErrNotFound
		}
		r.ID = id
		c.Rules[i] = &r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteServiceRule removes a rule.
func (s *Store) DeleteServiceRule(ctx context.Context, id string) error {
	return s.changeServices(ctx, func(c *ServiceConfig) error {
		n := len(c.Rules)
		c.Rules = slices.DeleteFunc(c.Rules, func(x *ServiceRule) bool { return x.ID == id })
		if len(c.Rules) == n {
			return ErrNotFound
		}
		return nil
	})
}

// ---- engine side ----

// Precision of a target: the most precise policy decides, and a policy "off"
// silences the rules of the less precise targets.
const (
	rankDefault   = -1 // no policy matched
	rankAll       = 0
	rankInterface = 1
	rankVLAN      = 2
	rankNetwork   = 3 // + prefix length
)

// svcRule is a rule ready to be evaluated.
type svcRule struct {
	kind     string
	prefix   netip.Prefix
	vlan     int
	iface    string
	rank     int
	services map[int]bool // index in Services
	safe     SafeSearch
	schedule *Schedule
	where    string // French, for the explanations
}

// compileRules prepares the rules. What this version does not know (a
// service added by a newer one) is left out.
func compileRules(c ServiceConfig) []svcRule {
	all := []*ServiceRule{{TargetKind: TargetAll, Enabled: true, ServiceSet: c.Global}}
	var out []svcRule
	for _, r := range append(all, c.Rules...) {
		if r == nil || !r.Enabled {
			continue
		}
		x := svcRule{kind: r.TargetKind, schedule: r.Schedule, safe: r.SafeSearch, services: map[int]bool{}}
		for _, id := range r.Services {
			if i, ok := serviceByID[id]; ok {
				x.services[i] = true
			}
		}
		if len(x.services) == 0 && x.safe.empty() {
			continue
		}
		switch r.TargetKind {
		case TargetAll:
			x.rank, x.where = rankAll, "partout"
		case "interface":
			x.rank, x.iface, x.where = rankInterface, r.Target, "interface "+r.Target
		case "vlan":
			v, err := strconv.Atoi(r.Target)
			if err != nil {
				continue
			}
			x.rank, x.vlan, x.where = rankVLAN, v, "VLAN "+r.Target
		case "network":
			pf, err := netip.ParsePrefix(r.Target)
			if err != nil {
				continue
			}
			x.rank, x.prefix, x.where = rankNetwork+pf.Bits(), pf, "réseau "+r.Target
		default:
			continue
		}
		if r.Schedule != nil {
			x.where += ", " + r.Schedule.String()
		}
		out = append(out, x)
	}
	return out
}

// origin is what the server knows about where a query comes from.
type origin struct {
	client netip.Addr
	vlan   int
	iface  string
}

// matches reports whether the rule is for this client (whatever the hour).
func (r *svcRule) matches(o origin) bool {
	switch r.kind {
	case TargetAll:
		return true
	case "network":
		return r.prefix.Contains(o.client)
	case "vlan":
		return o.vlan == r.vlan && r.vlan > 0
	case "interface":
		return o.iface == r.iface && r.iface != ""
	}
	return false
}

// verdict is what the policies say for a client.
type verdict struct {
	on   bool // the block lists apply
	rank int  // precision of the policy that decided
}

// applies reports whether the rule is in force for this client now.
func (r *svcRule) applies(o origin, v verdict, now time.Time) bool {
	return r.matches(o) && (v.on || v.rank <= r.rank) && r.schedule.ActiveAt(now)
}

// blockedService looks for a rule in force that blocks name.
func (s *snapshot) blockedService(name string, o origin, v verdict, now time.Time) (d Decision, ok bool) {
	if len(s.rules) == 0 {
		return d, false
	}
	ok = suffixes(name, func(n string) bool {
		i, found := serviceByDomain[n]
		if !found {
			return false
		}
		for k := range s.rules {
			if r := &s.rules[k]; r.services[i] && r.applies(o, v, now) {
				d = Decision{Blocked: true, Reason: "service « " + Services[i].Name + " » (" + r.where + ")", Matched: n}
				return true
			}
		}
		return false
	})
	return d, ok
}

// safeTarget returns the host name must be redirected to by the rules in
// force ("" = none). Strict wins over moderate.
func (s *snapshot) safeTarget(name string, o origin, v verdict, now time.Time) (target, where string, p provider) {
	if len(s.rules) == 0 {
		return "", "", 0
	}
	p, ok := safeHosts[name]
	if !ok {
		return "", "", 0
	}
	for k := range s.rules {
		r := &s.rules[k]
		t := r.safe.target(p)
		if t == "" || (target != "" && r.safe.YouTube != YouTubeStrict) || !r.applies(o, v, now) {
			continue
		}
		target, where = t, r.where
	}
	return target, where, p
}

// otherRules lists the rules about name that are not in force for this
// client now, for the "test a domain" tool.
func (s *snapshot) otherRules(name string, o origin, v verdict, now time.Time) []string {
	out := []string{}
	prov, safe := safeHosts[name]
	for k := range s.rules {
		r := &s.rules[k]
		if r.applies(o, v, now) {
			continue
		}
		suffixes(name, func(n string) bool {
			i, ok := serviceByDomain[n]
			if ok && r.services[i] {
				out = append(out, "service « "+Services[i].Name+" » bloqué ("+r.where+")")
			}
			return ok
		})
		if safe && r.safe.target(prov) != "" {
			out = append(out, "recherche sécurisée "+providerNames[prov]+" ("+r.where+")")
		}
	}
	return out
}
