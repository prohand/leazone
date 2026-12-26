package auth

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/prohand/leazone/internal/config"
)

// TokenLimits narrows an API token: a leaked one is of little use elsewhere.
type TokenLimits struct {
	// Networks it may be used from (empty: anywhere).
	Networks []string `json:"networks,omitempty"`
	// Names (relative to the zone, "*" for any characters) and Types of the
	// records it may change, for a token limited to some zones. Empty: all.
	Names []string `json:"names,omitempty"`
	Types []string `json:"types,omitempty"`
}

const (
	maxTokenLimits = 50  // entries of each list: they are read at each request
	maxTokenName   = 253 // characters of a name
)

func (l *TokenLimits) empty() bool {
	return l == nil || len(l.Networks)+len(l.Names)+len(l.Types) == 0
}

// check validates and normalizes the limits.
func (l *TokenLimits) check(zones []string, errs map[string]string) {
	if l.empty() {
		return
	}
	for name, list := range map[string][]string{"networks": l.Networks, "names": l.Names, "types": l.Types} {
		if len(list) > maxTokenLimits {
			errs[name] = fmt.Sprintf("%d entrées au plus", maxTokenLimits)
			return
		}
	}
	for i, n := range l.Networks {
		p, err := config.ParsePrefixOrAddr(strings.TrimSpace(n))
		if err != nil {
			errs["networks"] = "réseau invalide : " + n
			return
		}
		l.Networks[i] = p.Masked().String()
	}
	for i, n := range l.Names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || len(n) > maxTokenName || strings.ContainsAny(n, " \t\r\n\\\"") {
			errs["names"] = "nom invalide : " + n
			return
		}
		l.Names[i] = n
	}
	for i, t := range l.Types {
		t = strings.ToUpper(strings.TrimSpace(t))
		if t == "" || len(t) > 20 || strings.ContainsAny(t, " \t\r\n") {
			errs["types"] = "type inconnu"
			return
		}
		l.Types[i] = t
	}
	if len(l.Names)+len(l.Types) > 0 && zones == nil {
		errs["zones"] = "une limite de noms ou de types demande de choisir les zones"
	}
}

// AllowsIP reports whether the token may be used from ip.
func (t *APIToken) AllowsIP(ip netip.Addr) bool {
	if t.Limits.empty() || len(t.Limits.Networks) == 0 {
		return true
	}
	return slices.ContainsFunc(t.Limits.Networks, func(n string) bool {
		p, err := netip.ParsePrefix(n)
		return err == nil && p.Contains(ip.Unmap().WithZone(""))
	})
}

// LimitsRecords reports whether the token may only change some records.
func (t *APIToken) LimitsRecords() bool {
	return t.Limits != nil && len(t.Limits.Names)+len(t.Limits.Types) > 0
}

// AllowsRecord reports whether the token may write a record of this name
// (relative to its zone, "@" for the zone itself) and type.
func (t *APIToken) AllowsRecord(name, typ string) bool {
	if !t.LimitsRecords() {
		return true
	}
	name = strings.ToLower(name)
	return (len(t.Limits.Types) == 0 || slices.Contains(t.Limits.Types, strings.ToUpper(typ))) &&
		(len(t.Limits.Names) == 0 || slices.ContainsFunc(t.Limits.Names, func(p string) bool { return matchName(p, name) }))
}

// matchName matches s with a pattern where "*" stands for any characters.
func matchName(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	s = s[len(first) : len(s)-len(last)]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return true
}

// tokenHash is the hash kept of a token. It covers the limits: a node of an
// older version, which does not know them, refuses the token instead of giving
// it every right, and they cannot be taken off in the database alone.
func tokenHash(secret string, limits sql.NullString) string {
	if limits.Valid {
		return hashToken(secret + "\n" + limits.String)
	}
	return hashToken(secret)
}

func tokenLimits(v sql.NullString) (*TokenLimits, error) {
	if !v.Valid {
		return nil, nil
	}
	l := &TokenLimits{}
	if err := json.Unmarshal([]byte(v.String), l); err != nil {
		return nil, err
	}
	return l, nil
}
