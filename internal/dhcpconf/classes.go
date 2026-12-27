package dhcpconf

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Boot holds the settings that a class or a reservation can give instead
// of the scope's: boot server (siaddr), boot file and custom options.
type Boot struct {
	NextServer string   `json:"nextServer"`
	BootFile   string   `json:"bootFile"`
	Options    []Option `json:"options"`
}

// Empty reports whether b changes nothing.
func (b *Boot) Empty() bool { return b.NextServer == "" && b.BootFile == "" && len(b.Options) == 0 }

// Class gives its settings to the clients of a scope that match all its
// criteria (PXE BIOS vs UEFI, iPXE, phones of a vendor...). Classes are
// ordered: the first one that matches wins.
type Class struct {
	Name string `json:"name"`
	// VendorClass matches the start of option 60 ("PXEClient", "HTTPClient").
	VendorClass string `json:"vendorClass"`
	// UserClass matches one of the option 77 values exactly ("iPXE").
	UserClass string `json:"userClass"`
	// Arch matches when the client sends one of these option 93 values.
	Arch []int `json:"arch"`
	// MACPrefix matches the start of the MAC address ("00:11:22").
	MACPrefix string `json:"macPrefix"`
	Boot
}

// ClientInfo is what classes match on, read from a request.
type ClientInfo struct {
	MAC         string
	VendorClass string
	UserClasses []string
	Arch        []uint16
}

// MaxClasses bounds the classes of one scope (they are tried in order on
// every request).
const MaxClasses = 32

// Matches reports whether the client meets every criterion of the class.
func (c *Class) Matches(ci ClientInfo) bool {
	if c.VendorClass == "" && c.UserClass == "" && len(c.Arch) == 0 && c.MACPrefix == "" {
		return false // not saved by validation; never matches everyone by mistake
	}
	if c.VendorClass != "" && !strings.HasPrefix(strings.ToLower(ci.VendorClass), strings.ToLower(c.VendorClass)) {
		return false
	}
	if c.UserClass != "" {
		found := false
		for _, u := range ci.UserClasses {
			found = found || strings.EqualFold(u, c.UserClass)
		}
		if !found {
			return false
		}
	}
	if len(c.Arch) > 0 {
		found := false
		for _, a := range ci.Arch {
			for _, want := range c.Arch {
				found = found || int(a) == want
			}
		}
		if !found {
			return false
		}
	}
	return c.MACPrefix == "" || strings.HasPrefix(ci.MAC, c.MACPrefix)
}

// ClassFor returns the first class of the scope matching the client, or nil.
func (s *Scope) ClassFor(ci ClientInfo) *Class {
	for i := range s.Classes {
		if s.Classes[i].Matches(ci) {
			return &s.Classes[i]
		}
	}
	return nil
}

// validateOptions checks custom options (field = "options" or a prefix
// like "classes[0].options").
func validateOptions(field string, in []Option, errs Validation) []Option {
	out := []Option{}
	seen := map[int]bool{}
	for i, o := range in {
		o.Type = strings.ToLower(strings.TrimSpace(o.Type))
		if _, err := o.Encode(); err != nil {
			errs[fmt.Sprintf("%s[%d].value", field, i)] = err.Error()
			continue
		}
		if seen[o.Code] {
			errs[fmt.Sprintf("%s[%d].code", field, i)] = "option en double"
			continue
		}
		seen[o.Code] = true
		out = append(out, o)
	}
	return out
}

// validateBoot normalizes boot settings; prefix is "" or "classes[0].".
func validateBoot(prefix string, in Boot, errs Validation) Boot {
	out := Boot{BootFile: strings.TrimSpace(in.BootFile)}
	if v := strings.TrimSpace(in.NextServer); v != "" {
		if a, err := parseV4(v); err != nil {
			errs[prefix+"nextServer"] = err.Error()
		} else {
			out.NextServer = a.String()
		}
	}
	// The BOOTP "file" field holds 128 bytes, NUL included.
	if len(out.BootFile) > 127 || strings.ContainsFunc(out.BootFile, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		errs[prefix+"bootFile"] = "nom de fichier de 127 caractères au plus, sans accents"
	}
	out.Options = validateOptions(prefix+"options", in.Options, errs)
	return out
}

// validateClasses normalizes the classes of a scope.
func validateClasses(in []Class, errs Validation) []Class {
	out := []Class{}
	if len(in) > MaxClasses {
		errs["classes"] = fmt.Sprintf("%d classes au plus", MaxClasses)
		return out
	}
	names := map[string]bool{}
	for i, c := range in {
		p := fmt.Sprintf("classes[%d].", i)
		nc := Class{Name: strings.TrimSpace(c.Name), VendorClass: strings.TrimSpace(c.VendorClass),
			UserClass: strings.TrimSpace(c.UserClass), Arch: []int{}}
		switch {
		case nc.Name == "" || utf8.RuneCountInString(nc.Name) > 64:
			errs[p+"name"] = "nom obligatoire (64 caractères max)"
		case names[strings.ToLower(nc.Name)]:
			errs[p+"name"] = "une autre classe porte ce nom"
		}
		names[strings.ToLower(nc.Name)] = true
		if len(nc.VendorClass) > 255 {
			errs[p+"vendorClass"] = "255 caractères au plus"
		}
		if len(nc.UserClass) > 255 {
			errs[p+"userClass"] = "255 caractères au plus"
		}
		seen := map[int]bool{}
		for _, a := range c.Arch {
			if a < 0 || a > 0xffff {
				errs[p+"arch"] = "architecture entre 0 et 65535"
				continue
			}
			if !seen[a] {
				seen[a] = true
				nc.Arch = append(nc.Arch, a)
			}
		}
		if m := strings.TrimSpace(c.MACPrefix); m != "" {
			h, b, err := NormalizeHex(m)
			if err != nil || len(b) == 0 || len(b) > 6 {
				errs[p+"macPrefix"] = "début d'adresse MAC attendu (ex : 00:11:22)"
			} else {
				nc.MACPrefix = h
			}
		}
		if nc.VendorClass == "" && nc.UserClass == "" && len(nc.Arch) == 0 && nc.MACPrefix == "" && errs[p+"macPrefix"] == "" {
			errs[p+"vendorClass"] = "choisissez au moins un critère (option 60, 77, 93 ou début de MAC)"
		}
		nc.Boot = validateBoot(p, c.Boot, errs)
		if nc.Boot.Empty() && errs[p+"nextServer"] == "" && errs[p+"bootFile"] == "" {
			errs[p+"bootFile"] = "la classe ne change rien : indiquez un fichier de démarrage, un serveur ou une option"
		}
		out = append(out, nc)
	}
	return out
}
