package dnsconf

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// CAA tags accepted (RFC 8659): which CA may issue, for wildcards too, and
// where to report a refused request.
var caaTags = map[string]bool{"issue": true, "issuewild": true, "iodef": true}

// checkCAA validates a CAA record and returns its stored data.
func checkCAA(d RecordData, errs Validation) RecordData {
	out := RecordData{Flags: d.Flags, Tag: strings.ToLower(strings.TrimSpace(d.Tag)), Value: strings.TrimSpace(d.Value)}
	// Only the "critical" bit (128) is defined; the other bits are reserved.
	if d.Flags != 0 && d.Flags != 128 {
		errs["data.flags"] = "0, ou 128 (critique)"
	}
	if !caaTags[out.Tag] {
		errs["data.tag"] = "étiquette attendue : issue, issuewild ou iodef"
		return out
	}
	if len(out.Value) > 1000 {
		errs["data.value"] = "1000 caractères maximum"
		return out
	}
	for _, c := range out.Value {
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' || c > 0x7e {
			errs["data.value"] = "caractères ASCII visibles seulement (sans guillemet ni barre oblique inverse)"
			return out
		}
	}
	if out.Tag == "iodef" {
		u, err := url.Parse(out.Value)
		if err != nil || (u.Scheme != "mailto" && u.Scheme != "http" && u.Scheme != "https") || (u.Opaque == "" && u.Host == "") {
			errs["data.value"] = "adresse attendue : mailto:…, http://… ou https://…"
		}
		return out
	}
	// issue / issuewild: "ca.example; key=value; …", or ";" alone (no CA
	// at all).
	domain, params, _ := strings.Cut(out.Value, ";")
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain != "" {
		if err := checkHostname(strings.TrimSuffix(domain, "."), false); err != nil {
			errs["data.value"] = "nom de l'autorité de certification invalide (ex. : letsencrypt.org)"
			return out
		}
	} else if !strings.Contains(out.Value, ";") {
		errs["data.value"] = "valeur obligatoire : nom de l'autorité (ex. : letsencrypt.org), ou « ; » pour n'en autoriser aucune"
		return out
	}
	for _, p := range strings.Split(params, ";") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" || v == "" || strings.ContainsAny(k+v, " \t") || !alnum(k) {
			errs["data.value"] = "paramètre invalide : " + p + " (forme attendue : clé=valeur)"
			return out
		}
	}
	return out
}

func alnum(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// SvcParamKeys are the SVCB/HTTPS parameters Leazone accepts (RFC 9460,
// RFC 9461 for dohpath), in key order.
var SvcParamKeys = []string{"mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath"}

func svcKey(name string) (dns.SVCBKey, bool) {
	for i, k := range SvcParamKeys {
		if k == name {
			return dns.SVCBKey(i), true
		}
	}
	return 0, false
}

// parseParams reads parameters typed as "key=value" separated by spaces
// or line breaks (values may be quoted, as in a zone file).
func parseParams(in string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range strings.Fields(in) {
		k, v, _ := strings.Cut(f, "=")
		k = strings.ToLower(k)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("paramètre %s en double", k)
		}
		out[k] = v
	}
	return out, nil
}

// svcValues builds the wire parameters from their stored form, sorted by
// key as RFC 9460 requires.
func svcValues(params string) ([]dns.SVCBKeyValue, error) {
	m, err := parseParams(params)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		if _, ok := svcKey(k); !ok {
			return nil, fmt.Errorf("paramètre %q inconnu (acceptés : %s)", k, strings.Join(SvcParamKeys, ", "))
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, _ := svcKey(keys[i])
		b, _ := svcKey(keys[j])
		return a < b
	})
	var out []dns.SVCBKeyValue
	for _, k := range keys {
		kv, err := svcValue(k, m[k])
		if err != nil {
			return nil, fmt.Errorf("%s : %w", k, err)
		}
		out = append(out, kv)
	}
	return out, nil
}

func svcValue(k, v string) (dns.SVCBKeyValue, error) {
	list := func() []string {
		if v == "" {
			return nil
		}
		return strings.Split(v, ",")
	}
	switch k {
	case "mandatory":
		var codes []dns.SVCBKey
		seen := map[dns.SVCBKey]bool{}
		for _, n := range list() {
			c, ok := svcKey(strings.TrimSpace(n))
			if !ok || c == dns.SVCB_MANDATORY || seen[c] {
				return nil, fmt.Errorf("clé %q invalide ou en double", n)
			}
			seen[c] = true
			codes = append(codes, c)
		}
		if len(codes) == 0 {
			return nil, fmt.Errorf("liste de clés obligatoire (ex. : alpn,port)")
		}
		sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
		return &dns.SVCBMandatory{Code: codes}, nil
	case "alpn":
		var ids []string
		for _, id := range list() {
			id = strings.TrimSpace(id)
			if id == "" || len(id) > 255 {
				return nil, fmt.Errorf("protocole vide ou trop long")
			}
			for _, c := range id {
				if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == ',' {
					return nil, fmt.Errorf("protocole %q invalide (ex. : h2,h3)", id)
				}
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("liste de protocoles obligatoire (ex. : h2,h3)")
		}
		return &dns.SVCBAlpn{Alpn: ids}, nil
	case "no-default-alpn":
		if v != "" {
			return nil, fmt.Errorf("ce paramètre n'a pas de valeur")
		}
		return &dns.SVCBNoDefaultAlpn{}, nil
	case "port":
		p, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
		if err != nil {
			return nil, fmt.Errorf("port entre 0 et 65535 attendu")
		}
		return &dns.SVCBPort{Port: uint16(p)}, nil
	case "ipv4hint", "ipv6hint":
		var ips []net.IP
		for _, s := range list() {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("adresse %q invalide", s)
			}
			if k == "ipv4hint" {
				if !a.Is4() {
					return nil, fmt.Errorf("adresse IPv4 attendue : %s", s)
				}
				b := a.As4()
				ips = append(ips, net.IP(b[:]))
			} else {
				if !a.Is6() || a.Is4In6() {
					return nil, fmt.Errorf("adresse IPv6 attendue : %s", s)
				}
				b := a.As16()
				ips = append(ips, net.IP(b[:]))
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("au moins une adresse")
		}
		if k == "ipv4hint" {
			return &dns.SVCBIPv4Hint{Hint: ips}, nil
		}
		return &dns.SVCBIPv6Hint{Hint: ips}, nil
	case "ech":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("configuration ECH en base64 attendue")
		}
		return &dns.SVCBECHConfig{ECH: b}, nil
	case "dohpath":
		// A relative URI template with the "dns" variable (RFC 9461).
		if !strings.HasPrefix(v, "/") || !strings.Contains(v, "{?dns}") {
			return nil, fmt.Errorf("modèle attendu, ex. : /dns-query{?dns}")
		}
		for _, c := range v {
			if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' {
				return nil, fmt.Errorf("caractère non autorisé")
			}
		}
		return &dns.SVCBDoHPath{Template: v}, nil
	}
	return nil, fmt.Errorf("paramètre inconnu (acceptés : %s)", strings.Join(SvcParamKeys, ", "))
}

// svcString is the stored form of a wire parameter.
func svcString(kv dns.SVCBKeyValue) string {
	if d, ok := kv.(*dns.SVCBDoHPath); ok {
		return d.Template // raw: the template has no character to escape
	}
	return kv.String()
}

// checkSVCB validates a SVCB or HTTPS record (RFC 9460) and returns its
// stored data: priority (0 = alias), target and parameters, normalized.
func checkSVCB(d RecordData, zone string, errs Validation) RecordData {
	out := RecordData{Priority: d.Priority}
	t := strings.TrimSpace(d.Target)
	switch {
	case t == ".":
		out.Target = "." // the owner name itself (service mode), or "no service" (alias mode)
	default:
		h, err := HostTarget(t, zone)
		if err != nil {
			errs["data.target"] = err.Error()
		}
		out.Target = h
	}
	if strings.TrimSpace(d.Params) == "" {
		return out
	}
	if d.Priority == 0 {
		errs["data.params"] = "pas de paramètre en mode alias (priorité 0)"
		return out
	}
	if len(d.Params) > 4000 {
		errs["data.params"] = "4000 caractères maximum"
		return out
	}
	params, err := parseParams(d.Params)
	if err == nil {
		_, err = svcValues(d.Params)
	}
	if err != nil {
		errs["data.params"] = err.Error()
		return out
	}
	// Every key listed as mandatory must be present (RFC 9460 §8), and
	// no-default-alpn needs alpn.
	if m, ok := params["mandatory"]; ok {
		for _, k := range strings.Split(m, ",") {
			if _, ok := params[strings.TrimSpace(k)]; !ok {
				errs["data.params"] = "clé obligatoire absente : " + strings.TrimSpace(k)
				return out
			}
		}
	}
	if _, ok := params["no-default-alpn"]; ok {
		if _, ok := params["alpn"]; !ok {
			errs["data.params"] = "no-default-alpn demande aussi alpn"
			return out
		}
	}
	vals, _ := svcValues(d.Params)
	out.Params = svcParams(vals)
	return out
}

// svcbRR builds the SVCB part of a SVCB or HTTPS record.
func svcbRR(hdr dns.RR_Header, d RecordData) (dns.SVCB, error) {
	vals, err := svcValues(d.Params)
	if err != nil {
		return dns.SVCB{}, err
	}
	return dns.SVCB{Hdr: hdr, Priority: d.Priority, Target: d.Target, Value: vals}, nil
}

// svcParams is the stored form of the parameters of a record.
func svcParams(vals []dns.SVCBKeyValue) string {
	vals = slices.Clone(vals)
	sort.SliceStable(vals, func(i, j int) bool { return vals[i].Key() < vals[j].Key() })
	parts := make([]string, 0, len(vals))
	for _, kv := range vals {
		if kv.Key() == dns.SVCB_NO_DEFAULT_ALPN {
			parts = append(parts, kv.Key().String())
			continue
		}
		parts = append(parts, kv.Key().String()+"="+svcString(kv))
	}
	return strings.Join(parts, " ")
}
