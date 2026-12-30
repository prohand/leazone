package dnsconf

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/miekg/dns"
)

// TLSA, SSHFP, NAPTR, URI and DNAME records.

const (
	// maxTLSABytes leaves room for a whole certificate (matching type 0) and
	// keeps the record far below the 64 KiB of a DNS message.
	maxTLSABytes = 4096
	// maxURI is one character-string: a zone file splits longer ones, and the
	// record could not be read back.
	maxURI = 255
)

// hexData reads bytes typed in hexadecimal, as tools print them: with spaces,
// line breaks or colons.
func hexData(s string) (string, int, error) {
	s = strings.ToLower(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ':' {
			return -1
		}
		return r
	}, s))
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", 0, fmt.Errorf("valeur hexadécimale attendue (chiffres et lettres a à f, en nombre pair)")
	}
	return s, len(b), nil
}

// checkTLSA validates a TLSA record (RFC 6698).
func checkTLSA(d RecordData, errs Validation) RecordData {
	out := RecordData{Usage: d.Usage, Selector: d.Selector, MatchingType: d.MatchingType}
	if d.Usage > 3 {
		errs["data.usage"] = "0, 1, 2 ou 3"
	}
	if d.Selector > 1 {
		errs["data.selector"] = "0 (certificat entier) ou 1 (clé publique)"
	}
	if d.MatchingType > 2 {
		errs["data.matchingType"] = "0 (contenu entier), 1 (SHA-256) ou 2 (SHA-512)"
	}
	if len(d.Certificate) > 4*maxTLSABytes {
		errs["data.certificate"] = fmt.Sprintf("%d octets maximum", maxTLSABytes)
		return out
	}
	h, n, err := hexData(d.Certificate)
	switch {
	case err != nil:
		errs["data.certificate"] = err.Error()
	case d.MatchingType == 1 && n != 32:
		errs["data.certificate"] = "une empreinte SHA-256 a 64 caractères hexadécimaux"
	case d.MatchingType == 2 && n != 64:
		errs["data.certificate"] = "une empreinte SHA-512 a 128 caractères hexadécimaux"
	case n > maxTLSABytes:
		errs["data.certificate"] = fmt.Sprintf("%d octets maximum", maxTLSABytes)
	}
	out.Certificate = h
	return out
}

// checkSSHFP validates a SSHFP record (RFC 4255, 6594, 7479, 8709).
func checkSSHFP(d RecordData, errs Validation) RecordData {
	out := RecordData{Algorithm: d.Algorithm, FingerprintType: d.FingerprintType}
	switch d.Algorithm {
	case 1, 2, 3, 4, 6:
	default:
		errs["data.algorithm"] = "1 (RSA), 2 (DSA), 3 (ECDSA), 4 (Ed25519) ou 6 (Ed448)"
	}
	if d.FingerprintType != 1 && d.FingerprintType != 2 {
		errs["data.fingerprintType"] = "1 (SHA-1) ou 2 (SHA-256)"
	}
	if len(d.Fingerprint) > 1024 {
		errs["data.fingerprint"] = "empreinte trop longue"
		return out
	}
	h, n, err := hexData(d.Fingerprint)
	switch {
	case err != nil:
		errs["data.fingerprint"] = err.Error()
	case d.FingerprintType == 1 && n != 20:
		errs["data.fingerprint"] = "une empreinte SHA-1 a 40 caractères hexadécimaux"
	case d.FingerprintType == 2 && n != 32:
		errs["data.fingerprint"] = "une empreinte SHA-256 a 64 caractères hexadécimaux"
	}
	out.Fingerprint = h
	return out
}

func visibleASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// checkNAPTR validates a NAPTR record (RFC 3403).
func checkNAPTR(d RecordData, zone string, errs Validation) RecordData {
	out := RecordData{Order: d.Order, Preference: d.Preference, NaptrFlags: strings.ToUpper(strings.TrimSpace(d.NaptrFlags)),
		Service: strings.TrimSpace(d.Service), Regexp: strings.TrimSpace(d.Regexp)}
	if len(out.NaptrFlags) > 32 || !alnum(out.NaptrFlags) {
		errs["data.naptrFlags"] = "lettres et chiffres seulement (ex. : U, S, A)"
	}
	if len(out.Service) > 255 || !visibleASCII(out.Service) {
		errs["data.service"] = "255 caractères ASCII maximum (ex. : E2U+sip)"
	}
	if len(out.Regexp) > 255 || !visibleASCII(out.Regexp) {
		errs["data.regexp"] = "255 caractères ASCII maximum"
	}
	r := strings.TrimSpace(d.Replacement)
	if r == "" || r == "." {
		out.Replacement = "."
		return out
	}
	h, err := HostTarget(r, zone)
	switch {
	case err != nil:
		errs["data.replacement"] = err.Error()
	case out.Regexp != "": // RFC 3403 §4.1: the two are mutually exclusive
		errs["data.replacement"] = "« . » obligatoire avec une expression : l'un ou l'autre, jamais les deux"
	}
	out.Replacement = h
	return out
}

// checkURI validates a URI record (RFC 7553).
func checkURI(d RecordData, errs Validation) RecordData {
	out := RecordData{Priority: d.Priority, Weight: d.Weight, URI: strings.TrimSpace(d.URI)}
	switch u, err := url.Parse(out.URI); {
	case out.URI == "":
		errs["data.uri"] = "adresse obligatoire (ex. : https://www.exemple.com/)"
	case len(out.URI) > maxURI:
		errs["data.uri"] = fmt.Sprintf("%d caractères maximum", maxURI)
	case err != nil || u.Scheme == "" || !visibleASCII(out.URI) || strings.ContainsAny(out.URI, " \"\\<>"):
		errs["data.uri"] = "adresse complète attendue (ex. : https://www.exemple.com/)"
	}
	return out
}

// checkDNAME validates a DNAME record (RFC 6672).
func checkDNAME(d RecordData, name, zone string, errs Validation) RecordData {
	h, err := HostTarget(d.Target, zone)
	owner := FQDN(name, zone)
	switch {
	case strings.HasPrefix(name, "*"): // RFC 6672 §3.3: no defined meaning
		errs["name"] = "un DNAME est interdit sur un nom qui commence par *"
	case err != nil:
		errs["data.target"] = err.Error()
	case dns.IsSubDomain(owner, h): // each redirection would lead to another one
		errs["data.target"] = "la cible ne peut pas être ce nom ni un nom en dessous"
	}
	return RecordData{Target: h}
}

// moreRR is ToRR for the types of this file (nil for the others).
func moreRR(hdr dns.RR_Header, typ string, d RecordData) dns.RR {
	switch typ {
	case "TLSA":
		hdr.Rrtype = dns.TypeTLSA
		return &dns.TLSA{Hdr: hdr, Usage: d.Usage, Selector: d.Selector, MatchingType: d.MatchingType, Certificate: d.Certificate}
	case "SSHFP":
		hdr.Rrtype = dns.TypeSSHFP
		return &dns.SSHFP{Hdr: hdr, Algorithm: d.Algorithm, Type: d.FingerprintType, FingerPrint: d.Fingerprint}
	case "NAPTR":
		hdr.Rrtype = dns.TypeNAPTR
		return &dns.NAPTR{Hdr: hdr, Order: d.Order, Preference: d.Preference, Flags: d.NaptrFlags,
			Service: escapeTXT(d.Service), Regexp: escapeTXT(d.Regexp), Replacement: d.Replacement}
	case "URI":
		hdr.Rrtype = dns.TypeURI
		return &dns.URI{Hdr: hdr, Priority: d.Priority, Weight: d.Weight, Target: escapeTXT(d.URI)}
	case "DNAME":
		hdr.Rrtype = dns.TypeDNAME
		return &dns.DNAME{Hdr: hdr, Target: d.Target}
	}
	return nil
}

// fromMoreRR is fromRR for the types of this file.
func fromMoreRR(rr dns.RR, in *RecordInput) bool {
	switch v := rr.(type) {
	case *dns.TLSA:
		in.Type = "TLSA"
		in.Data = RecordData{Usage: v.Usage, Selector: v.Selector, MatchingType: v.MatchingType, Certificate: v.Certificate}
	case *dns.SSHFP:
		in.Type = "SSHFP"
		in.Data = RecordData{Algorithm: v.Algorithm, FingerprintType: v.Type, Fingerprint: v.FingerPrint}
	case *dns.NAPTR:
		in.Type = "NAPTR"
		in.Data = RecordData{Order: v.Order, Preference: v.Preference, NaptrFlags: unescapeTXT(v.Flags),
			Service: unescapeTXT(v.Service), Regexp: unescapeTXT(v.Regexp), Replacement: v.Replacement}
	case *dns.URI:
		in.Type = "URI"
		in.Data = RecordData{Priority: v.Priority, Weight: v.Weight, URI: unescapeTXT(v.Target)}
	case *dns.DNAME:
		in.Type, in.Data.Target = "DNAME", v.Target
	default:
		return false
	}
	return true
}

// ---- what a DNAME allows in its zone ----

// A DNAME redirects every name below its own: a record there would never be
// given (RFC 6672 §2.4), so it is refused.
func errUnderDNAME(owner string) error {
	return ErrConflict{"ce nom est redirigé par le DNAME de " + owner + " : un enregistrement en dessous ne répondrait jamais"}
}

var errAboveRecords = ErrConflict{"un DNAME redirige tous les noms en dessous du sien : supprimez d'abord leurs enregistrements"}

// ancestors returns the names above a relative name of a zone, up to "@".
func ancestors(name string) []string {
	if name == "@" {
		return nil
	}
	var out []string
	for i := strings.IndexByte(name, '.'); i >= 0; i = strings.IndexByte(name, '.') {
		name = name[i+1:]
		out = append(out, name)
	}
	return append(out, "@")
}

// checkDNAMETree checks a record against the DNAMEs of the zone in the
// database, and a DNAME against the records below it.
func checkDNAMETree(ctx context.Context, tx *sql.Tx, zoneID, name, typ, exceptID string) error {
	var found bool
	if typ == "DNAME" {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM records WHERE zone_id = ? AND source = 'manual' AND id != ?
			AND name != '@' AND (? = '@' OR substr(name, -length(?) - 1) = '.' || ?))`, zoneID, exceptID, name, name, name).Scan(&found); err != nil {
			return err
		}
		if found {
			return errAboveRecords
		}
	}
	up := ancestors(name)
	if len(up) == 0 {
		return nil
	}
	args := []any{zoneID, exceptID}
	for _, a := range up {
		args = append(args, a)
	}
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT name FROM records WHERE zone_id = ? AND id != ? AND type = 'DNAME' AND source = 'manual'
		AND name IN (?`+strings.Repeat(", ?", len(up)-1)+`) LIMIT 1`, args...).Scan(&owner)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	return errUnderDNAME(owner)
}

// dnameTree makes the same checks in memory, for the changes that bring many
// records at once.
type dnameTree struct {
	dnames map[string]int
	// below counts the records under each name. It is only filled once a DNAME
	// is added: almost no zone has one, and names may be deep (ip6.arpa).
	below map[string]int
}

// check tells why a record cannot be added. names calls its argument with
// the owner of each manual record there is.
func (t *dnameTree) check(name, typ string, names func(func(string))) error {
	if typ == "DNAME" {
		if t.below == nil {
			t.below = map[string]int{}
			names(func(n string) { t.count(n, 1) })
		}
		if t.below[name] > 0 {
			return errAboveRecords
		}
	}
	if len(t.dnames) > 0 {
		for _, a := range ancestors(name) {
			if t.dnames[a] > 0 {
				return errUnderDNAME(a)
			}
		}
	}
	return nil
}

func (t *dnameTree) count(name string, by int) {
	for _, a := range ancestors(name) {
		t.below[a] += by
	}
}

// change follows a record added (by 1) or removed (by -1).
func (t *dnameTree) change(name, typ string, by int) {
	if typ == "DNAME" {
		if t.dnames == nil {
			t.dnames = map[string]int{}
		}
		if t.dnames[name] += by; t.dnames[name] <= 0 {
			delete(t.dnames, name)
		}
	}
	if t.below != nil {
		t.count(name, by)
	}
}
