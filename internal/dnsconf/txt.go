package dnsconf

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// A TXT record is a list of strings of 255 bytes at most, and some readers
// look at them one by one (DNS-SD: one key=value each). RecordData.Text is all
// of them joined, and is enough for most records: it is cut every 255 bytes.
// When the strings are others, or hold bytes that JSON cannot, they are kept
// in RecordData.Strings too, as in a zone file: "a=1" "b=2".
//
// Text stays filled: a node of an earlier version ignores Strings, and still
// serves the text.

const (
	maxTXT        = 4000 // bytes of a record, all its strings
	maxTXTStrings = 1000
	maxTXTString  = 255
)

// txtData is the stored form of a list of strings (raw bytes).
func txtData(parts []string) RecordData {
	raw := strings.Join(parts, "")
	d := RecordData{Text: validText(raw)}
	if len(parts) > 0 && (!utf8.ValidString(raw) || !slices.Equal(parts, cutTXT(raw))) {
		d.Strings = quoteTXT(parts)
	}
	return d
}

// txtParts gives the strings (raw bytes) of a stored record.
func txtParts(d RecordData) []string {
	if d.Strings != "" {
		// Text wins when they differ: only an earlier version, which does
		// not know Strings, could have changed one without the other.
		if parts, err := parseTXT(d.Strings); err == nil && validText(strings.Join(parts, "")) == d.Text {
			return parts
		}
	}
	return cutTXT(d.Text)
}

// checkTXT validates a TXT record and returns its stored data.
func checkTXT(d RecordData, errs Validation) RecordData {
	parts := cutTXT(d.Text)
	if strings.TrimSpace(d.Strings) != "" {
		var err error
		if parts, err = parseTXT(d.Strings); err != nil {
			errs["data.strings"] = err.Error()
			return RecordData{Text: d.Text}
		}
		if d.Text != "" && validText(strings.Join(parts, "")) != d.Text {
			errs["data.strings"] = "les chaînes ne donnent pas le même texte que « text » : n'envoyez que l'un des deux"
			return RecordData{Text: d.Text}
		}
	}
	size := 0
	for _, p := range parts {
		size += len(p)
	}
	if size > maxTXT { // an empty text is valid
		field := "data.text"
		if d.Strings != "" {
			field = "data.strings"
		}
		errs[field] = "4000 caractères maximum"
	}
	return txtData(parts)
}

// changeTXT settles which of the two fields of a TXT record a change is about:
// a client may send back the one it did not touch, or not know Strings.
func changeTXT(old, in RecordData) RecordData {
	if strings.TrimSpace(in.Strings) == "" {
		in.Strings = ""
	}
	switch {
	case in.Text == old.Text && in.Strings == "":
		in.Strings = old.Strings
	case in.Text == old.Text:
		in.Text = "" // the strings are what changed
	case in.Strings == old.Strings && in.Text != "":
		in.Strings = ""
	}
	return in
}

// validText is s as JSON stores it.
func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return string([]rune(s)) // each invalid byte becomes U+FFFD
}

// cutTXT cuts a text every 255 bytes.
func cutTXT(s string) []string {
	var out []string
	for len(s) > maxTXTString {
		out = append(out, s[:maxTXTString])
		s = s[maxTXTString:]
	}
	return append(out, s)
}

// quoteTXT writes strings (raw bytes) as in a zone file. Unlike there, the
// letters outside ASCII stay readable.
func quoteTXT(parts []string) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		for len(p) > 0 {
			r, n := utf8.DecodeRuneInString(p)
			switch {
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteByte(p[0])
			case r < 0x20 || r == 0x7f || r == utf8.RuneError && n == 1:
				fmt.Fprintf(&b, "\\%03d", p[0])
			default:
				b.WriteString(p[:n])
			}
			p = p[n:]
		}
		b.WriteByte('"')
	}
	return b.String()
}

// parseTXT reads what quoteTXT writes, or a user types: strings separated by
// spaces or line breaks, the quotes being optional around one without space.
// One that is too long is cut: a whole text between quotes is a plain text.
func parseTXT(s string) ([]string, error) {
	var out []string
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	for i := 0; ; {
		for i < len(s) && space(s[i]) {
			i++
		}
		if i == len(s) {
			return out, nil
		}
		quoted := s[i] == '"'
		if quoted {
			i++
		}
		start := i
		for i < len(s) && s[i] != '"' && (quoted || !space(s[i])) {
			if s[i] == '\\' {
				i++ // the next one is not an end
			}
			i++
		}
		if i > len(s) {
			return nil, errors.New("caractère attendu après « \\ »")
		}
		if quoted && i == len(s) {
			return nil, errors.New("guillemet fermant manquant")
		}
		p := unescapeTXT(s[start:i])
		if quoted {
			i++
		}
		if out = append(out, cutTXT(p)...); len(out) > maxTXTStrings {
			return nil, errors.New("1000 chaînes au plus")
		}
	}
}
