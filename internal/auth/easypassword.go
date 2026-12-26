package auth

import (
	"regexp"
	"strings"
)

// minOriginal is the number of characters of a password that must be left once
// what everybody tries first is taken out: the login page is open to the whole
// network, and the limits on failures only slow such a list down.
const minOriginal = 5

// commonWords are taken out of a password, the longest first.
var commonWords = []string{"administrateur", "administrator", "motdepasse", "changeme", "password", "passw0rd", "p@ssw0rd", "p@ssword",
	"passwort", "firewall", "leazone", "welcome", "bienvenue", "football", "princess", "sunshine", "superman", "iloveyou", "jetaime", "soleil",
	"doudou", "azerty", "qwerty", "monkey", "dragon", "master", "letmein", "secret", "server", "serveur", "routeur", "router", "default", "bonjour",
	"chouchou", "loulou", "admin", "login", "local", "guest", "invite", "super", "root", "test", "user", "pass", "dhcp", "dns"}

// keyRows are the suites typed without thinking; read backwards as well.
var keyRows = func() []string {
	rows := []string{"01234567890", "abcdefghijklmnopqrstuvwxyz", "azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm"}
	for _, r := range rows {
		b := []byte(r)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		rows = append(rows, string(b))
	}
	return rows
}()

var years = regexp.MustCompile(`(19|20)[0-9]{2}`)

// easyPassword reports whether almost nothing of pw is original: a common word,
// the name of the user or a row of the keyboard, repeated or with a few
// characters around.
func easyPassword(pw, username string) bool {
	s := strings.ToLower(pw)
	if u := strings.ToLower(username); len(u) >= 3 {
		s = strings.ReplaceAll(s, u, "\x00")
	}
	for _, w := range commonWords {
		s = strings.ReplaceAll(s, w, "\x00")
	}
	s = years.ReplaceAllString(s, "\x00")
	for i := 0; i < len(s); i++ {
		if n := rowLen(s[i:]); n >= 4 {
			s = s[:i] + "\x00" + s[i+n:]
		}
	}
	// Each distinct character counts once in a repeated piece.
	left := []rune(strings.ReplaceAll(s, "\x00", ""))
	for size := 1; size <= len(left)/2; size++ {
		repeated := true
		for i := size; i < len(left) && repeated; i++ {
			repeated = left[i] == left[i-size]
		}
		if repeated {
			left = left[:size]
			break
		}
	}
	distinct := map[rune]bool{}
	for _, r := range left {
		distinct[r] = true
	}
	return len(distinct) < minOriginal
}

// rowLen is the length of the keyboard suite s begins with.
func rowLen(s string) int {
	best := 0
	for _, row := range keyRows {
		at := strings.IndexByte(row, s[0])
		n := 0
		for at >= 0 && n < len(s) && at+n < len(row) && row[at+n] == s[n] {
			n++
		}
		best = max(best, n)
	}
	return best
}
