package blocking

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A manual rule written between slashes is a regular expression, looked for
// anywhere in the name asked (lower case, no final dot). It is stored as it is
// written, in the column of the domains: a node that does not know them takes
// it for a domain that nobody asks.
//
// Go expressions (RE2) have no backtracking: the time only grows with the
// length of the name and the size of the expression, both bounded here. Every
// query of a client that is not in the whitelist goes through all of them.
const (
	maxRegexps     = 100 // both lists together
	maxRegexpLen   = 200
	maxRegexpInsts = 300 // steps of the compiled expression: "a{300}" and more
)

type nameRegexp struct {
	text string // as written, with the slashes
	re   *regexp.Regexp
}

// isRegexp tells a rule written as an expression.
func isRegexp(rule string) bool {
	return len(rule) > 1 && rule[0] == '/' && rule[len(rule)-1] == '/'
}

// compileRegexp checks and compiles a rule. problem is for the user.
func compileRegexp(rule string) (r nameRegexp, problem string) {
	expr := rule[1 : len(rule)-1]
	if utf8.RuneCountInString(expr) > maxRegexpLen {
		return r, "expression trop longue (" + strconv.Itoa(maxRegexpLen) + " caractères maximum)"
	}
	const invalid = "expression régulière invalide"
	p, err := syntax.Parse(expr, syntax.Perl|syntax.FoldCase)
	if err != nil {
		return r, invalid
	}
	prog, err := syntax.Compile(p.Simplify())
	if err != nil {
		return r, invalid
	}
	if len(prog.Inst) > maxRegexpInsts {
		return r, "expression trop complexe : réduisez les répétitions"
	}
	re, err := regexp.Compile("(?i)" + expr)
	if err != nil {
		return r, invalid
	}
	// "ads*|" or "(ads)?": nearly always a mistake, and the whole Internet
	// blocked, or allowed.
	if re.MatchString("") {
		return r, "cette expression correspond à tous les noms (pour le vouloir vraiment, écrivez /./)"
	}
	return nameRegexp{rule, re}, ""
}

// matchRegexp returns the first expression found in name ("" = none).
func matchRegexp(l []nameRegexp, name string) string {
	for _, r := range l {
		if r.re.MatchString(name) {
			return r.text
		}
	}
	return ""
}

// plainName is a name as the rules look at it.
func plainName(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }
