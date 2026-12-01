package blocking

import (
	"strings"
	"testing"
)

// AdBlock cosmetic rules name a site to hide elements on, not a domain to
// block, whatever the format.
func TestParseCosmeticRulesIgnored(t *testing.T) {
	list := `[Adblock Plus 2.0]
! Title: cosmetic
||ads.example.com^
example.com##.banner
example.org#@#.ad
example.net#?#div:has(> .ad)
example.info#$#body { color: red }
example.biz#%#//scriptlet('abort')
site.example#@$?#.x
@@||good.example.com^
`
	for _, f := range []string{FormatAuto, FormatAdblock} {
		p, err := Parse(strings.NewReader(list), f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(p.Deny, ",") != "ads.example.com" || strings.Join(p.Allow, ",") != "good.example.com" {
			t.Fatalf("%s: %v / %v", f, p.Deny, p.Allow)
		}
	}
	// A comment after a domain is still a comment.
	p, _ := Parse(strings.NewReader("bad.example # pub\nworse.example#note\n"), FormatAuto)
	if strings.Join(p.Deny, ",") != "bad.example,worse.example" {
		t.Fatalf("domains with comments: %v", p.Deny)
	}
}
