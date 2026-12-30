package blocking

import (
	"strings"
	"testing"
)

func TestDoubleHashComment(t *testing.T) {
	p, err := Parse(strings.NewReader("0.0.0.0 ads.example ## tracker\n0.0.0.0 b.example # x\n"), FormatHosts)
	if err != nil || len(p.Deny) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = Parse(strings.NewReader("ads.example ## tracker\n"), FormatDomains)
	if err != nil || len(p.Deny) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
}
