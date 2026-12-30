package dnsconf

import "testing"

func TestCheckDomain(t *testing.T) {
	for _, d := range []string{"maison.lan", "lan", "a.b.example"} {
		if err := CheckDomain(d); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	for _, d := range []string{"10.0.0.0/8", "fd00::/8", "", "a b"} {
		if CheckDomain(d) == nil {
			t.Errorf("%q accepted", d)
		}
	}
}
