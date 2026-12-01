package dhcpconf

import "testing"

func TestNormalizeHexStrict(t *testing.T) {
	for in, want := range map[string]string{"01:AA:bb": "01:aa:bb", "01-aa-bb": "01:aa:bb", "01aabb": "01:aa:bb",
		" 01 aa bb ": "01:aa:bb", "": ""} {
		if got, _, err := NormalizeHex(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"1g:2h", "0x", "1g2h", "zz", "0", "+1"} {
		if got, b, err := NormalizeHex(in); err == nil {
			t.Errorf("%q accepted: %q %v", in, got, b)
		}
	}
}
