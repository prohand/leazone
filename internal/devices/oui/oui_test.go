package oui

import "testing"

func TestManufacturer(t *testing.T) {
	for mac, want := range map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"C8:5C:E2:7A:00:01": "SYNERGY SYSTEMS AND SOLUTIONS", // 28-bit block
		"8c:1f:64:af:a0:01": "DATA ELECTRONIC DEVICES, INC",  // 36-bit block
		"da:a1:19:00:00:01": "",                              // locally administered
		"01:00:5e:00:00:01": "",                              // multicast
		"nope":              "",
	} {
		if got := Manufacturer(mac); got != want {
			t.Errorf("%s: %q, want %q", mac, got, want)
		}
	}
	if n := len(load().lines); n < 30000 {
		t.Fatalf("table too small: %d", n)
	}
	if len(packed) > 1<<20 {
		t.Fatalf("table too big: %d bytes", len(packed))
	}
}

func TestLocal(t *testing.T) {
	for mac, want := range map[string]bool{"da:a1:19:00:00:01": true, "b8:27:eb:12:34:56": false, "": false} {
		if Local(mac) != want {
			t.Errorf("%s", mac)
		}
	}
}
