package dnsconf

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestSettingsRefuseUnspecifiedListen(t *testing.T) {
	for _, a := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0"} {
		st := DefaultSettings()
		st.ExtraListenAddresses = []string{a}
		if err := st.Validate(); err == nil {
			t.Errorf("%s accepted as extra listen address", a)
		}
	}
	st := DefaultSettings()
	st.ExtraListenAddresses = []string{"192.168.1.2", "fd00::2"}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultRecursionNoCGNAT(t *testing.T) {
	if slices.Contains(DefaultSettings().RecursionNetworks, "100.64.0.0/10") {
		t.Fatal("100.64.0.0/10 in the default recursion networks")
	}
}

func TestSettingsForwarderModeAndDNS64(t *testing.T) {
	st := DefaultSettings()
	st.ForwarderMode, st.DNS64Prefix, st.DNS64Networks = "random", "2001:db8::/33", []string{"x"}
	err := st.Validate()
	var v Validation
	if !errors.As(err, &v) || v["forwarderMode"] == "" || v["dns64Prefix"] == "" || v["dns64Networks"] == "" {
		t.Fatalf("errors: %v", err)
	}
	st = DefaultSettings()
	st.DNS64Prefix, st.DNS64Networks = " 2001:DB8:1::7/96 ", []string{" fd00::/64 ", ""}
	if err := st.Validate(); err != nil || st.DNS64Prefix != "2001:db8:1::/96" || len(st.DNS64Networks) != 1 {
		t.Fatalf("%v %+v", err, st)
	}
	// Settings saved by a version that does not know them.
	s := newStore(t)
	ctx := context.Background()
	if err := s.db.PutSetting(ctx, SettingsKey, map[string]any{"cacheSize": 5}); err != nil {
		t.Fatal(err)
	}
	st, err = s.Settings(ctx)
	if err != nil || !st.Prefetch || st.ForwarderMode != ForwarderOrder || st.DNS64 || st.DNS64Prefix != DNS64WellKnown || st.Validate() != nil {
		t.Fatalf("%v %+v", err, st)
	}
}
