package blocking

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestScheduleActiveAt(t *testing.T) {
	// 2026-12-18 is a Friday.
	at := func(day int, hhmm string) time.Time {
		tt, err := time.ParseInLocation("2006-01-02 15:04", fmt.Sprintf("2026-12-%02d %s", day, hhmm), time.Local)
		if err != nil {
			t.Fatal(err)
		}
		return tt
	}
	day := &Schedule{Days: []int{1, 2, 3, 4, 5}, From: "08:30", To: "17:00"}
	night := &Schedule{Days: []int{5}, From: "22:00", To: "07:00"}
	for _, c := range []struct {
		s    *Schedule
		t    time.Time
		want bool
	}{
		{nil, at(18, "03:00"), true},
		{day, at(18, "08:29"), false},
		{day, at(18, "08:30"), true},
		{day, at(18, "16:59"), true},
		{day, at(18, "17:00"), false}, // end excluded
		{day, at(19, "10:00"), false}, // Saturday
		{night, at(18, "21:59"), false},
		{night, at(18, "22:00"), true},  // Friday evening
		{night, at(19, "06:59"), true},  // Saturday morning, window started Friday
		{night, at(19, "07:00"), false}, // end
		{night, at(19, "23:00"), false}, // Saturday evening: not listed
		{night, at(18, "03:00"), false}, // Friday morning: Thursday not listed
	} {
		if got := c.s.ActiveAt(c.t); got != c.want {
			t.Errorf("%v at %s: %v, want %v", c.s, c.t.Format("Mon 15:04"), got, c.want)
		}
	}
	// Sunday -> Monday overnight wraps the week.
	sun := &Schedule{Days: []int{7}, From: "20:00", To: "06:00"}
	if !sun.ActiveAt(at(21, "05:00")) { // Monday 21st
		t.Error("Sunday window must cover Monday morning")
	}
}

func TestScheduleValidate(t *testing.T) {
	for _, c := range []struct {
		s     Schedule
		field string
	}{
		{Schedule{Days: nil, From: "08:00", To: "09:00"}, "schedule.days"},
		{Schedule{Days: []int{0}, From: "08:00", To: "09:00"}, "schedule.days"},
		{Schedule{Days: []int{1}, From: "8:00", To: "09:00"}, "schedule.from"},
		{Schedule{Days: []int{1}, From: "08:00", To: "24:00"}, "schedule.to"},
		{Schedule{Days: []int{1}, From: "08:00", To: "08:00"}, "schedule.to"},
	} {
		errs := map[string]string{}
		c.s.validate(errs)
		if errs[c.field] == "" {
			t.Errorf("%+v: want error on %s, got %v", c.s, c.field, errs)
		}
	}
	ok := Schedule{Days: []int{5, 1, 5}, From: "21:00", To: "07:00"}
	errs := map[string]string{}
	ok.validate(errs)
	if len(errs) != 0 || len(ok.Days) != 2 || ok.Days[0] != 1 {
		t.Fatalf("valid schedule: %v %+v", errs, ok)
	}
	if got := ok.String(); got != "lun,ven 21:00-07:00" {
		t.Fatalf("String = %q", got)
	}
	if decodeSchedule(encodeSchedule(&ok)).String() != ok.String() || decodeSchedule("") != nil {
		t.Fatal("encode/decode")
	}
}

func TestPolicyScheduleInEngine(t *testing.T) {
	e := NewEngine()
	night := &Schedule{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "21:00", To: "07:00"}
	settings := DefaultSettings()
	settings.DefaultEnabled = false
	e.Load(Config{
		Enabled:  true,
		Settings: settings,
		Lists:    []NamedList{{Name: "Réseaux sociaux", Parsed: Parsed{Deny: []string{"social.example"}}}},
		Policies: []*Policy{
			// Kids' VLAN: blocked at night only.
			{TargetKind: "vlan", Target: "30", Enabled: true, Schedule: night},
			// A wider network policy, always on, and a scheduled /32 above it.
			{TargetKind: "network", Target: "192.168.50.0/24", Enabled: true},
			{TargetKind: "network", Target: "192.168.50.9/32", Enabled: false, Schedule: night},
		},
	})
	e.SetLocals(map[netip.Addr]IfInfo{netip.MustParseAddr("192.168.30.1"): {Name: "eno1.30", VLAN: 30}})
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	e.Now = func() time.Time { return now }
	kid, vlan30 := netip.MustParseAddr("192.168.30.20"), netip.MustParseAddr("192.168.30.1")
	pc := netip.MustParseAddr("192.168.50.9")
	if b, _ := e.Filter("social.example", kid, vlan30, true); b {
		t.Error("noon: VLAN 30 policy is outside its hours, default (off) applies")
	}
	if b, _ := e.Filter("social.example", pc, netip.Addr{}, true); !b {
		t.Error("noon: /32 outside its hours, the /24 (on) applies")
	}
	now = time.Date(2026, 12, 18, 22, 30, 0, 0, time.Local)
	if b, _ := e.Filter("social.example", kid, vlan30, true); !b {
		t.Error("22:30: VLAN 30 blocked")
	}
	if b, _ := e.Filter("social.example", pc, netip.Addr{}, true); b {
		t.Error("22:30: /32 (off) applies")
	}
}
