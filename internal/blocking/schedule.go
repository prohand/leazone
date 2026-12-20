package blocking

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Schedule limits a policy to some hours of some days, in the server's local
// time (TZ). Outside its hours the policy does not apply: the next one that
// matches (a wider network, the VLAN, the interface) or the default does.
//
// From and To are "HH:MM". To before From spans midnight: Days then name the
// day the window starts (Friday 22:00 to 07:00 covers Saturday morning).
type Schedule struct {
	Days []int  `json:"days"` // 1 = Monday … 7 = Sunday
	From string `json:"from"`
	To   string `json:"to"`
}

func parseHHMM(s string) (int, bool) {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

// validate checks and sorts the schedule; errs gets field messages.
func (sc *Schedule) validate(errs map[string]string) {
	if len(sc.Days) == 0 {
		errs["schedule.days"] = "choisissez au moins un jour"
	}
	days := []int{}
	for _, d := range sc.Days {
		if d < 1 || d > 7 {
			errs["schedule.days"] = "jours de 1 (lundi) à 7 (dimanche)"
			continue
		}
		if !slices.Contains(days, d) {
			days = append(days, d)
		}
	}
	slices.Sort(days)
	sc.Days = days
	f, ok1 := parseHHMM(sc.From)
	t, ok2 := parseHHMM(sc.To)
	if !ok1 {
		errs["schedule.from"] = "heure HH:MM (ex. : 21:00)"
	}
	if !ok2 {
		errs["schedule.to"] = "heure HH:MM (ex. : 07:00)"
	}
	if ok1 && ok2 && f == t {
		errs["schedule.to"] = "la fin doit différer du début"
	}
}

func isoDay(t time.Time) int {
	d := int(t.Weekday())
	if d == 0 {
		return 7
	}
	return d
}

// ActiveAt tells whether t (any time zone: converted to local) is in the
// schedule. A nil schedule is always active.
func (sc *Schedule) ActiveAt(t time.Time) bool {
	if sc == nil {
		return true
	}
	f, ok1 := parseHHMM(sc.From)
	to, ok2 := parseHHMM(sc.To)
	if !ok1 || !ok2 {
		return false
	}
	t = t.Local()
	m := t.Hour()*60 + t.Minute()
	day := isoDay(t)
	if f < to {
		return slices.Contains(sc.Days, day) && m >= f && m < to
	}
	// Overnight: the evening of a listed day, or the morning after one.
	prev := day - 1
	if prev == 0 {
		prev = 7
	}
	return (slices.Contains(sc.Days, day) && m >= f) || (slices.Contains(sc.Days, prev) && m < to)
}

var dayShort = [...]string{"", "lun", "mar", "mer", "jeu", "ven", "sam", "dim"}

// String is a short French summary ("lun-ven 21:00-07:00").
func (sc *Schedule) String() string {
	if sc == nil {
		return "toujours"
	}
	var parts []string
	for _, d := range sc.Days {
		if d >= 1 && d <= 7 {
			parts = append(parts, dayShort[d])
		}
	}
	return fmt.Sprintf("%s %s-%s", strings.Join(parts, ","), sc.From, sc.To)
}

// encodeSchedule is the column value ("" = always).
func encodeSchedule(sc *Schedule) string {
	if sc == nil {
		return ""
	}
	b, _ := json.Marshal(sc)
	return string(b)
}

func decodeSchedule(s string) *Schedule {
	if s == "" {
		return nil
	}
	var sc Schedule
	if json.Unmarshal([]byte(s), &sc) != nil {
		return nil
	}
	return &sc
}
