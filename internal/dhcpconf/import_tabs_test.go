package dhcpconf

import (
	"context"
	"testing"
)

// A file separated by tabs (pasted from a spreadsheet): an empty cell stays an
// empty cell, the next ones do not move into its column.
func TestImportTabsEmptyCell(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	sc, err := s.CreateScope(ctx, ScopeInput{Name: "LAN", Network: "10.1.0.0/24", RangeStart: "10.1.0.100", RangeEnd: "10.1.0.199", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateReservation(ctx, ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:02", IP: "10.1.0.11", Hostname: "nas",
		Description: "baie 2"}); err != nil {
		t.Fatal(err)
	}
	file := "mac\tip\thostname\tdescription\n" +
		"02:00:00:00:00:01\t10.1.0.10\t\timprimante\n" + // no host name
		"02:00:00:00:00:02\t10.1.0.11\t\tsalon\n"
	res, err := s.ImportReservations(ctx, file, sc.ID, false, nil)
	if err != nil || !res.Applied {
		t.Fatalf("%+v %v", res, err)
	}
	l, err := s.Reservations(ctx, "")
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	for i, want := range []string{"imprimante", "salon"} {
		if l[i].Hostname != "" || l[i].Description != want {
			t.Errorf("%s: hostname %q, description %q; want hostname \"\", description %q", l[i].IP, l[i].Hostname, l[i].Description, want)
		}
	}
}

// Spaces before a quoted cell are not a part of it; those inside stay.
func TestImportTabsSpaceBeforeQuote(t *testing.T) {
	for cell, want := range map[string]string{
		` "baie 2"`:                   "baie 2",
		"\"a \"\"b\"\"\t \"\"c\"\"\"": "a \"b\"\t \"c\"",
		"  baie 3":                    "baie 3",
	} {
		rows, err := parseCSV("mac\tip\thostname\tdescription\n02:00:00:00:00:01\t10.1.0.10\tpc\t" + cell + "\n")
		if err != nil || len(rows) != 1 || rows[0].in.Description != want {
			t.Errorf("%s: %+v %v", cell, rows, err)
		}
	}
}
