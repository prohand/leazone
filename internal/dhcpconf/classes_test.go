package dhcpconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestClassMatching(t *testing.T) {
	sc := &Scope{Classes: []Class{
		{Name: "iPXE", UserClass: "iPXE"},
		{Name: "HTTP", VendorClass: "HTTPClient", Arch: []int{16}},
		{Name: "UEFI", VendorClass: "PXEClient", Arch: []int{7, 9}},
		{Name: "BIOS", VendorClass: "pxeclient", Arch: []int{0}},
		{Name: "Phones", MACPrefix: "00:11:22"},
	}}
	cases := []struct {
		ci   ClientInfo
		want string
	}{
		{ClientInfo{VendorClass: "PXEClient:Arch:00000:UNDI:002001", Arch: []uint16{0}}, "BIOS"},
		{ClientInfo{VendorClass: "PXEClient:Arch:00007:UNDI:003016", Arch: []uint16{7}}, "UEFI"},
		{ClientInfo{VendorClass: "PXEClient:Arch:00009", Arch: []uint16{9}}, "UEFI"},
		{ClientInfo{VendorClass: "HTTPClient:Arch:00016", Arch: []uint16{16}}, "HTTP"},
		{ClientInfo{VendorClass: "PXEClient", Arch: []uint16{7}, UserClasses: []string{"ipxe"}}, "iPXE"},
		{ClientInfo{VendorClass: "PXEClient", Arch: []uint16{11}}, ""}, // ARM64: no class
		{ClientInfo{Arch: []uint16{0}}, ""},                            // no option 60
		{ClientInfo{VendorClass: "MSFT 5.0"}, ""},
		{ClientInfo{MAC: "00:11:22:33:44:55"}, "Phones"},
		{ClientInfo{MAC: "00:11:23:33:44:55"}, ""},
	}
	for i, c := range cases {
		got := ""
		if cl := sc.ClassFor(c.ci); cl != nil {
			got = cl.Name
		}
		if got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
	// A class without criteria never matches everyone.
	if (&Class{Name: "x"}).Matches(ClientInfo{MAC: "00:11:22:33:44:55"}) {
		t.Fatal("empty class matched")
	}
}

func TestScopeClassesAndBootValidation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	base := ScopeInput{Name: "pxe", Network: "10.1.0.0/24", RangeStart: "10.1.0.100", RangeEnd: "10.1.0.199", DDNSDomain: "pxe.lan",
		NextServer: "10.1.0.5", BootFile: "pxelinux.0", KnownOnly: true}
	in := base
	in.Classes = []Class{{Name: " UEFI ", VendorClass: "PXEClient", Arch: []int{7, 9, 7}, MACPrefix: "AA-BB-CC",
		Boot: Boot{BootFile: "ipxe.efi", NextServer: "10.1.0.6", Options: []Option{{Code: 66, Type: "STRING", Value: "tftp"}}}}}
	sc, err := s.CreateScope(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := s.Scope(ctx, sc.ID)
	c := got.Classes[0]
	if !got.KnownOnly || got.NextServer != "10.1.0.5" || got.BootFile != "pxelinux.0" || c.Name != "UEFI" ||
		len(c.Arch) != 2 || c.MACPrefix != "aa:bb:cc" || c.NextServer != "10.1.0.6" || c.Options[0].Type != "string" {
		t.Fatalf("%+v", got)
	}
	bad := map[string][]Class{
		"classes[0].vendorClass":      {{Name: "a", Boot: Boot{BootFile: "x"}}}, // no criterion
		"classes[0].bootFile":         {{Name: "a", UserClass: "iPXE"}},         // no setting
		"classes[1].name":             {{Name: "a", UserClass: "x", Boot: Boot{BootFile: "x"}}, {Name: "A", UserClass: "y", Boot: Boot{BootFile: "y"}}},
		"classes[0].nextServer":       {{Name: "a", UserClass: "x", Boot: Boot{NextServer: "tftp.lan"}}},
		"classes[0].macPrefix":        {{Name: "a", MACPrefix: "zz", Boot: Boot{BootFile: "x"}}},
		"classes[0].arch":             {{Name: "a", Arch: []int{70000}, Boot: Boot{BootFile: "x"}}},
		"classes[0].options[0].value": {{Name: "a", UserClass: "x", Boot: Boot{Options: []Option{{Code: 3, Type: "ip", Value: "1.1.1.1"}}}}},
	}
	for key, classes := range bad {
		in := base
		in.Name, in.Network, in.RangeStart, in.RangeEnd = "b", "10.2.0.0/24", "10.2.0.10", "10.2.0.20"
		in.Classes = classes
		var v Validation
		if _, err := s.CreateScope(ctx, in); !errors.As(err, &v) || v[key] == "" {
			t.Errorf("%s: %v", key, err)
		}
	}
	in = base
	in.Name, in.Network, in.RangeStart, in.RangeEnd = "b", "10.2.0.0/24", "10.2.0.10", "10.2.0.20"
	in.BootFile = strings.Repeat("a", 128)
	var v Validation
	if _, err := s.CreateScope(ctx, in); !errors.As(err, &v) || v["bootFile"] == "" {
		t.Errorf("long boot file: %v", err)
	}
	// Reservation boot settings.
	r, err := s.CreateReservation(ctx, ReservationInput{ScopeID: sc.ID, MAC: "aa:bb:cc:00:00:01", IP: "10.1.0.10",
		Boot: Boot{BootFile: "special.efi", Options: []Option{{Code: 150, Type: "ip", Value: "10.1.0.7"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if r.BootFile != "special.efi" || len(r.Options) != 1 {
		t.Fatalf("%+v", r)
	}
	if _, err := s.CreateReservation(ctx, ReservationInput{ScopeID: sc.ID, MAC: "aa:bb:cc:00:00:02", IP: "10.1.0.11",
		Boot: Boot{NextServer: "x"}}); !errors.As(err, &v) || v["nextServer"] == "" {
		t.Fatalf("bad next server: %v", err)
	}
}

func TestImportReservationsCSV(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mk := func(name, net, gw string) *Scope {
		sc, err := s.CreateScope(ctx, ScopeInput{Name: name, Network: net + ".0/24", RangeStart: net + ".100", RangeEnd: net + ".199",
			Gateway: gw, DDNSDomain: "lan"})
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	a := mk("LAN", "10.1.0", "10.1.0.1")
	b := mk("IoT", "10.2.0", "")
	if _, err := s.CreateReservation(ctx, ReservationInput{ScopeID: a.ID, MAC: "02:00:00:00:00:01", IP: "10.1.0.10", Hostname: "nas"}); err != nil {
		t.Fatal(err)
	}
	count := func() int { l, _ := s.Reservations(ctx, ""); return len(l) }

	// Errors on some lines: nothing is saved, each line says why.
	bad := "\ufeffÉtendue;MAC;IP;Nom;Description\n" +
		"LAN;02-00-00-00-00-02;10.1.0.11;imprimante;RDC\n" + // 2 ok
		"LAN;zz;10.1.0.12;;\n" + // 3 bad MAC
		"Inconnue;02:00:00:00:00:03;10.1.0.13;;\n" + // 4 unknown scope
		"LAN;02:00:00:00:00:04;10.1.0.1;;\n" + // 5 gateway
		"LAN;02:00:00:00:00:05;10.1.0.11;;\n" + // 6 same IP as line 2
		"\n" +
		"LAN;02:00:00:00:00:06;10.1.0.10;;\n" // 8 already reserved for nas
	res, err := s.ImportReservations(ctx, bad, "", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Applied || res.Errors != 5 || res.Created != 1 || count() != 1 {
		t.Fatalf("%+v", res)
	}
	want := map[int]string{3: "MAC", 4: "étendue inconnue", 5: "passerelle", 6: "doublon avec la ligne 2", 8: "déjà réservée"}
	for _, l := range res.Lines {
		if w, ok := want[l.Line]; ok && (l.Action != "error" || !strings.Contains(l.Error, w)) {
			t.Errorf("line %d: %+v", l.Line, l)
		}
	}

	// Comma separated, network column, default scope, clientId only; the
	// existing reservation is left as is (re-import of an export) or updated.
	good := "network,mac,ip,hostname,description,clientId\n" +
		"10.2.0.0/24,02:00:00:00:00:02,10.2.0.11,cam,,\n" +
		",,10.1.0.12,pc,,01:02:00:00:00:00:07\n" +
		"10.1.0.0/24,02:00:00:00:00:01,10.1.0.10,nas,,\n" +
		"10.1.0.0/24,02:00:00:00:00:01,10.1.0.10,nas,baie 2,\n"
	if res, err = s.ImportReservations(ctx, good, a.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	// Lines 4 and 5 are the same device: the second is a duplicate.
	if res.Applied || res.Errors != 1 || count() != 1 {
		t.Fatalf("dry run: %+v", res)
	}
	good = strings.TrimSuffix(good, "10.1.0.0/24,02:00:00:00:00:01,10.1.0.10,nas,,\n10.1.0.0/24,02:00:00:00:00:01,10.1.0.10,nas,baie 2,\n") +
		"10.1.0.0/24,02:00:00:00:00:01,10.1.0.10,nas,baie 2,\n"
	if res, err = s.ImportReservations(ctx, good, a.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if !res.Applied || res.Created != 2 || res.Updated != 1 || count() != 3 {
		t.Fatalf("import: %+v", res)
	}
	list, _ := s.Reservations(ctx, b.ID)
	if len(list) != 1 || list[0].Hostname != "cam" {
		t.Fatalf("IoT: %+v", list)
	}
	// Same file again: nothing changes.
	if res, _ = s.ImportReservations(ctx, good, a.ID, false, nil); res.Unchanged != 3 || res.Created+res.Updated != 0 {
		t.Fatalf("again: %+v", res)
	}
	for _, f := range []string{"", "mac;hostname\n02:00:00:00:00:09;x\n", "ip;mac\n"} {
		var v Validation
		if _, err := s.ImportReservations(ctx, f, a.ID, true, nil); !errors.As(err, &v) || v["csv"] == "" {
			t.Errorf("%q: %v", f, err)
		}
	}
}

// The export (csvCell in web/src/lib/csv.ts) and the import share these cases.
func TestUnquoteCSV(t *testing.T) {
	b, err := os.ReadFile("testdata/csv-quotes.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Text, Cell string }
	if err := json.Unmarshal(b, &cases); err != nil || len(cases) == 0 {
		t.Fatal(len(cases), err)
	}
	for _, c := range cases {
		if got := unquoteCSV(c.Cell); got != c.Text {
			t.Errorf("%q: got %q, want %q", c.Cell, got, c.Text)
		}
	}
}

// An export imported again changes nothing, and a file without a column
// leaves what the reservation has there.
func TestImportKeepsSavedFields(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	sc, err := s.CreateScope(ctx, ScopeInput{Name: "LAN", Network: "10.1.0.0/24", RangeStart: "10.1.0.100", RangeEnd: "10.1.0.199", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	const desc = "Imprimante, -1 étage"
	if _, err := s.CreateReservation(ctx, ReservationInput{ScopeID: sc.ID, MAC: "02:00:00:00:00:01", ClientID: "01:02", IP: "10.1.0.10",
		Hostname: "nas", Description: desc}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		file, action, host, desc string
	}{
		{"ip;mac;hostname;description;clientId\n10.1.0.10;02:00:00:00:00:01;nas;\"Imprimante,' -1 étage\";01:02\n", "unchanged", "nas", desc},
		{"ip;mac\n10.1.0.10;02:00:00:00:00:01\n", "unchanged", "nas", desc},
		{"ip;clientId\n10.1.0.10;0102\n", "unchanged", "nas", desc},
		{"ip;mac;hostname\n10.1.0.10;02:00:00:00:00:01;nas2\n", "update", "nas2", desc},
		{"ip;mac;hostname;description\n10.1.0.10;02:00:00:00:00:01;nas3\n", "update", "nas3", desc}, // short line
		{"ip;mac;description\n10.1.0.10;02:00:00:00:00:01;\n", "update", "nas3", ""},                // empty cell: erased
	} {
		res, err := s.ImportReservations(ctx, c.file, sc.ID, false, nil)
		if err != nil || res.Errors != 0 || res.Lines[0].Action != c.action {
			t.Fatalf("%q: %+v %v", c.file, res, err)
		}
		l, _ := s.Reservations(ctx, "")
		if len(l) != 1 || l[0].Hostname != c.host || l[0].Description != c.desc || l[0].MAC != "02:00:00:00:00:01" || l[0].ClientID != "01:02" {
			t.Fatalf("%q: %+v", c.file, l[0])
		}
	}
	// Another device on this address is still refused.
	if res, err := s.ImportReservations(ctx, "ip;mac\n10.1.0.10;02:00:00:00:00:02\n", sc.ID, false, nil); err != nil || res.Errors != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

// A stray quote in the first field is an error of the file, not a panic.
func TestImportBadQuote(t *testing.T) {
	var v Validation
	_, err := newStore(t).ImportReservations(context.Background(), "ip;mac\n10.1.0.10;02:00:00:00:00:01\na\"b;c\n", "", true, nil)
	if !errors.As(err, &v) || !strings.Contains(v["csv"], "ligne 3 illisible") {
		t.Fatalf("%v", err)
	}
}

// A large file is checked quickly, also when everything is already there
// (the reservations were read again for each line: 20 s for this one).
func TestImportLargeFile(t *testing.T) {
	s := newStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sc, err := s.CreateScope(ctx, ScopeInput{Name: "big", Network: "10.0.0.0/16", RangeStart: "10.0.100.1", RangeEnd: "10.0.200.1", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	const n = 2000
	var b strings.Builder
	b.WriteString("mac;ip\n")
	for i := range n {
		fmt.Fprintf(&b, "02:00:00:00:%02x:%02x;10.0.%d.%d\n", i>>8, i&255, 1+i/250, 1+i%250)
	}
	res, err := s.ImportReservations(ctx, b.String(), sc.ID, false, nil)
	if err != nil || !res.Applied || res.Created != n {
		t.Fatalf("import: %v %+v", err, res)
	}
	res, err = s.ImportReservations(ctx, b.String(), sc.ID, false, nil)
	if err != nil || res.Unchanged != n || res.Errors != 0 {
		t.Fatalf("again: %v %+v", err, res)
	}
}

func TestReservationLimits(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	sc, err := s.CreateScope(ctx, ScopeInput{Name: "big", Network: "10.1.0.0/16", RangeStart: "10.1.250.1", RangeEnd: "10.1.250.9", DDNSDomain: "lan"})
	if err != nil {
		t.Fatal(err)
	}
	var v Validation
	in := ReservationInput{ScopeID: sc.ID, IP: "10.1.0.1", MAC: "02:00:00:00:00:01", Description: strings.Repeat("é", 501)}
	if _, err := s.CreateReservation(ctx, in); !errors.As(err, &v) || v["description"] == "" {
		t.Fatalf("long description: %v", err)
	}
	in.Description, in.ClientID = strings.Repeat("é", 500), strings.Repeat("01", 256)
	if _, err := s.CreateReservation(ctx, in); !errors.As(err, &v) || v["clientId"] == "" {
		t.Fatalf("long client id: %v", err)
	}
	in.ClientID = ""
	one, err := s.CreateReservation(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("ip;mac\n")
	for i := 1; i < maxReservations; i++ {
		fmt.Fprintf(&b, "10.1.%d.%d;02:01:00:00:%02x:%02x\n", 1+i/250, 1+i%250, i>>8, i&255)
	}
	if res, err := s.ImportReservations(ctx, b.String(), sc.ID, false, nil); err != nil || !res.Applied {
		t.Fatalf("import: %v %+v", err, res.Errors)
	}
	// Full: nothing more, but those there may change.
	in.IP, in.MAC = "10.1.200.1", "02:00:00:00:00:02"
	if _, err := s.CreateReservation(ctx, in); !errors.As(err, new(ErrConflict)) {
		t.Fatalf("one too many: %v", err)
	}
	if res, err := s.ImportReservations(ctx, "ip;mac\n10.1.200.1;02:00:00:00:00:02\n", sc.ID, false, nil); err != nil || res.Errors != 1 {
		t.Fatalf("one too many imported: %v %+v", err, res)
	}
	if _, err := s.UpdateReservation(ctx, one.ID, in); err != nil {
		t.Fatalf("update: %v", err)
	}
}
