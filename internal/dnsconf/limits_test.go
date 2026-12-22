package dnsconf

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fast fails the test when f takes far longer than a linear pass needs.
func fast(t *testing.T, what string, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("%s: %s", what, d)
	}
}

// $GENERATE is refused in every form the parser of the library reads.
func TestParseZoneLenientGenerate(t *testing.T) {
	for _, in := range []string{
		"$GENERATE 1-5 a$ A 10.0.0.$",
		"($GENERATE 1-5 a$ A 10.0.0.$)",
		"$GENERATE( 1-5 a$ A 10.0.0.$)",
		"$GEN(ERATE 1-5 a$ A 10.0.0.$)",
		"(\n$generate 1-5 a$ A 10.0.0.$\n)",
		"($GENE\nRATE 1-5 a$ A 10.0.0.$)",
		"$GENE\rRATE 1-5 a$ A 10.0.0.$",
	} {
		rrs, skipped, _ := ParseZoneLenient("www A 10.0.0.1\n"+in+"\nftp A 10.0.0.2\n", "ex.lan", 300)
		if len(rrs) != 2 || skipped == 0 {
			t.Errorf("%q: records %v, skipped %d", in, rrs, skipped)
		}
	}
	// The word in a text is only a text.
	rrs, _, _ := ParseZoneLenient("doc TXT \"$GENERATE 1-5\"\nwww A 10.0.0.1\n", "ex.lan", 300)
	if len(rrs) != 2 || rrs[0].(*dns.TXT).Txt[0] != "$GENERATE 1-5" {
		t.Errorf("text: %v", rrs)
	}
}

// Files made to be copied or scanned again at each line stay cheap.
func TestParseZoneLenientHostileFiles(t *testing.T) {
	const bad = "x A bad\n" // forces the line by line parse
	for name, in := range map[string]string{
		"open parenthesis": bad + "a (" + strings.Repeat("\nb", 500000),
		"long owner":       bad + strings.Repeat("o", 500000) + strings.Repeat("\n b", 200000),
		"growing origin":   bad + strings.Repeat("$ORIGIN a\n", 100000),
		"refused lines":    bad + strings.Repeat("b\n", 500000),
		"long line":        bad + "t TXT " + strings.Repeat("a ", 300000) + "\n",
	} {
		fast(t, name, func() {
			rrs, skipped, errs := ParseZoneLenient(in, "ex.lan", 300)
			if len(rrs) != 0 || skipped == 0 || len(errs) == 0 || len(errs) > 25 {
				t.Errorf("%s: %d records, %d skipped, %d errors", name, len(rrs), skipped, len(errs))
			}
			for _, e := range errs {
				if len(e) > 400 {
					t.Errorf("%s: error of %d bytes", name, len(e))
				}
			}
		})
	}
	// What follows an owner that is too long is not given to another name.
	rrs, _, _ := ParseZoneLenient(bad+strings.Repeat("o", 2000)+" A 10.0.0.1\n A 10.0.0.2\nwww A 10.0.0.3\n", "ex.lan", 300)
	if len(rrs) != 1 || rrs[0].Header().Name != "www.ex.lan." {
		t.Errorf("records: %v", rrs)
	}
}

// An import with one repeated name does not hold the database for a time
// that grows with the square of the file, and the name has a limit.
func TestImportLimits(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: "ex.lan"})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := range 60000 {
		fmt.Fprintf(&b, "a TXT t%d\n", i)
	}
	b.WriteString("www A 10.0.0.1\nwww A 10.0.0.1\nwww CNAME b\n")
	fast(t, "import", func() {
		res, err := s.Import(ctx, z.ID, b.String(), false)
		if err != nil || res.Imported != MaxNameRecords+1 {
			t.Fatalf("import: %+v %v", res, err)
		}
	})
	var c ErrConflict
	if _, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "a", Type: "TXT", Data: RecordData{Text: "one more"}}); !errors.As(err, &c) {
		t.Errorf("name already full: %v", err)
	}
	if _, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "b", Type: "TXT", Data: RecordData{Text: "x"}}); err != nil {
		t.Errorf("another name: %v", err)
	}
	// A second import of the same file only finds duplicates.
	if res, err := s.Import(ctx, z.ID, "www A 10.0.0.1\nwww A 10.0.0.2\n", false); err != nil || res.Imported != 1 || res.Skipped != 1 {
		t.Errorf("second import: %+v %v", res, err)
	}
}

// A name or a target is measured with the zone that completes it.
func TestNameLengthWithZone(t *testing.T) {
	zone := strings.Repeat("z", 60) + ".lan"
	label := strings.Repeat("a", 63)
	long := label + "." + label + "." + label + ".b"
	if _, err := RelativeName(long, zone); err == nil {
		t.Error("owner too long accepted")
	}
	if _, err := HostTarget(long, zone); err == nil {
		t.Error("target too long accepted")
	}
	if _, err := HostTarget(long+".", zone); err != nil {
		t.Errorf("absolute target: %v", err)
	}
	if _, err := RelativeName(label+"."+label, zone); err != nil {
		t.Errorf("name that fits: %v", err)
	}
	// Written by an earlier version: listed, not served.
	s := newStore(t)
	ctx := context.Background()
	z, err := s.CreateZone(ctx, ZoneInput{Name: zone})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.CreateRecord(ctx, z.ID, RecordInput{Name: "www", Type: "A", Data: RecordData{IP: "10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE records SET name = ? WHERE id = ?`, long, r.ID); err != nil {
		t.Fatal(err)
	}
	all, err := s.AllRecords(ctx)
	if err != nil || len(all[z.ID]) != 0 {
		t.Errorf("served: %v %v", all[z.ID], err)
	}
	if list, err := s.Records(ctx, z.ID); err != nil || len(list) != 1 {
		t.Errorf("listed: %v %v", list, err)
	}
}
