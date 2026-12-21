// Command gen writes the manufacturer table of package oui from the public
// listings of the IEEE registration authority:
//
//	go generate ./internal/devices/oui
//
// or from files downloaded before: go run ./gen -out oui.tsv.gz oui.csv mam.csv oui36.csv
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// sources are the public listings (24, 28 and 36-bit blocks).
var sources = []string{
	"https://standards-oui.ieee.org/oui/oui.csv",
	"https://standards-oui.ieee.org/oui28/mam.csv",
	"https://standards-oui.ieee.org/oui36/oui36.csv",
}

func main() {
	out := flag.String("out", "oui.tsv.gz", "file to write")
	flag.Parse()
	in := sources
	if flag.NArg() > 0 {
		in = flag.Args()
	}
	names := map[string]string{}
	for _, src := range in {
		if err := read(src, names); err != nil {
			fatal(fmt.Errorf("%s: %w", src, err))
		}
	}
	if len(names) < 30000 {
		fatal(fmt.Errorf("only %d assignments: incomplete listings, nothing written", len(names)))
	}
	b, err := pack(names)
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("%s: %d assignments, %d bytes\n", *out, len(names), len(b))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "oui:", err)
	os.Exit(1)
}

func open(src string) (io.ReadCloser, error) {
	if !strings.HasPrefix(src, "https://") {
		return os.Open(src)
	}
	c := http.Client{Timeout: 2 * time.Minute}
	r, err := c.Get(src)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != http.StatusOK {
		r.Body.Close()
		return nil, fmt.Errorf("HTTP %s", r.Status)
	}
	return r.Body, nil
}

var (
	assignment = regexp.MustCompile(`^([0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9})$`)
	spaces     = regexp.MustCompile(`\s+`)
)

// read adds the assignments of one listing (columns: Registry, Assignment,
// Organization Name, Organization Address).
func read(src string, names map[string]string) error {
	f, err := open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return err
	}
	if len(rows) == 0 || len(rows[0]) < 3 || rows[0][1] != "Assignment" {
		return fmt.Errorf("unexpected format")
	}
	for _, r := range rows[1:] {
		prefix, name := strings.ToUpper(strings.TrimSpace(r[1])), spaces.ReplaceAllString(strings.TrimSpace(strings.ToValidUTF8(r[2], "")), " ")
		if !assignment.MatchString(prefix) {
			return fmt.Errorf("unexpected assignment %q", r[1])
		}
		// "IEEE Registration Authority" holds the blocks cut into smaller
		// ones, "Private" does not want to be named.
		if name == "" || name == "Private" || name == "IEEE Registration Authority" {
			continue
		}
		// A few old blocks are listed twice: keep the first, sorted by name,
		// so the result does not depend on the order of the file.
		if old, ok := names[prefix]; !ok || name < old {
			names[prefix] = name
		}
	}
	return nil
}

func pack(names map[string]string) ([]byte, error) {
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if _, err := fmt.Fprintf(z, "%s\t%s\n", k, names[k]); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
