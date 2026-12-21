// Package oui names the manufacturer of a network card from its MAC address.
//
// The table (oui.tsv.gz, one "PREFIX<tab>NAME" line per assignment, sorted) is
// made by gen from the public listings of the IEEE registration authority
// (MA-L, MA-M and MA-S) and embedded in the binary: nothing is looked up on
// the Internet. Refresh it with "go generate ./internal/devices/oui".
package oui

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
)

//go:generate go run ./gen -out oui.tsv.gz

//go:embed oui.tsv.gz
var packed []byte

// table is the unpacked text with the start of each line (about 2 MB, only
// once a name is asked).
type table struct {
	text  string
	lines []uint32
}

var load = sync.OnceValue(func() *table {
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return &table{}
	}
	b, err := io.ReadAll(z)
	if err != nil {
		return &table{}
	}
	t := &table{text: string(b)}
	for i := 0; i < len(b); {
		t.lines = append(t.lines, uint32(i))
		n := bytes.IndexByte(b[i:], '\n')
		if n < 0 {
			break
		}
		i += n + 1
	}
	return t
})

func (t *table) line(i int) (prefix, name string) {
	s := t.text[t.lines[i]:]
	if n := strings.IndexByte(s, '\n'); n >= 0 {
		s = s[:n]
	}
	prefix, name, _ = strings.Cut(s, "\t")
	return prefix, name
}

func (t *table) find(prefix string) (string, bool) {
	i := sort.Search(len(t.lines), func(i int) bool { p, _ := t.line(i); return p >= prefix })
	if i == len(t.lines) {
		return "", false
	}
	p, name := t.line(i)
	return name, p == prefix
}

// Local reports whether a MAC address is locally administered (second lowest
// bit of the first byte): chosen by the device, almost always at random to
// avoid being followed, or by a hypervisor.
func Local(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) == 6 && hw[0]&2 != 0
}

// Manufacturer returns the organization a MAC address was assigned to, ""
// when it is unknown or the address is locally administered.
func Manufacturer(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 || hw[0]&3 != 0 {
		return ""
	}
	h := strings.ToUpper(hex.EncodeToString(hw))
	t := load()
	// Small blocks (36 and 28 bits) are cut out of 24-bit ones.
	for _, n := range []int{9, 7, 6} {
		if name, ok := t.find(h[:n]); ok {
			return name
		}
	}
	return ""
}
