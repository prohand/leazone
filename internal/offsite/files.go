package offsite

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"

	"github.com/prohand/leazone/internal/backup"
)

/*
 * Names of the copies: leazone-<node>-<tag>-<YYYYMMDD>.yaml
 *
 * The tag comes from the id of this node's data volume: two nodes, or two
 * Leazone installations, can share a folder and never delete or replace the
 * files of the other.
 */

var (
	copyRe  = regexp.MustCompile(`^leazone-(?:([a-z0-9-]{1,40})-)?([0-9a-f]{8})-([0-9]{8})\.yaml$`)
	localRe = regexp.MustCompile(`^leazone-([0-9]{8})\.yaml$`)
	notSafe = regexp.MustCompile(`[^a-z0-9]+`)
)

// partSuffix ends the name of a file being written.
const partSuffix = ".part"

// oldSuffix ends the name of a file being replaced (see replace).
const oldSuffix = ".old"

func (s *Service) tag() string {
	h := sha256.Sum256([]byte("leazone-backup:" + s.NodeID))
	return hex.EncodeToString(h[:4])
}

// copyName is the name of the copy of a day (YYYYMMDD).
func (s *Service) copyName(day string) string {
	node := strings.Trim(notSafe.ReplaceAllString(strings.ToLower(s.Node), "-"), "-")
	if len(node) > 40 {
		node = strings.Trim(node[:40], "-")
	}
	if node != "" {
		node += "-"
	}
	return "leazone-" + node + s.tag() + "-" + day + ".yaml"
}

// File is a copy found on a destination.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Node string `json:"node"` // from the name
	Date string `json:"date"` // YYYY-MM-DD, from the name
	Mine bool   `json:"mine"` // sent by this node
}

// copies keeps the names written by a Leazone, newest first.
func (s *Service) copies(list []entry) []File {
	out := []File{}
	for _, e := range list {
		m := copyRe.FindStringSubmatch(e.name)
		if m == nil {
			continue
		}
		out = append(out, File{Name: e.name, Size: e.size, Node: m[1], Date: m[3][:4] + "-" + m[3][4:6] + "-" + m[3][6:], Mine: m[2] == s.tag()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date > out[j].Date
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// future reports whether the day of a copy has not come yet (see backup.Future).
func (s *Service) future(f File) bool {
	return backup.Future("leazone-"+strings.ReplaceAll(f.Date, "-", "")+".yaml", s.now())
}

// expired lists what to delete after a send: the copies of this node beyond
// the keep newest (never the one just sent) and its unfinished files.
// Anything else in the folder is left alone.
func (s *Service) expired(list []entry, keep int, sent string) []string {
	var out []string
	n := 0
	files := s.copies(list)
	// Those written with a clock ahead are not the newest: they go first.
	sort.SliceStable(files, func(i, j int) bool { return !s.future(files[i]) && s.future(files[j]) })
	for _, f := range files {
		if !f.Mine {
			continue
		}
		if n++; n > keep && f.Name != sent {
			out = append(out, f.Name)
		}
	}
	for _, e := range list {
		base, part := strings.CutSuffix(e.name, partSuffix)
		if !part {
			base, part = strings.CutSuffix(e.name, oldSuffix)
		}
		if m := copyRe.FindStringSubmatch(base); part && m != nil && m[2] == s.tag() && base != sent {
			out = append(out, e.name)
		}
	}
	return out
}
