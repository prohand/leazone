// Package update checks once a day whether a newer Leazone release exists.
//
// It reads the latest release of the GitHub project (one HTTPS request, no
// data about the installation is sent but the version in the User-Agent). The
// check can be turned off in the general settings; nothing is downloaded or
// installed: the admin updates the image as usual.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultURL is the GitHub API address of the latest release.
const DefaultURL = "https://api.github.com/repos/prohand/leazone/releases/latest"

// State is the result of the last check.
type State struct {
	Enabled   bool       `json:"enabled"`
	Current   string     `json:"current"`
	Latest    string     `json:"latest"`
	URL       string     `json:"url"`
	Available bool       `json:"available"`
	CheckedAt *time.Time `json:"checkedAt"`
	Error     string     `json:"error,omitempty"`
}

// Checker keeps the last result. Enabled says whether checks are allowed now
// (general setting); it is read before each check.
type Checker struct {
	Current string
	URL     string
	Client  *http.Client
	Enabled func() bool
	Log     *slog.Logger
	// Every is the delay between two checks (24 h by default).
	Every time.Duration
	// OnNew is called once per new version found (alerts).
	OnNew func(latest, url string)

	mu       sync.Mutex
	state    State
	notified string
}

func (c *Checker) enabled() bool { return c.Enabled == nil || c.Enabled() }

// State returns the last result.
func (c *Checker) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.state
	s.Enabled = c.enabled()
	s.Current = c.Current
	return s
}

type release struct {
	TagName    string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// Check asks for the latest release now.
func (c *Checker) Check(ctx context.Context) State {
	if !c.enabled() {
		return c.State()
	}
	latest, url, err := c.fetch(ctx)
	now := time.Now().UTC()
	c.mu.Lock()
	c.state.CheckedAt = &now
	var found string
	if err != nil {
		c.state.Error = err.Error()
	} else {
		c.state.Error = ""
		c.state.Latest, c.state.URL = latest, url
		c.state.Available = Newer(latest, c.Current)
		if c.state.Available && c.notified != latest {
			c.notified, found = latest, latest
		}
	}
	c.mu.Unlock()
	if found != "" && c.OnNew != nil {
		c.OnNew(found, url)
	}
	if err != nil && c.Log != nil {
		c.Log.Debug("update check failed", "err", err)
	}
	return c.State()
}

func (c *Checker) fetch(ctx context.Context) (string, string, error) {
	url := c.URL
	if url == "" {
		url = DefaultURL
	}
	hc := c.Client
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Leazone/"+c.Current+" (update check)")
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("serveur des versions injoignable : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("serveur des versions : HTTP %d", resp.StatusCode)
	}
	var r release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return "", "", errors.New("réponse illisible du serveur des versions")
	}
	v := strings.TrimPrefix(strings.TrimSpace(r.TagName), "v")
	if _, ok := parse(v); !ok || r.Draft || r.Prerelease {
		return "", "", errors.New("aucune version publiée lisible")
	}
	link := r.HTMLURL
	if !strings.HasPrefix(link, "https://github.com/") {
		link = ""
	}
	return v, link, nil
}

// Run checks one minute after the start, then every day.
func (c *Checker) Run(ctx context.Context) {
	every := c.Every
	if every <= 0 {
		every = 24 * time.Hour
	}
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Check(ctx)
			t.Reset(every)
		}
	}
}

// parse reads "1.5.1" (a "-suffix" marks a build that is not a release).
func parse(v string) ([3]int, bool) {
	var out [3]int
	if v == "" || strings.ContainsAny(v, "-+") {
		return out, false
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Newer tells whether latest is a higher release than current. A development
// build (unreadable version) is never told to update.
func Newer(latest, current string) bool {
	l, ok1 := parse(latest)
	c, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range 3 {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}
