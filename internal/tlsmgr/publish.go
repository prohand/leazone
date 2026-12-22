package tlsmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Waiting for the publication of the DNS challenge: instead of a fixed
// delay, Leazone asks the authoritative servers of the zone directly and
// asks Let's Encrypt to validate as soon as the record is visible on all of
// them. The configured delay is only a maximum.

// dnsCheck returns how many authoritative servers of the zone show value
// for the challenge record of name.
type dnsCheck func(ctx context.Context, zone, name, value string) (seen, total int, err error)

// Publication delays.
const (
	checkStep        = 10 * time.Second // between two checks
	defaultMaxWait   = 3 * time.Minute  // default maximum (deSEC, Cloudflare...)
	slowMaxWait      = 20 * time.Minute // slow provider (CSC)
	defaultFixedWait = time.Minute      // when no check is possible (outgoing DNS blocked)
	maxNameServers   = 6
	MaxWaitMin       = 10 * time.Second // bounds of the setting
	MaxWaitCeiling   = 30 * time.Minute
)

// waits returns the maximum (active check) and the fixed delay (no check).
func waits(maxWaitSec int, p dnsProvider) (maxWait, fixed time.Duration) {
	maxWait, fixed = defaultMaxWait, defaultFixedWait
	if s, ok := p.(interface{ propagationDelay() time.Duration }); ok {
		maxWait, fixed = slowMaxWait, s.propagationDelay()
	}
	if maxWaitSec > 0 {
		maxWait = time.Duration(maxWaitSec) * time.Second
		if fixed > maxWait {
			fixed = maxWait
		}
	}
	return maxWait, fixed
}

// waitPublication waits until every authoritative server of the zone shows
// the value, or until the maximum. Without a possible check: fixed delay.
// Each try is reported in the progress.
func waitPublication(ctx context.Context, check dnsCheck, step time.Duration, zone, name, value string, maxWait, fixed time.Duration, report func(info string, until time.Time)) error {
	start := time.Now()
	end := start.Add(maxWait)
	sleep := func(d time.Duration) error {
		select {
		case <-time.After(d):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if check == nil {
		report("", start.Add(fixed))
		return sleep(fixed)
	}
	for try := 0; ; try++ {
		seen, total, err := check(ctx, zone, name, value)
		if err != nil && try == 0 {
			// Authoritative servers unreachable from here: fixed delay.
			report("vérification impossible depuis Leazone ("+shorten(err.Error(), 120)+") : attente fixe", start.Add(fixed))
			return sleep(fixed)
		}
		if err == nil && total > 0 && seen == total {
			report(fmt.Sprintf("visible sur %d/%d serveurs DNS", seen, total), time.Time{})
			return nil
		}
		if !time.Now().Add(step).Before(end) {
			return nil // maximum reached: Let's Encrypt tries anyway
		}
		info := fmt.Sprintf("visible sur %d/%d serveurs DNS", seen, total)
		if err != nil {
			info = "vérification en échec, nouvel essai"
		}
		report(info, end)
		if err := sleep(step); err != nil {
			return err
		}
	}
}

func shorten(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// authPort is the port of the authoritative servers (changed by the tests).
var authPort = "53"

// realDNSCheck asks each authoritative server of the zone directly (no
// cache in between). When none of them answers (outgoing DNS blocked), the
// check is not possible: error.
func realDNSCheck(ctx context.Context, zone, name, value string) (seen, total int, err error) {
	ctxNS, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	nss, err := net.DefaultResolver.LookupNS(ctxNS, zone)
	if err != nil {
		return 0, 0, err
	}
	if len(nss) == 0 {
		return 0, 0, errors.New("aucun serveur DNS pour la zone")
	}
	if len(nss) > maxNameServers {
		nss = nss[:maxNameServers]
	}
	answered := false
	var last error
	for _, ns := range nss {
		total++
		ips, err := net.DefaultResolver.LookupHost(ctxNS, strings.TrimSuffix(ns.Host, "."))
		if err != nil || len(ips) == 0 {
			last = err
			continue
		}
		ip := ips[0]
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(ip, authPort))
		}}
		ctxQ, cancelQ := context.WithTimeout(ctx, 5*time.Second)
		// Final dot: without it, a name not published yet is tried again with
		// the search domains of the host, which the server refuses.
		txts, err := r.LookupTXT(ctxQ, "_acme-challenge."+strings.TrimSuffix(name, ".")+".")
		cancelQ()
		var de *net.DNSError
		if err != nil && !(errors.As(err, &de) && de.IsNotFound) {
			last = err
			continue
		}
		answered = true // even "no such record"
		for _, t := range txts {
			if t == value {
				seen++
				break
			}
		}
	}
	if !answered {
		if last == nil {
			last = errors.New("serveurs DNS de la zone sans adresse")
		}
		return 0, total, last
	}
	return seen, total, nil
}
