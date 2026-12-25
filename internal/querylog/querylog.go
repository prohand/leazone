// Package querylog stores the DNS query log and the DHCP event log of this
// node in their own SQLite file (/data/logs.db). It is not replicated:
// each node logs what it served. Writes are batched in the background and
// dropped (and counted) when the server is too busy, so logging never
// slows down DNS or DHCP. Old entries go away by age and by size; a client
// that asks too much is only logged in part, and nothing is logged while the
// disk is nearly full (see limits.go).
package querylog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // driver

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/store"
)

// SettingsKey is the replicated settings key.
const SettingsKey = "logs"

// Settings of the logs.
type Settings struct {
	DNSQueries    bool `json:"dnsQueries"`
	DHCPEvents    bool `json:"dhcpEvents"`
	RetentionDays int  `json:"retentionDays"`
	MaxSizeMB     int  `json:"maxSizeMb"`
	// HistoryDays: retention of the configuration history (package history).
	HistoryDays int `json:"historyDays"`
}

// DefaultSettings: everything logged, 7 days, 500 MB. The history of
// the changes: 90 days.
func DefaultSettings() Settings {
	return Settings{DNSQueries: true, DHCPEvents: true, RetentionDays: 7, MaxSizeMB: 500, HistoryDays: 90}
}

// Validate checks the settings.
func (s Settings) Validate() error {
	errs := dnsconf.Validation{}
	if s.RetentionDays < 1 || s.RetentionDays > 365 {
		errs["retentionDays"] = "entre 1 et 365 jours"
	}
	if s.MaxSizeMB < 10 || s.MaxSizeMB > 100000 {
		errs["maxSizeMb"] = "entre 10 et 100000 Mo"
	}
	if s.HistoryDays < 1 || s.HistoryDays > 365 {
		errs["historyDays"] = "entre 1 et 365 jours"
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

// LoadSettings reads the settings from the main database.
func LoadSettings(ctx context.Context, db *store.DB) (Settings, error) {
	s := DefaultSettings()
	_, err := db.GetSetting(ctx, SettingsKey, &s)
	return s, err
}

// DNSEntry is one DNS query.
type DNSEntry struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Client    string    `json:"client"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Rcode     string    `json:"rcode"`
	Source    string    `json:"source"`
	LatencyMs float64   `json:"latencyMs"`
	Answer    string    `json:"answer"`
}

// DHCPEntry is one DHCP event.
type DHCPEntry struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Event     string    `json:"event"`
	MAC       string    `json:"mac"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname"`
	ScopeID   string    `json:"scopeId"`
	ScopeName string    `json:"scopeName"`
	Interface string    `json:"interface"`
	Relay     string    `json:"relay"`
	Detail    string    `json:"detail"`
}

const schema = `
CREATE TABLE IF NOT EXISTS dns_queries (
    id      INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL,
    client  TEXT NOT NULL,
    name    TEXT NOT NULL,
    qtype   TEXT NOT NULL,
    rcode   TEXT NOT NULL,
    source  TEXT NOT NULL,
    latency INTEGER NOT NULL, -- microseconds
    answer  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS dns_queries_ts ON dns_queries(ts);
CREATE TABLE IF NOT EXISTS dhcp_events (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    event      TEXT NOT NULL,
    mac        TEXT NOT NULL,
    ip         TEXT NOT NULL,
    hostname   TEXT NOT NULL,
    scope_id   TEXT NOT NULL,
    scope_name TEXT NOT NULL,
    iface      TEXT NOT NULL,
    relay      TEXT NOT NULL,
    detail     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dhcp_events_ts ON dhcp_events(ts);
CREATE TABLE IF NOT EXISTS stats_hours (
    hour INTEGER PRIMARY KEY, -- unix seconds of the hour start
    data BLOB NOT NULL        -- JSON of stats.Hour
);
`

// StatsRetention is how long the hourly statistics are kept, whatever the
// retention of the logs (one small row per hour).
const StatsRetention = 90 * 24 * time.Hour

// Log is the log database with its background writer.
type Log struct {
	db   *sql.DB // writes, on one connection
	ro   *sql.DB // reads: however long, they do not keep the writer waiting
	path string
	log  *slog.Logger
	// reads is held (shared) by each read, alone to empty the write-ahead
	// log: reads that follow one another without a pause would let it grow.
	reads    sync.RWMutex
	emptying atomic.Bool
	Now      func() time.Time

	settings atomic.Pointer[Settings]
	dnsCh    chan DNSEntry
	dhcpCh   chan DHCPEntry
	dropped  atomic.Uint64
	cleaned  atomic.Int64 // size after the last cleanup
	clients  *clientLimit
	space    space
	wg       sync.WaitGroup
	// purges are done by Run, which holds the entries not written yet;
	// running is closed at its end (nil: never started).
	purges  chan func()
	running atomic.Pointer[chan struct{}]
}

// Open opens (or creates) the log database.
func Open(path string, log *slog.Logger) (*Log, error) {
	// auto_vacuum comes first: it only applies to a database without
	// tables, and switching to WAL already writes the database header.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=auto_vacuum(INCREMENTAL)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// A database created without incremental auto_vacuum (earlier versions)
	// never shrinks: convert it once (VACUUM rewrites the file).
	var av int
	if err := db.QueryRow(`PRAGMA auto_vacuum`).Scan(&av); err != nil {
		db.Close()
		return nil, fmt.Errorf("logs.db: %w", err)
	}
	if av != 2 {
		if _, err := db.Exec(`PRAGMA auto_vacuum = INCREMENTAL`); err == nil {
			if _, err := db.Exec(`VACUUM`); err != nil {
				log.Warn("logs.db: VACUUM failed, the file will not shrink", "err", err)
			}
		}
	}
	for _, st := range strings.Split(schema, ";") {
		if strings.TrimSpace(st) == "" {
			continue
		}
		if _, err := db.Exec(st); err != nil {
			db.Close()
			return nil, fmt.Errorf("logs.db: %w", err)
		}
	}
	ro, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("logs.db: %w", err)
	}
	ro.SetMaxOpenConns(maxReads)
	l := &Log{db: db, ro: ro, path: path, log: log, Now: time.Now, dnsCh: make(chan DNSEntry, 20000), dhcpCh: make(chan DHCPEntry, 2000), purges: make(chan func()),
		clients: newClientLimit()}
	l.space.read = freeSpace
	st := DefaultSettings()
	l.settings.Store(&st)
	return l, nil
}

const (
	// maxReads bounds the searches and other reads at the same time.
	maxReads = 6
	// readTimeout ends a search that goes on for too long: on top of its own
	// cost, it keeps the write-ahead log from being emptied.
	readTimeout = 30 * time.Second
)

// ErrSlowSearch is returned by a search that did not end in time.
var ErrSlowSearch = errors.New("recherche trop longue : choisissez une période plus courte ou un filtre plus précis")

// slow turns the end of readTimeout into ErrSlowSearch.
func slow(ctx context.Context, err error) error {
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrSlowSearch
	}
	return err
}

// SetSettings applies new settings.
func (l *Log) SetSettings(s Settings) { l.settings.Store(&s) }

// Settings returns the settings in use.
func (l *Log) Settings() Settings { return *l.settings.Load() }

// AddDNS queues a DNS query (never blocks).
func (l *Log) AddDNS(e DNSEntry) {
	if !l.settings.Load().DNSQueries {
		return
	}
	if l.space.low.Load() {
		l.dropped.Add(1)
		return
	}
	if !l.clients.allow(e.Client, e.Time) {
		l.dropped.Add(1)
		return
	}
	select {
	case l.dnsCh <- e:
	default:
		l.dropped.Add(1)
	}
}

// AddDHCP queues a DHCP event (never blocks).
func (l *Log) AddDHCP(e DHCPEntry) {
	if !l.settings.Load().DHCPEvents {
		return
	}
	if l.space.low.Load() {
		l.dropped.Add(1)
		return
	}
	select {
	case l.dhcpCh <- e:
	default:
		l.dropped.Add(1)
	}
}

// Start runs Run in the background; Wait returns once it has written what
// was queued and closed the database.
func (l *Log) Start(ctx context.Context) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		l.Run(ctx)
	}()
}

// Wait waits for the end of the Run started by Start (ctx done).
func (l *Log) Wait() { l.wg.Wait() }

// Run writes queued entries in batches and applies the retention until
// ctx is done.
func (l *Log) Run(ctx context.Context) {
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
	clean := time.NewTicker(10 * time.Minute)
	defer clean.Stop()
	stopped := make(chan struct{})
	defer close(stopped)
	l.running.Store(&stopped)
	var dnsBuf []DNSEntry
	var dhcpBuf []DHCPEntry
	write := func() {
		if len(dnsBuf)+len(dhcpBuf) == 0 {
			return
		}
		// Not only at the regular cleanup: a flood would fill the disk before.
		if l.outgrown() {
			l.Cleanup(ctx)
		}
		if l.checkSpace(true) {
			l.dropped.Add(uint64(len(dnsBuf) + len(dhcpBuf)))
			dnsBuf, dhcpBuf = dnsBuf[:0], dhcpBuf[:0]
			return
		}
		if err := l.write(dnsBuf, dhcpBuf); err != nil {
			l.log.Warn("log write failed", "err", err)
			l.dropped.Add(uint64(len(dnsBuf) + len(dhcpBuf)))
		}
		l.emptyWAL(maxWAL)
		dnsBuf, dhcpBuf = dnsBuf[:0], dhcpBuf[:0]
	}
	l.checkSpace(true)
	l.Cleanup(ctx)
	for {
		select {
		case <-ctx.Done():
			// Drain what is queued.
			for {
				select {
				case e := <-l.dnsCh:
					dnsBuf = append(dnsBuf, e)
				case e := <-l.dhcpCh:
					dhcpBuf = append(dhcpBuf, e)
				default:
					write()
					l.ro.Close()
					l.db.Close()
					return
				}
			}
		case e := <-l.dnsCh:
			dnsBuf = append(dnsBuf, e)
			if len(dnsBuf) >= 2000 {
				write()
			}
		case e := <-l.dhcpCh:
			dhcpBuf = append(dhcpBuf, e)
			if len(dhcpBuf) >= 2000 {
				write()
			}
		case purge := <-l.purges:
			dnsBuf, dhcpBuf = dnsBuf[:0], dhcpBuf[:0]
			purge()
		case <-flush.C:
			l.checkSpace(false)
			write()
		case <-clean.C:
			write()
			l.Cleanup(ctx)
		}
	}
}

// Flush writes what is queued now (tests).
func (l *Log) Flush() {
	var d []DNSEntry
	var h []DHCPEntry
	for {
		select {
		case e := <-l.dnsCh:
			d = append(d, e)
		case e := <-l.dhcpCh:
			h = append(h, e)
		default:
			if err := l.write(d, h); err != nil {
				l.log.Warn("log write failed", "err", err)
			}
			return
		}
	}
}

func (l *Log) write(dnsBuf []DNSEntry, dhcpBuf []DHCPEntry) error {
	if len(dnsBuf)+len(dhcpBuf) == 0 {
		return nil
	}
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(dnsBuf) > 0 {
		st, err := tx.Prepare(`INSERT INTO dns_queries(ts, client, name, qtype, rcode, source, latency, answer) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		for _, e := range dnsBuf {
			if _, err := st.Exec(e.Time.UnixMilli(), e.Client, e.Name, e.Type, e.Rcode, e.Source, int64(e.LatencyMs*1000), e.Answer); err != nil {
				st.Close()
				return err
			}
		}
		st.Close()
	}
	for _, e := range dhcpBuf {
		if _, err := tx.Exec(`INSERT INTO dhcp_events(ts, event, mac, ip, hostname, scope_id, scope_name, iface, relay, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, e.Time.UnixMilli(), e.Event, e.MAC, e.IP, e.Hostname, e.ScopeID, e.ScopeName,
			e.Interface, e.Relay, e.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// maxWAL is the size of the write-ahead log at which reads pause so that it
// can be emptied (normally it stays at a few MB).
const maxWAL = 64 << 20

// emptyWAL empties the write-ahead log, in the background, when it is past
// limit: the reads in progress end first (readTimeout at most).
func (l *Log) emptyWAL(limit int64) {
	fi, err := os.Stat(l.path + "-wal")
	if err != nil || fi.Size() <= limit || !l.emptying.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer l.emptying.Store(false)
		l.reads.Lock()
		defer l.reads.Unlock()
		_, _ = l.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}()
}

func (l *Log) size() int64 {
	var pages, size int64
	_ = l.db.QueryRow(`PRAGMA page_count`).Scan(&pages)
	_ = l.db.QueryRow(`PRAGMA page_size`).Scan(&size)
	var free int64
	_ = l.db.QueryRow(`PRAGMA freelist_count`).Scan(&free)
	return (pages - free) * size
}

// SaveStatsHours writes hourly statistics (hour start in unix seconds ->
// JSON), replacing the rows of the same hours.
func (l *Log) SaveStatsHours(ctx context.Context, rows map[int64][]byte) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for h, data := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO stats_hours(hour, data) VALUES (?, ?)`, h, data); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// StatsHours returns the saved hourly statistics of [from, to) (unix
// seconds), oldest first.
func (l *Log) StatsHours(ctx context.Context, from, to int64) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	l.reads.RLock()
	defer l.reads.RUnlock()
	rows, err := l.ro.QueryContext(ctx, `SELECT data FROM stats_hours WHERE hour >= ? AND hour < ? ORDER BY hour`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Cleanup removes entries older than the retention, then the oldest ones
// while the file is over its maximum size.
func (l *Log) Cleanup(ctx context.Context) {
	if _, err := l.db.ExecContext(ctx, `DELETE FROM stats_hours WHERE hour < ?`, l.Now().Add(-StatsRetention).Unix()); err != nil {
		l.log.Warn("statistics cleanup", "err", err)
	}
	st := l.Settings()
	cut := l.Now().Add(-time.Duration(st.RetentionDays) * 24 * time.Hour).UnixMilli()
	for _, t := range []string{"dns_queries", "dhcp_events"} {
		if _, err := l.db.ExecContext(ctx, `DELETE FROM `+t+` WHERE ts < ?`, cut); err != nil {
			l.log.Warn("log cleanup", "err", err)
			return
		}
	}
	if limit := int64(st.MaxSizeMB) << 20; l.size() > limit {
		if err := l.trim(ctx, limit); err != nil {
			l.log.Warn("log cleanup", "err", err)
		}
	}
	_, _ = l.db.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	_, _ = l.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	l.cleaned.Store(l.size())
}

// outgrown reports whether the file is over its maximum size and has grown by
// a tenth of it since the last cleanup.
func (l *Log) outgrown() bool {
	limit := int64(l.Settings().MaxSizeMB) << 20
	n := l.size()
	return n > limit && n > l.cleaned.Load()+limit/10
}

const (
	// trimBatch is the number of rows removed at once: small enough to work
	// with little free space left on the disk.
	trimBatch = 20000
	// dhcpShare: past this part of the maximum size, the DHCP events are
	// trimmed first (1/dhcpShare), else the DNS queries. Neither log can push
	// the other one out.
	dhcpShare = 4
)

// logTable is a table to trim: its rows and about how many bytes they take.
type logTable struct {
	name       string
	rows, size int64
}

// table measures a table. The size of a row is the one of a sample: reading
// all of them would take long.
func (l *Log) table(ctx context.Context, name, texts string) (*logTable, error) {
	t := &logTable{name: name}
	if err := l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+name).Scan(&t.rows); err != nil {
		return nil, err
	}
	var avg sql.NullFloat64
	err := l.db.QueryRowContext(ctx, `SELECT AVG(LENGTH(`+texts+`)) FROM (SELECT * FROM (SELECT * FROM `+name+` ORDER BY id LIMIT 1000)
		UNION ALL SELECT * FROM (SELECT * FROM `+name+` ORDER BY id DESC LIMIT 1000))`).Scan(&avg)
	t.size = t.rows * int64(avg.Float64+40) // and the numbers, the headers, the index
	return t, err
}

// trim removes the oldest entries until the file is no larger than limit.
func (l *Log) trim(ctx context.Context, limit int64) error {
	dns, err := l.table(ctx, "dns_queries", "client || name || qtype || rcode || source || answer")
	if err != nil {
		return err
	}
	dhcp, err := l.table(ctx, "dhcp_events", "event || mac || ip || hostname || scope_id || scope_name || iface || relay || detail")
	if err != nil {
		return err
	}
	for l.size() > limit {
		t := dns
		if dhcp.size > limit/dhcpShare || dns.rows == 0 {
			t = dhcp
		}
		n := min(t.rows, max(t.rows/10, 1), trimBatch)
		if n == 0 {
			return nil // what is left is not a log (statistics)
		}
		if _, err := l.db.ExecContext(ctx, `DELETE FROM `+t.name+` WHERE id IN (SELECT id FROM `+t.name+` ORDER BY id LIMIT ?)`, n); err != nil {
			return err
		}
		t.size -= t.size / t.rows * n
		t.rows -= n
	}
	return nil
}

// Purge empties both logs and the saved statistics (they hold domain and
// client names too).
func (l *Log) Purge(ctx context.Context) error {
	if stopped := l.running.Load(); stopped != nil {
		done := make(chan error, 1)
		select {
		case l.purges <- func() { done <- l.purge(ctx) }:
			return <-done
		case <-*stopped:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return l.purge(ctx)
}

func (l *Log) purge(ctx context.Context) error {
	for range len(l.dnsCh) + len(l.dhcpCh) { // what is queued now, new entries keep coming
		select {
		case <-l.dnsCh:
		case <-l.dhcpCh:
		default:
		}
	}
	for _, t := range []string{"dns_queries", "dhcp_events", "stats_hours"} {
		if _, err := l.db.ExecContext(ctx, `DELETE FROM `+t); err != nil {
			return err
		}
	}
	_, _ = l.db.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	_, err := l.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// Status describes the log database.
type Status struct {
	DNSEntries  int64      `json:"dnsEntries"`
	DHCPEntries int64      `json:"dhcpEntries"`
	SizeBytes   int64      `json:"sizeBytes"`
	Oldest      *time.Time `json:"oldest"`
	// Dropped counts the entries not written since start, whatever the reason.
	Dropped uint64 `json:"dropped"`
	// Limited is the part of them that comes from clients over their limit;
	// LimitedClient is the last one, at LimitedAt.
	Limited       uint64     `json:"limited"`
	LimitedClient string     `json:"limitedClient"`
	LimitedAt     *time.Time `json:"limitedAt"`
	// Paused: nothing is written because the disk is nearly full.
	Paused bool `json:"paused"`
	// FreeBytes is the space left on the disk (0: unknown).
	FreeBytes int64 `json:"freeBytes"`
}

// Dropped is the number of entries not written since start.
func (l *Log) Dropped() uint64 { return l.dropped.Load() }

// Status returns counts and size.
func (l *Log) Status(ctx context.Context) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	l.reads.RLock()
	defer l.reads.RUnlock()
	var s Status
	if err := l.ro.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_queries`).Scan(&s.DNSEntries); err != nil {
		return s, err
	}
	if err := l.ro.QueryRowContext(ctx, `SELECT COUNT(*) FROM dhcp_events`).Scan(&s.DHCPEntries); err != nil {
		return s, err
	}
	var o sql.NullInt64
	_ = l.ro.QueryRowContext(ctx, `SELECT MIN(ts) FROM (SELECT MIN(ts) AS ts FROM dns_queries UNION ALL SELECT MIN(ts) FROM dhcp_events)`).Scan(&o)
	if o.Valid {
		t := time.UnixMilli(o.Int64).UTC()
		s.Oldest = &t
	}
	// Size on disk (the database file, then its WAL).
	s.SizeBytes = 0
	if fi, err := os.Stat(l.path); err == nil {
		s.SizeBytes = fi.Size()
	}
	if fi, err := os.Stat(l.path + "-wal"); err == nil {
		s.SizeBytes += fi.Size()
	}
	s.Dropped = l.dropped.Load()
	s.Limited, s.LimitedClient, s.LimitedAt = l.clients.status()
	s.Paused, s.FreeBytes = l.Paused()
	return s, nil
}

// ---- queries ----

// DNSFilter selects DNS entries.
type DNSFilter struct {
	Q, Type, Rcode, Source string
	// CNAME keeps the queries whose first answer is an alias (CNAME),
	// whatever the type asked.
	CNAME    bool
	Client   netip.Prefix // invalid = any
	From, To time.Time
	Before   int64
	Limit    int
}

// DNS returns entries, newest first, and the cursor of the next page.
func (l *Log) DNS(ctx context.Context, f DNSFilter) ([]DNSEntry, *int64, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	l.reads.RLock()
	defer l.reads.RUnlock()
	items, next, err := l.dns(ctx, f)
	return items, next, slow(ctx, err)
}

func (l *Log) dns(ctx context.Context, f DNSFilter) ([]DNSEntry, *int64, error) {
	var where []string
	var args []any
	if f.Q != "" {
		where = append(where, `name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+likeEscape(strings.ToLower(f.Q))+"%")
	}
	for col, v := range map[string]string{"qtype": strings.ToUpper(f.Type), "rcode": strings.ToUpper(f.Rcode), "source": f.Source} {
		if v != "" {
			where = append(where, col+" = ?")
			args = append(args, v)
		}
	}
	if f.CNAME {
		// The type is written before the answer only when it differs from
		// the type asked (see dnssrv), hence the second case.
		where = append(where, `(answer LIKE 'CNAME %' OR (qtype = 'CNAME' AND answer <> ''))`)
	}
	if f.Client.IsValid() {
		if f.Client.IsSingleIP() {
			where = append(where, "client = ?")
			args = append(args, f.Client.Addr().String())
		} else {
			// Text prefix narrows the scan; the exact check is done below.
			where = append(where, "client LIKE ?")
			args = append(args, commonTextPrefix(f.Client)+"%")
		}
	}
	where, args = timeFilter(where, args, f.From, f.To, f.Before)
	limit := clampLimit(f.Limit)
	q := `SELECT id, ts, client, name, qtype, rcode, source, latency, answer FROM dns_queries`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	scanLimit := limit + 1
	if f.Client.IsValid() && !f.Client.IsSingleIP() {
		scanLimit = limit * 20 // prefix filter is approximate
	}
	rows, err := l.ro.QueryContext(ctx, q, append(args, scanLimit)...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []DNSEntry{}
	var next *int64
	read, lastID := 0, int64(0)
	for rows.Next() {
		var e DNSEntry
		var ts, lat int64
		if err := rows.Scan(&e.ID, &ts, &e.Client, &e.Name, &e.Type, &e.Rcode, &e.Source, &lat, &e.Answer); err != nil {
			return nil, nil, err
		}
		read, lastID = read+1, e.ID
		if f.Client.IsValid() && !f.Client.IsSingleIP() {
			if a, err := netip.ParseAddr(e.Client); err != nil || !f.Client.Contains(a) {
				continue
			}
		}
		if len(out) == limit {
			id := out[len(out)-1].ID
			next = &id
			break
		}
		e.Time, e.LatencyMs = time.UnixMilli(ts).UTC(), float64(lat)/1000
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	// The scan stopped at its limit before the page was full (network
	// filter): older entries may still match, the next page resumes after
	// the last row read. The page may then be short, even empty.
	if next == nil && read == scanLimit {
		next = &lastID
	}
	return out, next, nil
}

// DHCPFilter selects DHCP entries.
type DHCPFilter struct {
	Q, Event, Scope string
	From, To        time.Time
	Before          int64
	Limit           int
}

// DHCP returns entries, newest first.
func (l *Log) DHCP(ctx context.Context, f DHCPFilter) ([]DHCPEntry, *int64, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	l.reads.RLock()
	defer l.reads.RUnlock()
	items, next, err := l.dhcp(ctx, f)
	return items, next, slow(ctx, err)
}

func (l *Log) dhcp(ctx context.Context, f DHCPFilter) ([]DHCPEntry, *int64, error) {
	var where []string
	var args []any
	if f.Q != "" {
		p := "%" + likeEscape(strings.ToLower(f.Q)) + "%"
		where = append(where, `(lower(mac) LIKE ? ESCAPE '\' OR ip LIKE ? ESCAPE '\' OR lower(hostname) LIKE ? ESCAPE '\')`)
		args = append(args, p, p, p)
	}
	if f.Event != "" {
		where = append(where, "event = ?")
		args = append(args, f.Event)
	}
	if f.Scope != "" {
		where = append(where, "scope_id = ?")
		args = append(args, f.Scope)
	}
	where, args = timeFilter(where, args, f.From, f.To, f.Before)
	limit := clampLimit(f.Limit)
	q := `SELECT id, ts, event, mac, ip, hostname, scope_id, scope_name, iface, relay, detail FROM dhcp_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	rows, err := l.ro.QueryContext(ctx, q+" ORDER BY id DESC LIMIT ?", append(args, limit+1)...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []DHCPEntry{}
	var next *int64
	for rows.Next() {
		var e DHCPEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Event, &e.MAC, &e.IP, &e.Hostname, &e.ScopeID, &e.ScopeName, &e.Interface, &e.Relay, &e.Detail); err != nil {
			return nil, nil, err
		}
		if len(out) == limit {
			id := out[len(out)-1].ID
			next = &id
			break
		}
		e.Time = time.UnixMilli(ts).UTC()
		out = append(out, e)
	}
	return out, next, rows.Err()
}

func timeFilter(where []string, args []any, from, to time.Time, before int64) ([]string, []any) {
	if !from.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, from.UnixMilli())
	}
	if !to.IsZero() {
		where = append(where, "ts <= ?")
		args = append(args, to.UnixMilli())
	}
	if before > 0 {
		where = append(where, "id < ?")
		args = append(args, before)
	}
	return where, args
}

func clampLimit(n int) int {
	if n <= 0 {
		return 100
	}
	return min(n, 500)
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// commonTextPrefix returns the text all addresses of p start with
// ("192.168.20." for 192.168.20.0/24, "" when nothing is common).
func commonTextPrefix(p netip.Prefix) string {
	if !p.Addr().Is4() {
		return ""
	}
	b := p.Masked().Addr().As4()
	full := p.Bits() / 8
	var parts []string
	for i := 0; i < full; i++ {
		parts = append(parts, fmt.Sprint(b[i]))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ".") + "."
}
