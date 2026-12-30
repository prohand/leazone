package dhcpsrv

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/prohand/leazone/internal/ratelimit"
)

// What the requests can write in the logs, whose size is bounded: anybody on
// the network can send wrong ones without end, and they must not push the rest
// out. By message: a burst for a real incident, then a line every logEvery.
const (
	logBurst = 20
	logEvery = 10 * time.Second
)

// LogLimit logs the messages caused by the requests, within the limits above.
type LogLimit struct {
	log     *slog.Logger
	lim     *ratelimit.Limiter[string]
	skipped atomic.Int64
}

// NewLogLimit returns a LogLimit that writes to log.
func NewLogLimit(log *slog.Logger) *LogLimit {
	return &LogLimit{log: log, lim: ratelimit.New[string](1/logEvery.Seconds(), logBurst, 100)}
}

// Log writes msg, or counts it for the next line.
func (l *LogLimit) Log(level slog.Level, msg string, args ...any) {
	if !l.lim.Allow(msg) {
		l.skipped.Add(1)
		return
	}
	if n := l.skipped.Swap(0); n > 0 {
		args = append(args, "not_logged_before", n)
	}
	l.log.Log(context.Background(), level, msg, args...)
}
