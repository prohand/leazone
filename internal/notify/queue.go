package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Each message has one delivery per channel. One that fails is tried again
// after retryDelays, then given up: a receiver that is down, or refuses for a
// while, does not lose an alert. A channel that accepted a message is done
// with it. The queue is in memory: after a restart, the problems still there
// are reported again (see state).
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour}

const (
	// maxParallel bounds the deliveries in progress (slow servers), one at a
	// time for a channel.
	maxParallel = 4
	// maxQueue bounds the deliveries of a channel, and maxQueueDevice those
	// about new devices. Past them, the oldest of the least important goes.
	maxQueue       = 50
	maxQueueDevice = maxDevicePerHour
	// lateAfter: a message delivered later than this tells it.
	lateAfter = 2 * time.Minute
)

// delivery is a message to send through a channel.
type delivery struct {
	channel string // ID
	m       Message
	tries   int
	next    time.Time
	sending bool
	// Earlier messages of the same subject that never left, and the first of
	// them: this one takes their place and says so.
	missed      int
	missedTitle string
	missedAt    time.Time
}

// rank orders the deliveries: the most important first.
func (d *delivery) rank() int {
	switch {
	case d.m.Event == EvDevice:
		return 0
	case d.m.Severity == SevInfo:
		return 1
	case d.m.Severity == SevCritical:
		return 3
	}
	return 2
}

// sameSubject: for one channel, messages about the same problem. Each new
// device is a subject of its own, whatever the key.
func (d *delivery) sameSubject(o *delivery) bool {
	return d != o && d.channel == o.channel && d.m.Event == o.m.Event && d.m.Key == o.m.Key && d.m.Event != EvDevice
}

// replace takes o, an earlier message of the same subject, out of the queue:
// the end of a problem must not arrive before the problem, nor wait for it.
func (s *Service) replace(o, by *delivery) {
	by.missed += o.missed + 1
	by.missedTitle, by.missedAt = o.m.Title, o.m.Time
	if o.missed > 0 {
		by.missedTitle, by.missedAt = o.missedTitle, o.missedAt
	}
	s.remove(o)
}

// ChannelStatus is what became of the messages of a channel on this node
// since its start.
type ChannelStatus struct {
	ID string `json:"id"`
	// Waiting is the number of messages not delivered yet, NextTry when the
	// next one is tried again.
	Waiting int        `json:"waiting"`
	NextTry *time.Time `json:"nextTry"`
	// Lost is the number of messages given up.
	Lost        int        `json:"lost"`
	LastSuccess *time.Time `json:"lastSuccess"`
	// LastError is the last failure when nothing was delivered since.
	LastError   string     `json:"lastError"`
	LastErrorAt *time.Time `json:"lastErrorAt"`
}

func (s *Service) status(channel string) *ChannelStatus {
	if s.channels == nil {
		s.channels = map[string]*ChannelStatus{}
	}
	st := s.channels[channel]
	if st == nil {
		st = &ChannelStatus{ID: channel}
		s.channels[channel] = st
	}
	return st
}

// Status tells how the deliveries of each saved channel go on this node.
func (s *Service) Status(ctx context.Context) ([]ChannelStatus, error) {
	c, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []ChannelStatus{}
	for _, ch := range c.Channels {
		st := ChannelStatus{ID: ch.ID}
		if p := s.channels[ch.ID]; p != nil {
			st = *p
		}
		for _, d := range s.queue {
			if d.channel != ch.ID {
				continue
			}
			st.Waiting++
			if t := d.next.UTC(); d.tries > 0 && (st.NextTry == nil || t.Before(*st.NextTry)) {
				st.NextTry = &t
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// dispatch queues m for every enabled channel (s.mu held).
func (s *Service) dispatch(c config, m Message) {
	s.Log.Info("notification", "event", m.Event, "key", m.Key, "resolved", m.Resolved, "title", m.Title)
	for _, ch := range c.Channels {
		if !ch.Enabled {
			continue
		}
		d := &delivery{channel: ch.ID, m: m, next: s.now()}
		for _, o := range slices.Clone(s.queue) {
			if o.tries > 0 && !o.sending && o.sameSubject(d) {
				s.replace(o, d)
			}
		}
		s.queue = append(s.queue, d)
		s.makeRoom(ch.ID, func(d *delivery) bool { return d.m.Event == EvDevice }, maxQueueDevice)
		s.makeRoom(ch.ID, func(*delivery) bool { return true }, maxQueue)
	}
	s.pump()
}

// makeRoom gives up deliveries of a channel while more than limit match.
func (s *Service) makeRoom(channel string, match func(*delivery) bool, limit int) {
	for {
		var worst *delivery
		n := 0
		for _, d := range s.queue {
			if d.channel != channel || !match(d) {
				continue
			}
			n++
			if !d.sending && (worst == nil || d.rank() < worst.rank()) {
				worst = d
			}
		}
		if n <= limit || worst == nil {
			return
		}
		s.giveUp(worst, "trop de messages en attente")
	}
}

func (s *Service) remove(d *delivery) {
	s.queue = slices.DeleteFunc(s.queue, func(o *delivery) bool { return o == d })
}

func (s *Service) giveUp(d *delivery, why string) {
	s.remove(d)
	s.status(d.channel).Lost++
	s.Log.Warn("notification given up", "channel", d.channel, "event", d.m.Event, "title", d.m.Title, "why", why)
}

// pump starts the deliveries that are due, the most important first, and
// comes back when the next one is (s.mu held).
func (s *Service) pump() {
	now := s.now()
	busy := map[string]bool{}
	running := 0
	for _, d := range s.queue {
		if d.sending {
			busy[d.channel] = true
			running++
		}
	}
	for running < maxParallel {
		var best *delivery
		for _, d := range s.queue {
			if !busy[d.channel] && !d.next.After(now) && (best == nil || d.rank() > best.rank()) {
				best = d
			}
		}
		if best == nil {
			break
		}
		// Not before an earlier message of the same subject: "resolved" would
		// arrive last while the problem is back.
		for _, d := range s.queue {
			if d == best {
				break
			}
			if d.sameSubject(best) && !d.next.After(now) {
				best = d
				break
			}
		}
		best.sending, busy[best.channel] = true, true
		running++
		s.wg.Add(1)
		go s.deliver(best)
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	var next time.Time
	for _, d := range s.queue {
		if !d.sending && d.next.After(now) && (next.IsZero() || d.next.Before(next)) {
			next = d.next
		}
	}
	if !next.IsZero() {
		s.timer = time.AfterFunc(next.Sub(now), func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.pump()
		})
	}
}

func (s *Service) deliver(d *delivery) {
	defer s.wg.Done()
	name, dropped, err := s.try(d)
	s.mu.Lock()
	defer s.mu.Unlock()
	d.sending = false
	now := s.now().UTC()
	st := s.status(d.channel)
	switch {
	case dropped:
		s.remove(d)
	case err == nil:
		s.remove(d)
		st.LastSuccess, st.LastError, st.LastErrorAt = &now, "", nil
	default:
		st.LastError, st.LastErrorAt = err.Error(), &now
		s.Log.Warn("notification not sent", "channel", name, "event", d.m.Event, "try", d.tries+1, "err", err)
		d.tries++
		if i := slices.IndexFunc(s.queue, d.sameSubject); i >= 0 {
			s.replace(d, s.queue[i])
		} else if d.tries > len(retryDelays) {
			s.giveUp(d, "trop d'essais")
		} else {
			d.next = s.now().Add(retryDelays[d.tries-1])
		}
	}
	s.pump()
}

// try sends d with the settings of now: they may have been corrected since.
// dropped: the channel or the event was turned off meanwhile.
func (s *Service) try(d *delivery) (name string, dropped bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	c, err := s.load(ctx)
	if err != nil {
		return d.channel, false, err
	}
	i := slices.IndexFunc(c.Channels, func(ch storedChannel) bool { return ch.ID == d.channel })
	if i < 0 || !c.Channels[i].Enabled || !c.enabled(d.m.Event) {
		return "", true, nil
	}
	m := d.m
	if d.missed > 0 {
		m.Text = strings.TrimRight(m.Text, "\n") + fmt.Sprintf("\n(Non délivré avant, le %s : « %s »", d.missedAt.Local().Format("02/01/2006 à 15:04"), d.missedTitle)
		if d.missed > 1 {
			m.Text += fmt.Sprintf(" et %d autres messages", d.missed-1)
		}
		m.Text += ".)"
	}
	if s.now().Sub(m.Time) > lateAfter {
		m.Text = strings.TrimRight(m.Text, "\n") + "\n(Alerte du " + m.Time.Local().Format("02/01/2006 à 15:04") + ", envoyée en retard.)"
	}
	return c.Channels[i].Name, false, s.send(ctx, c.Channels[i], m)
}

// Wait returns once the deliveries in progress are over (not those that wait
// for another try).
func (s *Service) Wait() { s.wg.Wait() }
