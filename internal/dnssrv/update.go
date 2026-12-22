package dnssrv

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Dynamic updates (RFC 2136). The server only checks the TSIG signature
// (RFC 8945): the time window, the replay of a signature, the key. What a
// key may change is decided by the Updater, which applies the change.

// TSIGKey is a key accepted for dynamic updates or, with Transfer, for zone
// transfers.
type TSIGKey struct {
	ID        string
	Transfer  bool
	Name      string // FQDN, lowercase
	Algorithm string // dns.HmacSHA256 or dns.HmacSHA512
	Secret    []byte
}

// Updater applies a dynamic update signed with a valid key and returns the
// response code. key is the key name (FQDN, lowercase).
type Updater interface {
	Update(ctx context.Context, key string, r *dns.Msg, client netip.Addr) int
}

// tsigWindow is the largest clock difference accepted, whatever the fudge
// the client asks for: a captured update is only valid that long.
const tsigWindow = 300

// maxSeenMACs bounds the replay cache of one key (signatures seen in the
// window): a key that sends more updates is refused until they expire, the
// other keys are not affected.
const maxSeenMACs = 10000

// tsigState holds the keys and the signatures already used by this process.
type tsigState struct {
	mu   sync.Mutex
	keys map[string]TSIGKey
	seen map[string]map[string]seenMAC // by key name and MAC
}

// seenMAC is a signature already used.
type seenMAC struct {
	until   int64 // unix time it can be forgotten
	running bool  // of an update not answered yet
}

// UseSignature records that the signature mac of key was used, until the given
// time, and tells whether it was the first time (fresh). It is kept over a
// restart and shared with the other node of a cluster.
type UseSignature func(ctx context.Context, key, mac string, until time.Time) (fresh bool, err error)

// SetSignatures installs where the signatures of the updates are recorded
// (before serving). Without it, only this process knows them.
func (e *Engine) SetSignatures(f UseSignature) { e.signatures = f }

// SetRoleCheck installs what calls NotWritable if this server cannot write, or
// could not until now (before serving). It is called for each signed update.
func (e *Engine) SetRoleCheck(f func()) { e.roleCheck = f }

// NotWritable notes that this server cannot apply an update now (secondary of
// a cluster): the updates signed until now will be refused later too, as the
// other server may have applied them.
func (e *Engine) NotWritable(now time.Time) { e.writable.Store(now.Unix()) }

// SetTSIGKeys replaces the accepted keys. Load applies them to the transfers.
func (e *Engine) SetTSIGKeys(keys []TSIGKey) {
	m := make(map[string]TSIGKey, len(keys))
	for _, k := range keys {
		k.Name = strings.ToLower(dns.Fqdn(k.Name))
		k.Algorithm = dns.CanonicalName(k.Algorithm)
		m[k.Name] = k
	}
	e.tsig.mu.Lock()
	e.tsig.keys = m
	for name := range e.tsig.seen {
		if _, ok := m[name]; !ok {
			delete(e.tsig.seen, name) // removed key: its signatures are refused anyway
		}
	}
	e.tsig.mu.Unlock()
}

func (e *Engine) tsigKeys() map[string]TSIGKey {
	e.tsig.mu.Lock()
	defer e.tsig.mu.Unlock()
	return e.tsig.keys // replaced as a whole, never changed
}

// SetUpdater installs what applies the dynamic updates (before serving).
// Without one, every update is refused.
func (e *Engine) SetUpdater(u Updater) { e.updater = u }

// maxUpdateRRs bounds the prerequisite and update sections of an update.
const maxUpdateRRs = 1000

// AcceptMsg is the message filter of the listeners: the default one of
// miekg/dns, plus dynamic updates (one zone, bounded sections, TSIG and
// OPT records only in the additional section).
func AcceptMsg(dh dns.Header) dns.MsgAcceptAction {
	if dh.Bits&(1<<15) == 0 && int(dh.Bits>>11)&0xF == dns.OpcodeUpdate {
		if dh.Qdcount != 1 || dh.Ancount > maxUpdateRRs || dh.Nscount > maxUpdateRRs || dh.Arcount > 2 {
			return dns.MsgReject
		}
		return dns.MsgAccept
	}
	return dns.DefaultMsgAcceptFunc(dh)
}

// TsigProvider checks and makes the signatures with the keys of
// SetTSIGKeys (set on every listener).
func (e *Engine) TsigProvider() dns.TsigProvider { return tsigProvider{e} }

type tsigProvider struct{ e *Engine }

func (p tsigProvider) key(t *dns.TSIG) (TSIGKey, error) {
	k, ok := p.e.tsigKeys()[strings.ToLower(t.Hdr.Name)]
	if !ok {
		return k, dns.ErrSecret
	}
	return k, nil
}

func (p tsigProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	k, err := p.key(t)
	if err != nil {
		return nil, err
	}
	return k.Generate(msg, t)
}

func (p tsigProvider) Verify(msg []byte, t *dns.TSIG) error {
	k, err := p.key(t)
	if err != nil {
		return err
	}
	return k.Verify(msg, t)
}

// Generate implements dns.TsigProvider for this key alone.
func (k TSIGKey) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	if !strings.EqualFold(t.Hdr.Name, k.Name) {
		return nil, dns.ErrSecret
	}
	// The algorithm is the key's: a client cannot pick a weaker one.
	if dns.CanonicalName(t.Algorithm) != k.Algorithm {
		return nil, dns.ErrKeyAlg
	}
	var h hash.Hash
	switch k.Algorithm {
	case dns.HmacSHA256:
		h = hmac.New(sha256.New, k.Secret)
	case dns.HmacSHA512:
		h = hmac.New(sha512.New, k.Secret)
	default:
		return nil, dns.ErrKeyAlg
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

// Verify implements dns.TsigProvider for this key alone.
func (k TSIGKey) Verify(msg []byte, t *dns.TSIG) error {
	want, err := k.Generate(msg, t)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(t.MAC)
	if err != nil || !hmac.Equal(want, got) {
		return dns.ErrSig // a truncated MAC is refused too
	}
	return nil
}

// tsigSize is about the size of a signature made with k.
func tsigSize(k *TSIGKey) int { return len(k.Name) + len(k.Algorithm) + 64 + 32 }

// replayed records a signature and reports whether it was already used, and
// by an update still running (see updateDone).
func (e *Engine) replayed(key, mac string, now int64, update bool) (seen, running, full bool) {
	e.tsig.mu.Lock()
	defer e.tsig.mu.Unlock()
	if e.tsig.seen == nil {
		e.tsig.seen = map[string]map[string]seenMAC{}
	}
	if _, ok := e.tsig.keys[key]; !ok {
		return false, false, true // not a key of ours (the signature check refuses it first)
	}
	macs := e.tsig.seen[key]
	if macs == nil {
		macs = map[string]seenMAC{}
		e.tsig.seen[key] = macs
	}
	if s, ok := macs[mac]; ok && s.until > now {
		return true, s.running, false
	}
	if len(macs) >= maxSeenMACs {
		for k, s := range macs {
			if s.until <= now {
				delete(macs, k)
			}
		}
		if len(macs) >= maxSeenMACs {
			return false, false, true
		}
	}
	// Valid until TimeSigned + window, at most 2 windows from now.
	macs[mac] = seenMAC{until: now + 2*tsigWindow + 1, running: update}
	return false, false, false
}

// forgetMAC undoes replayed: nothing was done with this signature.
func (e *Engine) forgetMAC(key, mac string) {
	e.tsig.mu.Lock()
	defer e.tsig.mu.Unlock()
	delete(e.tsig.seen[key], mac)
}

// updateDone notes that the update signed with mac was answered.
func (e *Engine) updateDone(key, mac string) {
	e.tsig.mu.Lock()
	defer e.tsig.mu.Unlock()
	if s, ok := e.tsig.seen[key][mac]; ok {
		s.running = false
		e.tsig.seen[key][mac] = s
	}
}

// checkTSIG checks the signature of a message; the listener has already
// computed it (w.TsigStatus). It returns the key, nil for an unsigned
// message, and what signs the answers. When the signature is refused, it
// answers with m itself and returns ok = false. With once, a signature
// already used is refused too.
func (e *Engine) checkTSIG(w dns.ResponseWriter, r, m *dns.Msg, client netip.Addr, once bool) (k *TSIGKey, sign func(*dns.Msg), ok bool) {
	what := dns.OpcodeToString[r.Opcode]
	// Anybody can send a bad signature, with a key name of its own.
	log := func(level slog.Level, msg string, args ...any) {
		if n, ok := e.tsigLog.pass(); ok {
			e.log.Log(context.Background(), level, "DNS message refused: "+msg,
				append([]any{"opcode", what, "client", client, "similar_not_logged", n}, args...)...)
		}
	}
	sign = func(*dns.Msg) {}
	// Exactly one TSIG, last of the additional section (RFC 8945 §5.1).
	// miekg/dns verifies the FIRST TSIG record while IsTsig returns the
	// LAST one: with two, a client signing with its own narrow key could
	// add a forged record naming a wider key and act with its rights.
	tsigs := 0
	for _, rr := range r.Extra {
		if rr.Header().Rrtype == dns.TypeTSIG {
			tsigs++
		}
	}
	if tsigs == 0 {
		return nil, sign, true
	}
	if tsigs > 1 || r.Extra[len(r.Extra)-1].Header().Rrtype != dns.TypeTSIG {
		log(slog.LevelInfo, "malformed TSIG section", "tsig_records", tsigs)
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return nil, nil, false
	}
	t := r.IsTsig()
	now := time.Now().Unix()
	refuse := func(rcode int, tsigErr uint16) {
		m.Rcode = rcode
		m.SetTsig(t.Hdr.Name, t.Algorithm, tsigWindow, now)
		rt := m.IsTsig()
		rt.Error = tsigErr
		if tsigErr == dns.RcodeBadTime {
			// The server time, so the client can see the difference.
			rt.OtherLen, rt.OtherData = 6, fmt.Sprintf("%012x", now)
		}
		_ = w.WriteMsg(m)
	}
	name := strings.ToLower(t.Hdr.Name)
	switch err := w.TsigStatus(); err {
	case nil:
	case dns.ErrSecret, dns.ErrKeyAlg:
		log(slog.LevelInfo, "unknown TSIG key", "key", logName(name))
		refuse(dns.RcodeNotAuth, dns.RcodeBadKey)
		return nil, nil, false
	case dns.ErrTime:
		log(slog.LevelInfo, "TSIG time out of window", "key", logName(name))
		refuse(dns.RcodeNotAuth, dns.RcodeBadTime)
		return nil, nil, false
	default:
		log(slog.LevelInfo, "bad TSIG signature", "key", logName(name), "err", err)
		refuse(dns.RcodeNotAuth, dns.RcodeBadSig)
		return nil, nil, false
	}
	diff := now - int64(t.TimeSigned)
	if diff < -tsigWindow || diff > tsigWindow {
		log(slog.LevelInfo, "TSIG time out of window", "key", logName(name))
		refuse(dns.RcodeNotAuth, dns.RcodeBadTime)
		return nil, nil, false
	}
	key, found := e.tsigKeys()[name]
	if !found { // removed a moment ago
		refuse(dns.RcodeNotAuth, dns.RcodeBadKey)
		return nil, nil, false
	}
	if once {
		seen, running, full := e.replayed(name, t.MAC, now, r.Opcode == dns.OpcodeUpdate)
		if running {
			// The client sent its update again, not answered yet (UDP): the
			// answer of the first one is for this one too.
			return nil, nil, false
		}
		if seen || full {
			log(slog.LevelWarn, "signature already used", "key", name, "cache_full", full)
			refuse(dns.RcodeRefused, 0)
			return nil, nil, false
		}
		if r.Opcode == dns.OpcodeUpdate && e.signatures != nil {
			// Before anything is changed: a change without its signature
			// recorded could be made again.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			fresh, err := e.signatures(ctx, name, t.MAC, time.Unix(now+2*tsigWindow+1, 0))
			if err != nil {
				log(slog.LevelError, "signature not recorded", "key", name, "err", err)
				e.forgetMAC(name, t.MAC)
				refuse(dns.RcodeServerFailure, 0)
				return nil, nil, false
			}
			if !fresh {
				log(slog.LevelWarn, "signature already used", "key", name)
				e.updateDone(name, t.MAC)
				refuse(dns.RcodeRefused, 0)
				return nil, nil, false
			}
		}
		// The signatures used are recorded, but the other server may be of an
		// older version, or have been cut off: an update signed before this one
		// started, or took over as primary, may have been applied already. It is
		// recorded all the same: the other server must refuse it too.
		if r.Opcode == dns.OpcodeUpdate && e.roleCheck != nil {
			e.roleCheck()
		}
		if since := max(e.started.Unix(), e.writable.Load()); r.Opcode == dns.OpcodeUpdate && int64(t.TimeSigned) < since {
			log(slog.LevelWarn, "update signed before this server started or became primary", "key", name)
			e.updateDone(name, t.MAC)
			refuse(dns.RcodeRefused, 0)
			return nil, nil, false
		}
	}
	return &key, func(m *dns.Msg) { m.SetTsig(t.Hdr.Name, t.Algorithm, tsigWindow, time.Now().Unix()) }, true
}

// serveUpdate answers a dynamic update.
func (e *Engine) serveUpdate(w dns.ResponseWriter, r *dns.Msg, client netip.Addr) {
	e.updates.Add(1)
	m := new(dns.Msg)
	m.SetReply(r)
	key, sign, ok := e.checkTSIG(w, r, m, client, true)
	if !ok {
		return
	}
	switch {
	case key == nil:
		// Unsigned: never accepted.
		e.log.Debug("DNS update refused: not signed", "client", client)
		m.Rcode = dns.RcodeRefused
	case e.updater == nil:
		m.Rcode = dns.RcodeRefused
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		m.Rcode = e.updater.Update(ctx, key.Name, r, client)
	}
	sign(m)
	_ = w.WriteMsg(m)
	if key != nil {
		e.updateDone(key.Name, r.IsTsig().MAC)
	}
}
