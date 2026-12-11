package dnssrv

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Dynamic updates (RFC 2136). The server only checks the TSIG signature
// (RFC 8945): the time window, the replay of a signature, the key. What a
// key may change is decided by the Updater, which applies the change.

// TSIGKey is a key accepted for dynamic updates.
type TSIGKey struct {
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

// tsigState holds the keys and the signatures already used.
type tsigState struct {
	mu   sync.Mutex
	keys map[string]TSIGKey
	seen map[string]map[string]int64 // key name -> MAC -> unix time it can be forgotten
}

// SetTSIGKeys replaces the keys accepted for dynamic updates.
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

func (p tsigProvider) mac(msg []byte, t *dns.TSIG) ([]byte, error) {
	p.e.tsig.mu.Lock()
	k, ok := p.e.tsig.keys[strings.ToLower(t.Hdr.Name)]
	p.e.tsig.mu.Unlock()
	if !ok {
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

func (p tsigProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) { return p.mac(msg, t) }

func (p tsigProvider) Verify(msg []byte, t *dns.TSIG) error {
	want, err := p.mac(msg, t)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(t.MAC)
	if err != nil || !hmac.Equal(want, got) {
		return dns.ErrSig // a truncated MAC is refused too
	}
	return nil
}

// replayed records a signature and reports whether it was already used.
func (e *Engine) replayed(key, mac string, now int64) (seen, full bool) {
	e.tsig.mu.Lock()
	defer e.tsig.mu.Unlock()
	if e.tsig.seen == nil {
		e.tsig.seen = map[string]map[string]int64{}
	}
	if _, ok := e.tsig.keys[key]; !ok {
		return false, true // not a key of ours (the signature check refuses it first)
	}
	macs := e.tsig.seen[key]
	if macs == nil {
		macs = map[string]int64{}
		e.tsig.seen[key] = macs
	}
	if until, ok := macs[mac]; ok && until > now {
		return true, false
	}
	if len(macs) >= maxSeenMACs {
		for k, until := range macs {
			if until <= now {
				delete(macs, k)
			}
		}
		if len(macs) >= maxSeenMACs {
			return false, true
		}
	}
	// Valid until TimeSigned + window, at most 2 windows from now.
	macs[mac] = now + 2*tsigWindow + 1
	return false, false
}

// serveUpdate answers a dynamic update. The listener has already checked
// the TSIG signature (w.TsigStatus).
func (e *Engine) serveUpdate(w dns.ResponseWriter, r *dns.Msg, client netip.Addr) {
	e.updates.Add(1)
	m := new(dns.Msg)
	m.SetReply(r)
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
	if tsigs > 1 || (tsigs == 1 && r.Extra[len(r.Extra)-1].Header().Rrtype != dns.TypeTSIG) {
		e.log.Info("DNS update refused: malformed TSIG section", "client", client, "tsig_records", tsigs)
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	t := r.IsTsig()
	if t == nil {
		// Unsigned: never accepted.
		e.log.Debug("DNS update refused: not signed", "client", client)
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	now := time.Now().Unix()
	reply := func(rcode int, tsigErr uint16) {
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
	key := strings.ToLower(t.Hdr.Name)
	switch err := w.TsigStatus(); err {
	case nil:
	case dns.ErrSecret, dns.ErrKeyAlg:
		e.log.Info("DNS update refused: unknown TSIG key", "client", client, "key", key)
		reply(dns.RcodeNotAuth, dns.RcodeBadKey)
		return
	case dns.ErrTime:
		e.log.Info("DNS update refused: TSIG time out of window", "client", client, "key", key)
		reply(dns.RcodeNotAuth, dns.RcodeBadTime)
		return
	default:
		e.log.Info("DNS update refused: bad TSIG signature", "client", client, "key", key, "err", err)
		reply(dns.RcodeNotAuth, dns.RcodeBadSig)
		return
	}
	diff := now - int64(t.TimeSigned)
	if diff < -tsigWindow || diff > tsigWindow {
		e.log.Info("DNS update refused: TSIG time out of window", "client", client, "key", key)
		reply(dns.RcodeNotAuth, dns.RcodeBadTime)
		return
	}
	seen, full := e.replayed(key, t.MAC, now)
	if seen || full {
		e.log.Warn("DNS update refused: signature already used", "client", client, "key", key, "cache_full", full)
		reply(dns.RcodeRefused, 0)
		return
	}
	if e.updater == nil {
		reply(dns.RcodeRefused, 0)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reply(e.updater.Update(ctx, key, r, client), 0)
}
