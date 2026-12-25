package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type env struct {
	t       *testing.T
	dns     *dnsconf.Store
	keys    *Store
	engine  *dnssrv.Engine
	h       *Handler
	addr    string
	srv     *dns.Server
	zone    *dnsconf.Zone
	other   *dnsconf.Zone
	full    string // secret of the key "full" (every name of maison.lan)
	acme    string // secret of the key "acme" (TXT _acme-challenge only)
	mu      sync.Mutex
	entries []audit.Entry
}

// newEnv starts a DNS server with the update handler. setup changes the
// handler before the server starts: the server goroutine reads its fields.
func newEnv(t *testing.T, setup ...func(*Handler)) *env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, t.TempDir(), quiet); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	e := &env{t: t, dns: dnsconf.New(db)}
	e.keys = NewStore(db, box, e.dns)
	if e.zone, err = e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.lan"}); err != nil {
		t.Fatal(err)
	}
	e.other, _ = e.dns.CreateZone(ctx, dnsconf.ZoneInput{Name: "other.lan"})
	if _, err := e.dns.CreateRecord(ctx, e.zone.ID, dnsconf.RecordInput{Name: "www", Type: "A", Data: dnsconf.RecordData{IP: "192.168.1.10"}}); err != nil {
		t.Fatal(err)
	}
	// A record of a DHCP lease: never changed by an update.
	if err := e.dns.PutDHCPRecord(ctx, e.zone.ID, "pc", "A", 300, dnsconf.RecordData{IP: "192.168.1.50"}, "lease1"); err != nil {
		t.Fatal(err)
	}
	if _, e.full, err = e.keys.Create(ctx, KeyInput{Name: "full", Zones: []string{e.zone.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, e.acme, err = e.keys.Create(ctx, KeyInput{Name: "acme.maison.lan.", Algorithm: "hmac-sha512", Zones: []string{e.zone.ID},
		Names: []string{"_acme-challenge", "_acme-challenge.*"}, Types: []string{"TXT"}}); err != nil {
		t.Fatal(err)
	}
	e.h = &Handler{DNS: e.dns, Keys: e.keys, Log: quiet, Reload: e.reload,
		Audit: func(_ context.Context, en audit.Entry, _ string) {
			e.mu.Lock()
			e.entries = append(e.entries, en)
			e.mu.Unlock()
		}}
	for _, f := range setup {
		f(e.h)
	}
	e.start()
	return e
}

// start starts a DNS server on the database, like a restart of Leazone does.
func (e *env) start() {
	t := e.t
	t.Helper()
	if e.srv != nil {
		if err := e.srv.Shutdown(); err != nil { // waits for the answers in progress
			t.Fatal(err)
		}
	}
	e.engine = dnssrv.New(quiet, 0)
	e.engine.SetUpdater(e.h)
	e.engine.SetSignatures(e.keys.UseSignature)
	if err := e.reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: e.engine, TsigProvider: e.engine.TsigProvider(), MsgAcceptFunc: dnssrv.AcceptMsg}
	e.srv = srv
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	e.addr = pc.LocalAddr().String()
}

func (e *env) reload(ctx context.Context) error {
	zones, err := e.dns.Zones(ctx)
	if err != nil {
		return err
	}
	recs, err := e.dns.AllRecords(ctx)
	if err != nil {
		return err
	}
	keys, err := e.keys.ServerKeys(ctx)
	if err != nil {
		return err
	}
	e.engine.SetTSIGKeys(keys)
	e.engine.Load(zones, recs, nil, dnsconf.DefaultSettings())
	return nil
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func update(zone string) *dns.Msg {
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(zone))
	return m
}

// send signs m with key (alg, secret; key "" = unsigned) and returns the
// answer. The signature of the answer is checked when the update was
// accepted.
func (e *env) send(m *dns.Msg, key, alg, secret string) *dns.Msg {
	e.t.Helper()
	c := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	if key != "" {
		c.TsigSecret = map[string]string{dns.Fqdn(key): secret}
		m.SetTsig(dns.Fqdn(key), alg, 300, time.Now().Unix())
	}
	r, _, err := c.Exchange(m, e.addr)
	if r == nil {
		e.t.Fatalf("exchange: %v", err)
	}
	if err != nil && r.Rcode == dns.RcodeSuccess {
		e.t.Fatalf("answer signature: %v", err)
	}
	return r
}

func (e *env) full256(m *dns.Msg) *dns.Msg { return e.send(m, "full", dns.HmacSHA256, e.full) }

func (e *env) records(name, typ string) []*dnsconf.Record {
	e.t.Helper()
	recs, err := e.dns.Records(context.Background(), e.zone.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []*dnsconf.Record
	for _, r := range recs {
		if r.Name == name && r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

func (e *env) query(name string, qtype uint16) *dns.Msg {
	e.t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	r, _, err := (&dns.Client{Net: "udp"}).Exchange(q, e.addr)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func wantRcode(t *testing.T, r *dns.Msg, rcode int, what string) {
	t.Helper()
	if r.Rcode != rcode {
		t.Fatalf("%s: rcode %s, want %s", what, dns.RcodeToString[r.Rcode], dns.RcodeToString[rcode])
	}
}

func tsigError(r *dns.Msg) uint16 {
	if t := r.IsTsig(); t != nil {
		return t.Error
	}
	return 0
}

func TestUpdateSigned(t *testing.T) {
	e := newEnv(t)
	serial := e.zone.Serial

	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, "host.maison.lan. 300 IN A 192.168.1.20"), rr(t, "host.maison.lan. 300 IN AAAA fd00::20")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "insert")
	if len(e.records("host", "A")) != 1 || len(e.records("host", "AAAA")) != 1 {
		t.Fatal("records not added")
	}
	z, _ := e.dns.Zone(context.Background(), e.zone.ID)
	if z.Serial <= serial {
		t.Fatalf("serial not bumped: %d -> %d", serial, z.Serial)
	}
	if a := e.query("host.maison.lan", dns.TypeA); len(a.Answer) != 1 {
		t.Fatalf("not served after the update: %v", a)
	}
	e.mu.Lock()
	last := e.entries[len(e.entries)-1]
	e.mu.Unlock()
	if last.Action != "dns.update" || last.Result != audit.Success || last.Actor != "tsig:full" || last.IP != "127.0.0.1" {
		t.Fatalf("audit: %+v", last)
	}

	// The same add again changes nothing; a new TTL is applied.
	m = update("maison.lan")
	m.Insert([]dns.RR{rr(t, "host.maison.lan. 60 IN A 192.168.1.20")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "same record")
	if r := e.records("host", "A"); len(r) != 1 || r[0].TTL == nil || *r[0].TTL != 60 {
		t.Fatalf("TTL: %+v", r)
	}

	// Delete one record, then an RRset, then a name.
	m = update("maison.lan")
	m.Remove([]dns.RR{rr(t, "host.maison.lan. 0 IN AAAA fd00::20")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "remove rr")
	if len(e.records("host", "AAAA")) != 0 || len(e.records("host", "A")) != 1 {
		t.Fatal("remove rr")
	}
	m = update("maison.lan")
	m.RemoveName([]dns.RR{rr(t, "host.maison.lan. 0 IN A 0.0.0.0")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "remove name")
	if len(e.records("host", "A")) != 0 {
		t.Fatal("remove name")
	}

	// New record types work through updates too.
	m = update("maison.lan")
	m.Insert([]dns.RR{rr(t, `maison.lan. 300 IN CAA 0 issue "letsencrypt.org"`), rr(t, `www.maison.lan. 300 IN HTTPS 1 . alpn="h2,h3"`)})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "CAA/HTTPS")
	if len(e.records("@", "CAA")) != 1 || len(e.records("www", "HTTPS")) != 1 {
		t.Fatal("CAA/HTTPS not added")
	}
}

func TestUpdateRefusedWithoutValidTSIG(t *testing.T) {
	e := newEnv(t)
	add := func() *dns.Msg {
		m := update("maison.lan")
		m.Insert([]dns.RR{rr(t, "evil.maison.lan. 300 IN A 10.0.0.1")})
		return m
	}
	wantRcode(t, e.send(add(), "", "", ""), dns.RcodeRefused, "unsigned")

	r := e.send(add(), "nokey", dns.HmacSHA256, e.full)
	wantRcode(t, r, dns.RcodeNotAuth, "unknown key")
	if tsigError(r) != dns.RcodeBadKey {
		t.Fatalf("unknown key: TSIG error %d", tsigError(r))
	}
	r = e.send(add(), "full", dns.HmacSHA256, e.acme) // wrong secret
	wantRcode(t, r, dns.RcodeNotAuth, "wrong secret")
	if tsigError(r) != dns.RcodeBadSig {
		t.Fatalf("wrong secret: TSIG error %d", tsigError(r))
	}
	r = e.send(add(), "full", dns.HmacSHA512, e.full) // not the key's algorithm
	wantRcode(t, r, dns.RcodeNotAuth, "other algorithm")

	// Signed long ago with a large fudge: the server keeps its own window.
	m := add()
	c := &dns.Client{Net: "udp", TsigSecret: map[string]string{"full.": e.full}}
	m.SetTsig("full.", dns.HmacSHA256, 3000, time.Now().Unix()-1000)
	r, _, _ = c.Exchange(m, e.addr)
	if r == nil || r.Rcode != dns.RcodeNotAuth || tsigError(r) != dns.RcodeBadTime {
		t.Fatalf("old signature: %v", r)
	}

	if len(e.records("evil", "A")) != 0 {
		t.Fatal("record added without a valid signature")
	}
}

func TestUpdateReplay(t *testing.T) {
	e := newEnv(t)
	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, "once.maison.lan. 300 IN A 192.168.1.30")})
	m.SetTsig("full.", dns.HmacSHA256, 300, time.Now().Unix())
	wire, _, err := dns.TsigGenerate(m, e.full, "", false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange := func() *dns.Msg {
		if _, err := conn.Write(wire); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		var r dns.Msg
		if err := r.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	wantRcode(t, exchange(), dns.RcodeSuccess, "first")
	// Delete it, then replay the captured message: refused.
	del := update("maison.lan")
	del.RemoveRRset([]dns.RR{rr(t, "once.maison.lan. 0 IN A 0.0.0.0")})
	wantRcode(t, e.full256(del), dns.RcodeSuccess, "delete")
	wantRcode(t, exchange(), dns.RcodeRefused, "replay")
	if len(e.records("once", "A")) != 0 {
		t.Fatal("replayed update applied")
	}
}

// The signatures used are known after a restart, for a client whose clock runs
// ahead too, and forgotten once they are too old.
func TestUpdateReplayAfterRestart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	exchange := func(wire []byte) *dns.Msg {
		t.Helper()
		conn, err := net.Dial("udp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write(wire); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		r := new(dns.Msg)
		if err := r.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return r
	}
	var sent [][]byte
	for i := range 20 { // several in the same second
		m := update("maison.lan")
		m.Insert([]dns.RR{rr(t, fmt.Sprintf("once%d.maison.lan. 300 IN A 192.168.1.30", i))})
		m.SetTsig("full.", dns.HmacSHA256, 300, time.Now().Add(2*time.Minute).Unix())
		wire, _, err := dns.TsigGenerate(m, e.full, "", false)
		if err != nil {
			t.Fatal(err)
		}
		wantRcode(t, exchange(wire), dns.RcodeSuccess, "first")
		sent = append(sent, wire)
	}
	del := update("maison.lan")
	del.RemoveRRset([]dns.RR{rr(t, "once3.maison.lan. 0 IN A 0.0.0.0")})
	wantRcode(t, e.full256(del), dns.RcodeSuccess, "delete")
	e.start()
	wantRcode(t, exchange(sent[3]), dns.RcodeRefused, "replay after a restart")
	if len(e.records("once3", "A")) != 0 {
		t.Fatal("replayed update applied")
	}
	add := update("maison.lan")
	add.Insert([]dns.RR{rr(t, "once3.maison.lan. 300 IN A 192.168.1.31")})
	wantRcode(t, e.full256(add), dns.RcodeSuccess, "new update")

	count := func() (n int) {
		if err := e.keys.db.QueryRow(`SELECT COUNT(*) FROM tsig_used`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := e.keys.PurgeSignatures(ctx); err != nil || count() != len(sent)+2 {
		t.Fatalf("%d signatures kept: %v", count(), err)
	}
	e.keys.Now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if err := e.keys.PurgeSignatures(ctx); err != nil || count() != 0 {
		t.Fatalf("%d signatures left: %v", count(), err)
	}
}

func TestUpdateKeyLimits(t *testing.T) {
	e := newEnv(t)
	acme := func(m *dns.Msg) *dns.Msg { return e.send(m, "acme.maison.lan", dns.HmacSHA512, e.acme) }

	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, `_acme-challenge.maison.lan. 60 IN TXT "token1"`), rr(t, `_acme-challenge.www.maison.lan. 60 IN TXT "token2"`)})
	wantRcode(t, acme(m), dns.RcodeSuccess, "allowed names")
	if len(e.records("_acme-challenge", "TXT")) != 1 || len(e.records("_acme-challenge.www", "TXT")) != 1 {
		t.Fatal("TXT not added")
	}
	for _, s := range []string{`www.maison.lan. 60 IN TXT "x"`, `_acme-challenge.maison.lan. 60 IN A 10.0.0.1`} {
		m = update("maison.lan")
		m.Insert([]dns.RR{rr(t, s)})
		wantRcode(t, acme(m), dns.RcodeRefused, s)
	}
	// Deleting a whole name would remove types the key may not touch.
	m = update("maison.lan")
	m.RemoveName([]dns.RR{rr(t, "www.maison.lan. 0 IN A 0.0.0.0")})
	wantRcode(t, acme(m), dns.RcodeRefused, "remove name")
	if len(e.records("www", "A")) != 1 {
		t.Fatal("www removed")
	}

	// A zone the key is not allowed on, a zone Leazone does not have.
	m = update("other.lan")
	m.Insert([]dns.RR{rr(t, "x.other.lan. 60 IN A 10.0.0.1")})
	wantRcode(t, e.full256(m), dns.RcodeRefused, "other zone")
	m = update("unknown.lan")
	m.Insert([]dns.RR{rr(t, "x.unknown.lan. 60 IN A 10.0.0.1")})
	wantRcode(t, e.full256(m), dns.RcodeNotAuth, "unknown zone")
	// A name outside the zone of the update.
	m = update("maison.lan")
	m.Insert([]dns.RR{rr(t, "x.other.lan. 60 IN A 10.0.0.1")})
	wantRcode(t, e.full256(m), dns.RcodeNotZone, "name outside the zone")
}

func TestUpdatePrerequisites(t *testing.T) {
	e := newEnv(t)
	add := rr(t, "new.maison.lan. 300 IN A 192.168.1.40")
	cases := []struct {
		name  string
		pre   func(m *dns.Msg)
		rcode int
	}{
		{"name not used, but used", func(m *dns.Msg) { m.NameNotUsed([]dns.RR{rr(t, "www.maison.lan. 0 IN A 0.0.0.0")}) }, dns.RcodeYXDomain},
		{"name used, but not", func(m *dns.Msg) { m.NameUsed([]dns.RR{rr(t, "nope.maison.lan. 0 IN A 0.0.0.0")}) }, dns.RcodeNameError},
		{"rrset used, but not", func(m *dns.Msg) { m.RRsetUsed([]dns.RR{rr(t, "www.maison.lan. 0 IN MX 0 .")}) }, dns.RcodeNXRrset},
		{"rrset not used, but used", func(m *dns.Msg) { m.RRsetNotUsed([]dns.RR{rr(t, "www.maison.lan. 0 IN A 0.0.0.0")}) }, dns.RcodeYXRrset},
		{"value differs", func(m *dns.Msg) { m.Used([]dns.RR{rr(t, "www.maison.lan. 0 IN A 192.168.1.99")}) }, dns.RcodeNXRrset},
		{"outside the zone", func(m *dns.Msg) { m.NameUsed([]dns.RR{rr(t, "www.other.lan. 0 IN A 0.0.0.0")}) }, dns.RcodeNotZone},
	}
	for _, c := range cases {
		m := update("maison.lan")
		c.pre(m)
		m.Insert([]dns.RR{add})
		wantRcode(t, e.full256(m), c.rcode, c.name)
		if len(e.records("new", "A")) != 0 {
			t.Fatalf("%s: update applied although the prerequisite failed", c.name)
		}
	}
	// Prerequisites that hold: the update is applied. The DHCP record counts
	// for the prerequisites.
	m := update("maison.lan")
	m.Used([]dns.RR{rr(t, "www.maison.lan. 0 IN A 192.168.1.10")})
	m.NameUsed([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0"), rr(t, "maison.lan. 0 IN A 0.0.0.0")})
	m.NameNotUsed([]dns.RR{rr(t, "new.maison.lan. 0 IN A 0.0.0.0")})
	m.Insert([]dns.RR{add})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "prerequisites hold")
	if len(e.records("new", "A")) != 1 {
		t.Fatal("not applied")
	}
}

func TestUpdateNeverTouchesDHCP(t *testing.T) {
	e := newEnv(t)
	for _, f := range []func(m *dns.Msg){
		func(m *dns.Msg) { m.RemoveName([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")}) },
		func(m *dns.Msg) { m.RemoveRRset([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 0.0.0.0")}) },
		func(m *dns.Msg) { m.Remove([]dns.RR{rr(t, "pc.maison.lan. 0 IN A 192.168.1.50")}) },
	} {
		// With an add in the same message: all or nothing.
		m := update("maison.lan")
		m.Insert([]dns.RR{rr(t, "side.maison.lan. 300 IN A 192.168.1.41")})
		f(m)
		wantRcode(t, e.full256(m), dns.RcodeRefused, "DHCP record")
		if len(e.records("pc", "A")) != 1 || len(e.records("side", "A")) != 0 {
			t.Fatal("DHCP record changed or partial update applied")
		}
	}
}

func TestUpdateSecondaryRefuses(t *testing.T) {
	// The DNS server runs BeginWrite in its own goroutine: the test changes
	// the gate's behaviour and reads its counter under a lock.
	var mu sync.Mutex
	primary, held := false, 0
	e := newEnv(t, func(h *Handler) {
		h.BeginWrite = func() (func(), error) {
			mu.Lock()
			defer mu.Unlock()
			if !primary {
				return nil, errors.New("nœud secondaire")
			}
			held++
			return func() { mu.Lock(); held--; mu.Unlock() }, nil
		}
	})
	m := update("maison.lan")
	m.Insert([]dns.RR{rr(t, "host.maison.lan. 300 IN A 192.168.1.20")})
	wantRcode(t, e.full256(m), dns.RcodeRefused, "secondary")
	if len(e.records("host", "A")) != 0 {
		t.Fatal("secondary applied an update")
	}
	// The primary gate is held during the change and released after.
	mu.Lock()
	primary = true
	mu.Unlock()
	m = update("maison.lan")
	m.Insert([]dns.RR{rr(t, "host.maison.lan. 300 IN A 192.168.1.20")})
	wantRcode(t, e.full256(m), dns.RcodeSuccess, "primary")
	mu.Lock()
	defer mu.Unlock()
	if held != 0 {
		t.Fatal("write gate not released")
	}
}

func TestPatterns(t *testing.T) {
	k := &Key{Names: []string{"_acme-challenge", "_acme-challenge.*", "*.k8s", "@"}, Types: []string{"TXT", "A"}}
	for _, c := range []struct {
		name, typ string
		ok        bool
	}{
		{"_acme-challenge", "TXT", true}, {"_acme-challenge.www", "TXT", true}, {"app.k8s", "A", true},
		{"a.b.k8s", "A", true}, {"@", "TXT", true}, {"k8s", "A", false}, {"www", "TXT", false},
		{"_acme-challenge", "CNAME", false}, {"x_acme-challenge", "TXT", false},
	} {
		if got := k.Allows(c.name, c.typ); got != c.ok {
			t.Errorf("Allows(%q, %s) = %v", c.name, c.typ, got)
		}
	}
	if !(&Key{}).Allows("anything", "MX") {
		t.Error("a key without limits refuses")
	}
}

func TestKeyStore(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for _, in := range []KeyInput{
		{Name: "", Zones: []string{e.zone.ID}},
		{Name: "bad name", Zones: []string{e.zone.ID}},
		{Name: "k", Algorithm: "hmac-md5", Zones: []string{e.zone.ID}},
		{Name: "k", Zones: nil},
		{Name: "k", Zones: []string{"nope"}},
		{Name: "k", Zones: []string{e.zone.ID}, Types: []string{"SOA"}},
		{Name: "k", Zones: []string{e.zone.ID}, Names: []string{"a b"}},
	} {
		if _, _, err := e.keys.Create(ctx, in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
	if _, _, err := e.keys.Create(ctx, KeyInput{Name: "FULL.", Zones: []string{e.zone.ID}}); err == nil {
		t.Error("duplicate name accepted")
	}
	list, _ := e.keys.List(ctx)
	if len(list) != 2 || list[0].Name != "acme.maison.lan" || list[0].Algorithm != AlgSHA512 {
		t.Fatalf("list: %+v", list)
	}
	k, err := e.keys.Update(ctx, list[1].ID, KeyInput{Zones: []string{e.zone.ID, e.other.ID, e.zone.ID}, Types: []string{"txt"}})
	if err != nil || len(k.Zones) != 2 || k.Types[0] != "TXT" || k.Name != "full" {
		t.Fatalf("update: %+v %v", k, err)
	}
	sk, _ := e.keys.ServerKeys(ctx)
	if len(sk) != 2 || len(sk[0].Secret) == 0 {
		t.Fatalf("server keys: %+v", sk)
	}
	if err := e.keys.Delete(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.ByName(ctx, "full"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("not deleted")
	}
}

// A key keeps the id of a zone deleted since (an undo brings the zone back):
// its other settings can still be changed, without any new right.
func TestKeyOfDeletedZoneCanChange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	k, _, err := e.keys.Create(ctx, KeyInput{Name: "two", Zones: []string{e.zone.ID, e.other.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.keys.dns.DeleteZone(ctx, e.other.ID); err != nil {
		t.Fatal(err)
	}
	if k, err = e.keys.Update(ctx, k.ID, KeyInput{Zones: k.Zones, Types: []string{"TXT"}}); err != nil || len(k.Zones) != 2 || len(k.Types) != 1 {
		t.Fatalf("change refused: %+v %v", k, err)
	}
	// Another unknown zone, or this one on another key, is still refused.
	var v dnsconf.Validation
	if _, err := e.keys.Update(ctx, k.ID, KeyInput{Zones: []string{e.zone.ID, "nope"}}); !errors.As(err, &v) || v["zones"] == "" {
		t.Fatalf("unknown zone: %v", err)
	}
	if _, _, err := e.keys.Create(ctx, KeyInput{Name: "new", Zones: []string{e.other.ID}}); !errors.As(err, &v) {
		t.Fatalf("deleted zone on a new key: %v", err)
	}
	// Left with the deleted zone only, it opens no other one; it is never
	// left without a zone, and a zone removed does not come back.
	if k, err = e.keys.Update(ctx, k.ID, KeyInput{Zones: []string{e.other.ID}}); err != nil || len(k.Zones) != 1 || k.Zones[0] != e.other.ID {
		t.Fatalf("deleted zone only: %+v %v", k, err)
	}
	if _, err := e.keys.Update(ctx, k.ID, KeyInput{}); !errors.As(err, &v) {
		t.Fatalf("no zone: %v", err)
	}
	if _, err = e.keys.Update(ctx, k.ID, KeyInput{Zones: []string{e.zone.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.Update(ctx, k.ID, KeyInput{Zones: []string{e.zone.ID, e.other.ID}}); !errors.As(err, &v) {
		t.Fatalf("removed zone taken back: %v", err)
	}
}
