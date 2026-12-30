package dnsmgr

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/dnssec"
	"github.com/prohand/leazone/internal/dnssrv"
	"github.com/prohand/leazone/internal/dnsupdate"
	"github.com/prohand/leazone/internal/dnsxfr"
	"github.com/prohand/leazone/internal/modules"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// server is a DNS server with its own database, listening on 127.0.0.1.
type server struct {
	*Manager
	t    *testing.T
	db   *store.DB
	box  *secrets.Box
	addr netip.AddrPort
	stop context.CancelFunc
	log  *slog.Logger // of the manager
}

func newServer(t *testing.T) *server {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), t.TempDir(), quiet); err != nil {
		t.Fatal(err)
	}
	st := dnsconf.DefaultSettings()
	st.ExtraListenAddresses = []string{"127.0.0.1"}
	if err := db.PutSetting(context.Background(), dnsconf.SettingsKey, st); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	s := &server{t: t, db: db, box: box, log: quiet}
	s.start()
	return s
}

// start runs a new manager on the database, as after a restart.
func (s *server) start() {
	s.t.Helper()
	port := freePort(s.t)
	s.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	s.Manager = New(dnsconf.New(s.db), dnssrv.New(quiet, port), noIfaces{}, s.log)
	s.DB, s.DNSSEC = s.db, dnssec.NewStore(s.db, s.box)
	s.TSIG = dnsupdate.NewStore(s.db, s.box, s.Store)
	s.reload()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Manager.Run(ctx); close(done) }()
	s.stop = func() { stop(); <-done }
	s.t.Cleanup(s.stop)
}

func (s *server) reload() {
	s.t.Helper()
	if err := s.Reload(context.Background()); err != nil {
		s.t.Fatal(err)
	}
}

func (s *server) zone(name string, tr dnsconf.Transfer) *dnsconf.Zone {
	s.t.Helper()
	ctx := context.Background()
	z, err := s.Store.CreateZone(ctx, dnsconf.ZoneInput{Name: name})
	if err != nil {
		s.t.Fatal(err)
	}
	if z, err = s.Store.SetZoneTransfer(ctx, z.ID, tr); err != nil {
		s.t.Fatal(err)
	}
	for _, r := range []dnsconf.RecordInput{
		{Name: "@", Type: "NS", Data: dnsconf.RecordData{Host: "ns." + name + "."}},
		{Name: "ns", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.1"}},
		{Name: "www", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.10"}},
		{Name: "a.b.c", Type: "TXT", Data: dnsconf.RecordData{Text: "empty non-terminals"}},
		{Name: "*.wild", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.20"}},
		{Name: "alias", Type: "CNAME", Data: dnsconf.RecordData{Target: "www." + name + "."}},
		{Name: "sub", Type: "NS", Data: dnsconf.RecordData{Host: "ns.sub." + name + "."}},
		{Name: "ns.sub", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.30"}},
	} {
		s.record(z, r)
	}
	if z, err = s.Store.Zone(ctx, z.ID); err != nil {
		s.t.Fatal(err)
	}
	s.reload()
	return z
}

// settled waits for the serial raised once at start for a new zone z (its
// content is unknown): the next one comes a minute later at the earliest.
func (s *server) settled(z *dnsconf.Zone) {
	s.t.Helper()
	s.wait("serial raised at start", func() bool { return s.Engine.Published()[0].Serial > z.Serial })
}

func (s *server) record(z *dnsconf.Zone, r dnsconf.RecordInput) {
	s.t.Helper()
	if _, err := s.Store.CreateRecord(context.Background(), z.ID, r); err != nil {
		s.t.Fatal(err)
	}
}

func (s *server) secondary(name string, from *server, key string) *dnsconf.SecondaryZone {
	s.t.Helper()
	z, err := s.Store.CreateSecondaryZone(context.Background(), dnsconf.SecondaryInput{Name: name, Primaries: []string{from.addr.String()}, TSIGKeyID: key})
	if err != nil {
		s.t.Fatal(err)
	}
	s.reload()
	return z
}

func (s *server) ask(name string, qtype uint16) *dns.Msg {
	s.t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.SetEdns0(4096, true)
	r, _, err := (&dns.Client{Net: "tcp"}).Exchange(m, s.addr.String())
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

func (s *server) wait(what string, ok func() bool) {
	s.t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			s.t.Fatalf("not reached: %s", what)
		}
	}
}

func sections(m *dns.Msg) string {
	var out []string
	for i, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype != dns.TypeOPT {
				out = append(out, fmt.Sprint(i, " ", rr))
			}
		}
	}
	slices.Sort(out)
	return fmt.Sprintf("%s aa=%v\n%s", dns.RcodeToString[m.Rcode], m.Authoritative, strings.Join(out, "\n"))
}

var local = dnsconf.Transfer{Networks: []string{"127.0.0.0/8"}}

// A zone copied by another Leazone: same answers, changes announced by
// NOTIFY, DHCP records included, copy kept across a restart, and an end to
// it when the primary stays away.
func TestSecondaryZone(t *testing.T) {
	ctx := context.Background()
	a, b := newServer(t), newServer(t)
	tr := local
	tr.Notify = []string{b.addr.String()}
	z := a.zone("maison.lan", tr)
	a.settled(z)
	sec := b.secondary("maison.lan", a, "")
	b.wait("first copy", func() bool { return b.ask("www.maison.lan.", dns.TypeA).Rcode == dns.RcodeSuccess })
	names := []struct {
		name string
		t    uint16
	}{{"www", dns.TypeA}, {"www", dns.TypeAAAA}, {"no", dns.TypeA}, {"b.c", dns.TypeA}, {"x.wild", dns.TypeA}, {"alias", dns.TypeA},
		{"host.sub", dns.TypeA}, {"a.b.c", dns.TypeTXT}}
	same := func() {
		t.Helper()
		for _, n := range names {
			if x, y := sections(a.ask(n.name+".maison.lan.", n.t)), sections(b.ask(n.name+".maison.lan.", n.t)); x != y {
				t.Fatalf("%s:\n%s\nsecondary:\n%s", n.name, x, y)
			}
		}
	}
	b.wait("same serial", func() bool {
		return sections(a.ask("maison.lan.", dns.TypeSOA)) == sections(b.ask("maison.lan.", dns.TypeSOA))
	})
	same()
	if st := b.SecondaryStatus(sec.ID); st.State != StateOK || st.Primary != a.addr.String() || st.Records != 9 || st.Signed {
		t.Fatalf("status: %+v", st)
	}
	if l, n := b.SecondaryRecords(sec.ID, "wild", 10); n != 1 || l[0].Name != "*.wild" || l[0].Value != "192.0.2.20" {
		t.Fatalf("records: %+v", l)
	}

	// A change: the NOTIFY brings it long before the refresh of the SOA.
	a.record(z, dnsconf.RecordInput{Name: "new", Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.99"}})
	a.reload()
	b.wait("change after NOTIFY", func() bool { return b.ask("new.maison.lan.", dns.TypeA).Rcode == dns.RcodeSuccess })

	// Restart without the primary: the saved copy is served.
	b.stop()
	a.stop()
	b.start()
	if r := b.ask("new.maison.lan.", dns.TypeA); len(r.Answer) != 1 {
		t.Fatalf("after a restart: %v", r)
	}
	b.wait("failed check", func() bool { return b.SecondaryStatus(sec.ID).State == StateLate })

	// Not confirmed for longer than the SOA allows.
	b.stop()
	if err := b.Store.TouchCopy(ctx, sec.ID, time.Now().Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	b.start()
	if r := b.ask("www.maison.lan.", dns.TypeA); r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
		t.Fatalf("expired zone: %v", r)
	}
	if st := b.SecondaryStatus(sec.ID); st.State != StateExpired {
		t.Fatalf("status: %+v", st)
	}

	// Deleted: the copy goes too.
	if err := b.Store.DeleteSecondaryZone(ctx, sec.ID); err != nil {
		t.Fatal(err)
	}
	b.reload()
	var n int
	if err := b.db.QueryRow(`SELECT COUNT(*) FROM secondary_zone_data`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("copy left: %d %v", n, err)
	}
}

// The records of the leases do not raise the serial by themselves.
func TestDHCPChangePublished(t *testing.T) {
	ctx := context.Background()
	a := newServer(t)
	z := a.zone("maison.lan", local)
	serial := func() uint32 { return a.Engine.Published()[0].Serial }
	a.settled(z)
	first := serial()
	if err := a.Store.PutDHCPRecord(ctx, z.ID, "pc", "A", 300, dnsconf.RecordData{IP: "192.0.2.50"}, "lease"); err != nil {
		t.Fatal(err)
	}
	a.reload()
	time.Sleep(300 * time.Millisecond)
	if serial() != first {
		t.Fatal("serial raised again within the minute")
	}
	rrs, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", nil, dnsxfr.DefaultLimits)
	if err != nil || !slices.ContainsFunc(rrs, func(rr dns.RR) bool { return rr.Header().Name == "pc.maison.lan." }) {
		t.Fatalf("DHCP record not copied: %v %v", rrs, err)
	}
}

// A node that may not write the configuration raises nothing.
func TestPublishOnlyOnPrimary(t *testing.T) {
	a := newServer(t)
	a.stop()
	z := a.zone("maison.lan", local)
	a.BeginWrite = func() (func(), error) { return nil, fmt.Errorf("secondary") }
	a.publishZones(context.Background())
	if got, _ := a.Store.Zone(context.Background(), z.ID); got.Serial != a.Engine.Published()[0].Serial || a.published != nil {
		t.Fatal("serial raised by a secondary node")
	}
}

// The changes of a burst are announced together, the last one included: a
// secondary copies the whole zone at each NOTIFY.
func TestNotifyGrouped(t *testing.T) {
	ctx := context.Background()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	told := make(chan struct{}, 100)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(r))
		told <- struct{}{}
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	a := newServer(t)
	a.stop() // publishZones is called here
	tr := local
	tr.Notify = []string{pc.LocalAddr().String()}
	z := a.zone("maison.lan", tr)
	a.publishZones(ctx) // raises the serial
	if next := a.publishZones(ctx); next != 0 {
		t.Fatalf("first change delayed by %v", next)
	}
	<-told
	var next time.Duration
	for i := range 5 {
		a.record(z, dnsconf.RecordInput{Name: fmt.Sprint("n", i), Type: "A", Data: dnsconf.RecordData{IP: "192.0.2.99"}})
		a.reload()
		next = a.publishZones(ctx)
		if next <= 0 || next > announceGap {
			t.Fatalf("change %d: next NOTIFY in %v", i, next)
		}
	}
	// A record of the DHCP, which waits longer for its serial, does not hold
	// back the others.
	if err := a.Store.PutDHCPRecord(ctx, z.ID, "pc", "A", 300, dnsconf.RecordData{IP: "192.0.2.50"}, "lease"); err != nil {
		t.Fatal(err)
	}
	a.reload()
	p := a.published[z.ID]
	p.spoke = p.spoke.Add(-announceGap)
	if next = a.publishZones(ctx); next != 0 || p.told[netip.MustParseAddrPort(tr.Notify[0])] != a.Engine.Published()[0].Serial {
		t.Fatalf("last change not announced: %+v, next in %v", p, next)
	}
	<-told
	a.publishZones(ctx)
	if len(told) != 0 {
		t.Fatalf("%d more NOTIFY", len(told))
	}
}

// A signed zone is copied with its signatures and its denial chain: the
// secondary gives the very same answers, without any key.
func TestSignedZoneCopy(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			a, b := newServer(t), newServer(t)
			z := a.zone("maison.lan", local)
			a.settled(z)
			a.record(z, dnsconf.RecordInput{Name: "imp", Type: "TXT", Data: dnsconf.RecordData{Strings: `"txtvers=1" "" "\255\000"`}})
			mods, err := modules.Get(ctx, a.db)
			if err != nil {
				t.Fatal(err)
			}
			mods.DNSSEC = true
			if err := modules.Put(ctx, a.db, mods); err != nil {
				t.Fatal(err)
			}
			if _, err := a.DNSSEC.Enable(ctx, z.ID, 0, mode); err != nil {
				t.Fatal(err)
			}
			a.reload()
			sec := b.secondary("maison.lan", a, "")
			b.wait("copy", func() bool { return b.SecondaryStatus(sec.ID).State == StateOK })
			b.reload()
			if !b.SecondaryStatus(sec.ID).Signed {
				t.Fatal("not signed")
			}
			for _, n := range []string{"", "www.", "no.", "deep.er.no.", "b.c.", "x.b.c.", "x.wild.", "wild.", "alias.", "host.sub.", "sub.", "imp."} {
				for _, q := range []uint16{dns.TypeA, dns.TypeTXT, dns.TypeAAAA, dns.TypeDS, dns.TypeSOA, dns.TypeDNSKEY, dns.TypeNSEC3PARAM} {
					x, y := a.ask(n+"maison.lan.", q), b.ask(n+"maison.lan.", q)
					if sections(x) != sections(y) {
						t.Fatalf("%s %s:\n%s\nsecondary:\n%s", n, dns.TypeToString[q], sections(x), sections(y))
					}
				}
			}
			m := b.ask("imp.maison.lan.", dns.TypeTXT)
			if len(m.Answer) != 2 || !slices.Equal(m.Answer[0].(*dns.TXT).Txt, []string{"txtvers=1", "", `\255\000`}) {
				t.Fatalf("strings of the TXT: %v", m)
			}
			keys := a.ask("maison.lan.", dns.TypeDNSKEY)
			if !slices.ContainsFunc(keys.Answer, func(rr dns.RR) bool {
				k, ok := rr.(*dns.DNSKEY)
				return ok && m.Answer[1].(*dns.RRSIG).Verify(k, m.Answer[:1]) == nil
			}) {
				t.Fatal("signature of the TXT refused")
			}
		})
	}
}

// Transfers signed with TSIG: the key made on one side is given to the
// other. Nothing is copied without it, nor with another secret, and a key of
// the dynamic updates cannot be used.
func TestTransferTSIG(t *testing.T) {
	ctx := context.Background()
	a, b := newServer(t), newServer(t)
	ka, secret, err := a.TSIG.Create(ctx, dnsupdate.KeyInput{Name: "copie", Usage: dnsupdate.UsageTransfer})
	if err != nil {
		t.Fatal(err)
	}
	a.zone("maison.lan", dnsconf.Transfer{Keys: []string{ka.ID}, Networks: []string{"127.0.0.1"}, Notify: []string{b.addr.String()}})
	upd, updSecret, err := a.TSIG.Create(ctx, dnsupdate.KeyInput{Name: "maj", Zones: []string{func() string { z, _ := a.Store.Zones(ctx); return z[0].ID }()}})
	if err != nil {
		t.Fatal(err)
	}
	a.reload()
	fetch := func(k *dnssrv.TSIGKey) error {
		_, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", k, dnsxfr.DefaultLimits)
		return err
	}
	keys, err := a.TSIG.ServerKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if err := fetch(&keys[i]); (err == nil) != (k.ID == ka.ID) {
			t.Fatalf("key %s: %v", k.Name, err)
		}
	}
	if err := fetch(nil); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("unsigned transfer: %v", err)
	}
	if _, err := a.Store.SetZoneTransfer(ctx, upd.Zones[0], dnsconf.Transfer{Keys: []string{upd.ID}}); err == nil {
		t.Fatal("an update key was accepted for transfers")
	}
	_ = updSecret

	wrong, _, err := b.TSIG.Create(ctx, dnsupdate.KeyInput{Name: "copie", Usage: dnsupdate.UsageTransfer})
	if err != nil {
		t.Fatal(err)
	}
	sec := b.secondary("maison.lan", a, wrong.ID)
	b.wait("wrong secret", func() bool { return strings.Contains(b.SecondaryStatus(sec.ID).Error, "secret") })
	if r := b.ask("www.maison.lan.", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("zone never copied: %v", r)
	}
	if err := b.TSIG.Delete(ctx, wrong.ID); err == nil {
		t.Fatal("key in use deleted")
	}
	// The right secret under another name: the name is part of the key.
	if _, err := b.Store.UpdateSecondaryZone(ctx, sec.ID, dnsconf.SecondaryInput{Primaries: []string{a.addr.String()}}); err != nil {
		t.Fatal(err)
	}
	if err := b.TSIG.Delete(ctx, wrong.ID); err != nil {
		t.Fatal(err)
	}
	right, _, err := b.TSIG.Create(ctx, dnsupdate.KeyInput{Name: "copie", Usage: dnsupdate.UsageTransfer, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Store.UpdateSecondaryZone(ctx, sec.ID, dnsconf.SecondaryInput{Primaries: []string{a.addr.String()}, TSIGKeyID: right.ID}); err != nil {
		t.Fatal(err)
	}
	b.reload()
	b.wait("signed copy", func() bool { return b.SecondaryStatus(sec.ID).State == StateOK })
	if err := b.RefreshSecondary(ctx, sec.ID); err != nil || b.SecondaryStatus(sec.ID).State != StateOK {
		t.Fatalf("refresh: %v %+v", err, b.SecondaryStatus(sec.ID))
	}
}

// Without a rule nobody copies a zone; a NOTIFY only counts from a primary.
func TestTransferRefusedByDefault(t *testing.T) {
	ctx := context.Background()
	a := newServer(t)
	z := a.zone("maison.lan", dnsconf.Transfer{})
	a.stop() // the listeners go with it: only the store is used
	a.start()
	try := func() error {
		_, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", nil, dnsxfr.DefaultLimits)
		return err
	}
	if err := try(); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("default: %v", err)
	}
	if _, err := a.Store.SetZoneTransfer(ctx, z.ID, dnsconf.Transfer{Networks: []string{"192.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	a.reload()
	if err := try(); err == nil {
		t.Fatal("copied from another network")
	}
	if _, err := a.Store.SetZoneTransfer(ctx, z.ID, dnsconf.Transfer{Networks: []string{"0.0.0.0/0"}}); err == nil {
		t.Fatal("every address accepted without a key")
	}
	if _, err := a.Store.SetZoneTransfer(ctx, z.ID, local); err != nil {
		t.Fatal(err)
	}
	a.reload()
	if err := try(); err != nil {
		t.Fatal(err)
	}
	udp := func(qtype uint16) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("maison.lan.", qtype)
		r, _, err := new(dns.Client).Exchange(m, a.addr.String())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := udp(dns.TypeAXFR); r.Rcode != dns.RcodeRefused {
		t.Fatalf("AXFR over UDP: %v", r)
	}
	if r := udp(dns.TypeIXFR); r.Rcode != 0 || len(r.Answer) != 1 {
		t.Fatalf("IXFR over UDP: %v", r)
	}

	if err := dnsxfr.Notify(ctx, a.addr, "maison.lan.", nil); err == nil || !strings.Contains(err.Error(), "NOTAUTH") {
		t.Fatalf("NOTIFY for a local zone: %v", err)
	}
	if _, err := a.Store.CreateSecondaryZone(ctx, dnsconf.SecondaryInput{Name: "autre.lan", Primaries: []string{"192.0.2.9"}}); err != nil {
		t.Fatal(err)
	}
	a.reload()
	if err := dnsxfr.Notify(ctx, a.addr, "autre.lan.", nil); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("NOTIFY from another address: %v", err)
	}
}

// A zone created without a NS record is copied with one, or the other servers
// refuse it. The first serial raised after the start makes them notice.
func TestDefaultNSCopied(t *testing.T) {
	ctx := context.Background()
	a := newServer(t)
	z, err := a.Store.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if z, err = a.Store.SetZoneTransfer(ctx, z.ID, local); err != nil {
		t.Fatal(err)
	}
	a.reload()
	a.settled(z)
	rrs, err := dnsxfr.Fetch(ctx, a.addr, "maison.lan.", nil, dnsxfr.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rrs, func(rr dns.RR) bool {
		ns, ok := rr.(*dns.NS)
		return ok && ns.Hdr.Name == "maison.lan." && ns.Ns == z.SOA.PrimaryNS
	}) {
		t.Fatalf("zone copied without NS: %v", rrs)
	}
}
