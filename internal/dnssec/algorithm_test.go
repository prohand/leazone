package dnssec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
	"github.com/prohand/leazone/internal/secrets"
	"github.com/prohand/leazone/internal/store"
)

// testZone is a zone signed with alg whose DS is in place, and its clock.
func testZone(t *testing.T, alg uint8, ttl time.Duration) (s *Store, id string, now *time.Time) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx, dir, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	conf := dnsconf.New(db)
	z, err := conf.CreateZone(ctx, dnsconf.ZoneInput{Name: "maison.example"})
	if err != nil {
		t.Fatal(err)
	}
	sec := uint32(ttl / time.Second)
	if _, err := conf.CreateRecord(ctx, z.ID, dnsconf.RecordInput{Name: "www", Type: "A", TTL: &sec, Data: dnsconf.RecordData{IP: "192.0.2.10"}}); err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.NewBox(secrets.NewDEK())
	s = NewStore(db, box)
	at := time.Now().Truncate(time.Second)
	s.Now = func() time.Time { return at }
	if _, err := s.Enable(ctx, z.ID, alg, ""); err != nil {
		t.Fatal(err)
	}
	return s, z.ID, &at
}

func must(t *testing.T) func(*ZoneInfo, error) *ZoneInfo {
	return func(z *ZoneInfo, err error) *ZoneInfo {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
}

// served is what the zone gives at some time.
type served struct {
	at      time.Time
	dnskey  map[uint16]*Key // the DNSKEY set
	signers []*Key          // of the records
}

func serve(t *testing.T, s *Store, id string) served {
	t.Helper()
	all, err := s.SigningKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := served{at: s.Now(), dnskey: map[uint16]*Key{}}
	for _, k := range all[id] {
		if k.Published() {
			v.dnskey[k.KeyTag] = k
		}
		if k.SignsZone() {
			v.signers = append(v.signers, k)
		}
	}
	return v
}

// strict is the check of the most demanding resolvers: the DNSKEY set has a key
// for the DS, and the records have a valid signature for every algorithm of the
// DNSKEY set and of the DS.
func strict(ds *Key, keys, records served) error {
	if k := keys.dnskey[ds.KeyTag]; k == nil || k.Role != KSK {
		return fmt.Errorf("the DS (algorithm %d) has no key", ds.Algorithm)
	}
	want := map[uint8]bool{ds.Algorithm: true}
	for _, k := range keys.dnskey {
		want[k.Algorithm] = true
	}
	for _, k := range records.signers {
		if p := keys.dnskey[k.KeyTag]; p != nil {
			delete(want, k.Algorithm)
		}
	}
	for alg := range want {
		return fmt.Errorf("no valid signature for the algorithm %d", alg)
	}
	// The set itself is signed by every KSK in it.
	signed := map[uint8]bool{}
	for _, k := range keys.dnskey {
		signed[k.Algorithm] = signed[k.Algorithm] || k.Role == KSK
	}
	for alg, ok := range signed {
		if !ok {
			return fmt.Errorf("DNSKEY set not signed with the algorithm %d", alg)
		}
	}
	return nil
}

// During the whole change, a resolver can validate with anything that it may
// still have in its cache: the DS, the DNSKEY set and the records, each fetched
// at another time.
func TestAlgorithmChangeWithoutInterruption(t *testing.T) {
	t.Run("DS published at once", func(t *testing.T) { t.Parallel(); algorithmChange(t, false) })
	t.Run("DS published later", func(t *testing.T) { t.Parallel(); algorithmChange(t, true) })
}

func algorithmChange(t *testing.T, slow bool) {
	ctx := context.Background()
	const recordTTL, dsTTL = 6 * time.Hour, 24 * time.Hour
	s, id, now := testZone(t, dns.ECDSAP256SHA256, recordTTL)
	must(t)(s.DSPublished(ctx, id))

	type dsAt struct {
		key  *Key
		last time.Time // when the parent still had it
	}
	kskOf := func(alg uint8) *Key {
		for _, k := range must(t)(s.Zone(ctx, id)).Keys {
			if k.Role == KSK && k.Algorithm == alg {
				return k
			}
		}
		t.Fatalf("no KSK of algorithm %d", alg)
		return nil
	}
	dss := []*dsAt{{key: kskOf(dns.ECDSAP256SHA256)}}
	var past []served
	steps := map[string]int{}
	order := []string{}
	tick := func() {
		if _, err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		v := serve(t, s, id)
		past = append(past, v)
		dss[len(dss)-1].last = *now
		for _, ds := range dss {
			if now.Sub(ds.last) > dsTTL {
				continue
			}
			for _, keys := range past {
				if now.Sub(keys.at) > DNSKEYTTL*time.Second {
					continue
				}
				for _, rec := range past {
					if now.Sub(rec.at) > recordTTL {
						continue
					}
					if err := strict(ds.key, keys, rec); err != nil {
						c := must(t)(s.Zone(ctx, id)).Change
						t.Fatalf("step %+v: DS %d, DNSKEY %s old, records %s old: %v", c, ds.key.Algorithm, now.Sub(keys.at), now.Sub(rec.at), err)
					}
				}
			}
		}
		if len(past) > 64 {
			past = past[1:]
		}
		step := ""
		if c := must(t)(s.Zone(ctx, id)).Change; c != nil {
			step = c.Step
			if c.From != dns.ECDSAP256SHA256 || c.To != dns.ECDSAP384SHA384 || (c.Until == nil) != (step == StepDS) {
				t.Fatalf("%+v", c)
			}
			if c.Until != nil && c.Until.Before(*now) {
				t.Fatalf("step %s should be over: %s, now %s", step, c.Until, now)
			}
		}
		if steps[step]++; len(order) == 0 || order[len(order)-1] != step {
			order = append(order, step)
		}
		*now = now.Add(10 * time.Minute)
	}
	for range 60 {
		tick()
	}
	z := must(t)(s.ChangeAlgorithm(ctx, id, dns.ECDSAP384SHA384))
	if z.Algorithm != dns.ECDSAP256SHA256 || z.NextZSKRollover != nil || len(z.DS) != 1 {
		t.Fatalf("%+v", z)
	}
	for must(t)(s.Zone(ctx, id)).Change.Step != StepDS {
		if tick(); steps[""] > 200 || len(order) > 5 {
			t.Fatalf("%v %v", steps, order)
		}
	}
	if slow { // longer than the life of a ZSK
		*now = now.Add(ZSKLifetime)
		past = nil
		for range 30 {
			tick()
		}
	}
	if z = must(t)(s.Zone(ctx, id)); !z.DSPending || len(z.DS) != 2 || len(z.Keys) != 4 {
		t.Fatalf("%+v", z)
	}
	dss = append(dss, &dsAt{key: kskOf(dns.ECDSAP384SHA384)})
	tick()
	if z = must(t)(s.DSPublished(ctx, id)); z.Algorithm != dns.ECDSAP384SHA384 || len(z.DS) != 1 || z.DSPending {
		t.Fatalf("%+v", z)
	}
	for i := 0; must(t)(s.Zone(ctx, id)).Change != nil; i++ {
		if tick(); i > 1000 {
			t.Fatal("never over")
		}
	}
	for range 60 {
		tick()
	}
	if got := fmt.Sprint(order); got != "[ signing published ds cleanup ]" {
		t.Errorf("steps %s", got)
	}
	z = must(t)(s.Zone(ctx, id))
	for _, k := range z.Keys {
		if k.Algorithm != dns.ECDSAP384SHA384 {
			t.Errorf("key left: %+v", k)
		}
	}
	// The ZSK is changed as usual again, already if it is older than its lifetime.
	if len(z.Keys) != 2 && len(z.Keys) != 3 || z.NextZSKRollover == nil {
		t.Errorf("%d keys, next change %v", len(z.Keys), z.NextZSKRollover)
	}
}

func TestAlgorithmChangeRefused(t *testing.T) {
	ctx := context.Background()
	s, id, now := testZone(t, dns.ED25519, time.Hour)
	refused := func(what string, err error) {
		t.Helper()
		var c dnsconf.ErrConflict
		if !errors.As(err, &c) {
			t.Errorf("%s: %v", what, err)
		}
	}
	change := func(alg uint8) error { _, err := s.ChangeAlgorithm(ctx, id, alg); return err }
	cancel := func() error { _, err := s.CancelAlgorithm(ctx, id); return err }
	refused("the DS is not confirmed", change(dns.ECDSAP384SHA384))
	must(t)(s.DSPublished(ctx, id))
	refused("the same algorithm", change(dns.ED25519))
	refused("nothing to cancel", cancel())
	var v dnsconf.Validation
	if err := change(dns.RSASHA256); !errors.As(err, &v) || v["algorithm"] == "" {
		t.Errorf("RSA: %v", err)
	}
	must(t)(s.Rollover(ctx, id, ZSK))
	refused("a change of ZSK", change(dns.ECDSAP384SHA384))
	*now = now.Add(PrePublish)
	if _, err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}

	before := must(t)(s.Zone(ctx, id))
	for _, step := range []string{StepSigning, StepPublished, StepDS} {
		if err := change(dns.ECDSAP384SHA384); err != nil {
			t.Fatal(err)
		}
		for must(t)(s.Zone(ctx, id)).Change.Step != step {
			*now = now.Add(time.Hour)
			if _, err := s.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
		}
		refused(step+": another change", change(dns.ECDSAP256SHA256))
		for _, role := range []string{KSK, ZSK} {
			_, err := s.Rollover(ctx, id, role)
			refused(step+": a change of "+role, err)
		}
		if err := cancel(); err != nil {
			t.Fatal(err)
		}
		if z := must(t)(s.Zone(ctx, id)); z.Change != nil || z.Algorithm != dns.ED25519 || len(z.DS) != 1 || z.DS[0] != before.DS[0] {
			t.Fatalf("cancelled at %s: %+v", step, z)
		}
	}
	if err := change(dns.ECDSAP384SHA384); err != nil {
		t.Fatal(err)
	}
	for !must(t)(s.Zone(ctx, id)).DSPending {
		*now = now.Add(time.Hour)
		if _, err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	must(t)(s.DSPublished(ctx, id))
	refused("cancelled after the new DS", cancel())
}

// The zones signed from now on use P-384 unless another algorithm is asked for.
func TestDefaultAlgorithm(t *testing.T) {
	for asked, want := range map[uint8]uint8{0: dns.ECDSAP384SHA384, dns.ECDSAP256SHA256: dns.ECDSAP256SHA256, dns.ED25519: dns.ED25519, dns.ECDSAP384SHA384: dns.ECDSAP384SHA384} {
		s, id, _ := testZone(t, asked, time.Hour)
		z := must(t)(s.Zone(context.Background(), id))
		if z.Algorithm != want || len(z.Keys) != 2 {
			t.Errorf("%d: %+v", asked, z)
		}
		keys := serve(t, s, id)
		for _, k := range keys.signers {
			set := []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "maison.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}}}
			sig := &dns.RRSIG{Algorithm: k.Algorithm, KeyTag: k.KeyTag, SignerName: "maison.example.", Expiration: uint32(time.Now().Add(time.Hour).Unix()), Inception: uint32(time.Now().Add(-time.Hour).Unix())}
			if err := sig.Sign(k.Signer, set); err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(k.DNSKEY, set); err != nil {
				t.Errorf("%d: %v", asked, err)
			}
		}
	}
}
