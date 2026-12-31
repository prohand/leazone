package dnsconf

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// "Apply only if the serial is still N", with another change being written at
// the same time: the condition is checked against the zone after that change.
func TestUpdateSerialConditionHolds(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	z, err := s.CreateZone(ctx, ZoneInput{Name: "maison.lan"})
	if err != nil {
		t.Fatal(err)
	}
	z, _ = s.Zone(ctx, z.ID)
	soa := SOARecord(z)
	soa.Hdr.Ttl = 0
	add, _ := dns.NewRR("x.maison.lan. 300 IN A 192.168.1.9")
	all := func(string, string) bool { return true }
	locked := make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- s.db.Tx(ctx, func(tx *sql.Tx) error { // any other change of the zone
			close(locked)
			time.Sleep(300 * time.Millisecond)
			return s.touchZone(ctx, tx, z.ID)
		})
	}()
	<-locked
	res, err := s.ApplyUpdate(ctx, z.ID, []dns.RR{soa}, []dns.RR{add}, all)
	if e := <-first; e != nil || err != nil {
		t.Fatal(e, err)
	}
	now, _ := s.Zone(ctx, z.ID)
	if res.Rcode != dns.RcodeNXRrset {
		t.Fatalf("prerequisite serial %d, zone was at a later serial (now %d): rcode %s, changes %v", soa.Serial, now.Serial, dns.RcodeToString[res.Rcode], res.Changes)
	}
}
