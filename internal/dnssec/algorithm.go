package dnssec

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/prohand/leazone/internal/dnsconf"
)

// Change of the algorithm of a signed zone, without a moment when a resolver
// that validates cannot (RFC 6781 §4.1.4, conservative approach: some want the
// signatures of every algorithm that the DNSKEY or DS set announces). What the
// caches still have must stay valid at each step:
//
//	1. signing:   the new ZSK signs too, unpublished, until no cache has records
//	              without its signatures (longest TTL of the zone);
//	2. published: the new KSK and ZSK are in the DNSKEY set, until no cache has
//	              the set without them;
//	3. ds:        the new DS replaces the old one at the registrar. Confirmed by
//	              the administrator, no going back after it;
//	4. cleanup:   the old keys stay until no cache has the old DS (RetireDelay),
//	              then the signatures of the old ZSK until no cache has the old
//	              DNSKEY set.
//
// zones.dnssec_algorithm is the algorithm of the DS in place: the old one up to
// step 3, then the new one. A key of another algorithm is the sign of a change,
// so nothing else is stored.

// DefaultAlgorithm signs the new zones. The two others stay for the zones that
// have them, and for a registrar that does not take this one: NIST deprecated
// the curves under 384 bits at the end of 2026.
const DefaultAlgorithm = dns.ECDSAP384SHA384

const errAlgorithm = "14 (ECDSA P-384), 13 (ECDSA P-256) ou 15 (Ed25519)"

func validAlgorithm(alg uint8) bool {
	return alg == dns.ECDSAP384SHA384 || alg == dns.ECDSAP256SHA256 || alg == dns.ED25519
}

// Steps of a change of algorithm.
const (
	StepSigning   = "signing"
	StepPublished = "published"
	StepDS        = "ds"
	StepCleanup   = "cleanup"
)

// AlgorithmChange is a change of algorithm in progress.
type AlgorithmChange struct {
	From uint8  `json:"from"`
	To   uint8  `json:"to"`
	Step string `json:"step"`
	// Until is when the next step starts by itself (nil: StepDS, which waits for
	// the administrator).
	Until *time.Time `json:"until"`
}

var errChanging = dnsconf.ErrConflict{Msg: "un changement d'algorithme est en cours pour cette zone"}

// changeOf reads the change in progress from the keys of a zone (nil: none).
func changeOf(z zoneRow, ks []*Key) *AlgorithmChange {
	var others []*Key
	for _, k := range ks {
		if k.Algorithm != z.alg {
			others = append(others, k)
		}
	}
	if len(others) == 0 {
		return nil
	}
	c := &AlgorithmChange{From: z.alg, To: others[0].Algorithm}
	for _, k := range others {
		switch {
		case k.State == StateSigning && k.ActiveAt == nil:
			c.Step, c.Until = StepSigning, &k.until
			return c
		case k.Role == KSK && k.State == StatePublished:
			c.Step, c.Until = StepPublished, k.ActiveAt
			return c
		case k.Role == KSK && k.State == StateDSPending:
			c.Step = StepDS
			return c
		}
	}
	c.From, c.To, c.Step = c.To, c.From, StepCleanup
	for _, k := range others {
		switch {
		case k.Role == KSK && k.RetireAt != nil:
			end := k.RetireAt.Add(PrePublish)
			c.Until = &end
		case k.State == StateSigning && c.Until == nil:
			c.Until = &k.until
		}
	}
	return c
}

// ChangeAlgorithm starts the change of the algorithm of a signed zone.
func (s *Store) ChangeAlgorithm(ctx context.Context, zoneID string, alg uint8) (*ZoneInfo, error) {
	if !validAlgorithm(alg) {
		return nil, dnsconf.Validation{"algorithm": errAlgorithm}
	}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		z, ks, err := s.signedZone(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if changeOf(z, ks) != nil {
			return errChanging
		}
		if z.alg == alg {
			return dnsconf.ErrConflict{Msg: "la zone utilise déjà cet algorithme"}
		}
		for _, k := range ks {
			switch {
			case k.State == StateDSPending:
				return dnsconf.ErrConflict{Msg: "le DS de cette zone n'est pas confirmé. S'il est en ligne, confirmez-le d'abord. " +
					"Si la zone n'a pas de DS (zone locale), arrêtez la signature puis signez-la avec le nouvel algorithme"}
			case k.State == StatePublished:
				return dnsconf.ErrConflict{Msg: "un changement de ZSK est déjà en cours : réessayez dans quelques heures"}
			}
		}
		ttl, err := longestTTL(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		z.alg = alg
		id, err := s.newKey(ctx, tx, z, ZSK, StateActive, time.Time{})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE dnssec_keys SET retire_at = ? WHERE id = ?`, ms(s.Now().Add(ttl+PrePublish)), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Zone(ctx, zoneID)
}

// CancelAlgorithm gives up a change of algorithm, as long as the new DS was not
// confirmed. The new keys can leave at once: no DS leads to them, so nobody
// requires them.
func (s *Store) CancelAlgorithm(ctx context.Context, zoneID string) (*ZoneInfo, error) {
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		z, ks, err := s.signedZone(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		switch c := changeOf(z, ks); {
		case c == nil:
			return dnsconf.ErrConflict{Msg: "aucun changement d'algorithme en cours"}
		case c.Step == StepCleanup:
			return dnsconf.ErrConflict{Msg: "le nouveau DS est déjà confirmé : le changement ne peut plus être annulé"}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM dnssec_keys WHERE zone_id = ? AND algorithm <> ?`, zoneID, z.alg)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Zone(ctx, zoneID)
}

// maintainChange takes a change of algorithm to its next step when it is time.
func (s *Store) maintainChange(ctx context.Context, tx execer, z zoneRow, ks []*Key, now time.Time) (bool, error) {
	c := changeOf(z, ks)
	due := func(t *time.Time) bool { return t != nil && !now.Before(*t) }
	exec := func(query string, args ...any) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
	switch c.Step {
	case StepSigning:
		if !due(c.Until) {
			return false, nil
		}
		if err := exec(`UPDATE dnssec_keys SET active_at = ?, retire_at = NULL WHERE zone_id = ? AND algorithm = ?`, ms(now), z.id, c.To); err != nil {
			return false, err
		}
		z.alg = c.To
		_, err := s.newKey(ctx, tx, z, KSK, StatePublished, now.Add(PrePublish))
		return true, err
	case StepPublished:
		if !due(c.Until) {
			return false, nil
		}
		return true, exec(`UPDATE dnssec_keys SET state = ? WHERE zone_id = ? AND algorithm = ? AND role = ?`, StateDSPending, z.id, c.To, KSK)
	case StepCleanup:
		old := func(k *Key) bool { return k.Algorithm == c.From }
		if slices.ContainsFunc(ks, func(k *Key) bool { return old(k) && k.Role == KSK && !due(k.RetireAt) }) {
			return false, nil
		}
		changed := false
		for _, k := range ks {
			var err error
			switch {
			case !old(k):
				continue
			case k.SignsZone() && k.Published():
				// The DNSKEY set and the signatures leave the caches in this order.
				err = exec(`UPDATE dnssec_keys SET retire_at = ? WHERE id = ?`, ms(now.Add(PrePublish)), k.ID)
			case k.State == StateSigning && !due(k.RetireAt):
				continue
			default:
				err = exec(`DELETE FROM dnssec_keys WHERE id = ?`, k.ID)
			}
			if err != nil {
				return changed, err
			}
			changed = true
		}
		return changed, nil
	}
	return false, nil
}
