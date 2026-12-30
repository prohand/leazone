package dnssec

import (
	"crypto"
	"encoding/base64"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A key whose tag is 0 cannot sign (miekg/dns): it is never given to a zone.
func TestGenerateKeyThatSigns(t *testing.T) {
	calls, real := 0, generatePair
	defer func() { generatePair = real }()
	generatePair = func(k *dns.DNSKEY) (crypto.PrivateKey, error) {
		priv, err := real(k)
		if calls++; calls == 1 {
			pub, _ := base64.StdEncoding.DecodeString(k.PublicKey)
			for i := 0; k.KeyTag() != 0; i++ {
				if i > 0xffff {
					t.Fatal("no public key with the tag 0")
				}
				pub[0], pub[1] = byte(i>>8), byte(i)
				k.PublicKey = base64.StdEncoding.EncodeToString(pub)
			}
		}
		return priv, err
	}
	k, err := Generate("maison.lan", ZSK, dns.ED25519)
	if err != nil {
		t.Fatal(err)
	}
	soa, _ := dns.NewRR("maison.lan. 300 IN SOA ns.maison.lan. admin.maison.lan. 1 3600 600 604800 300")
	now := uint32(time.Now().Unix())
	sig := &dns.RRSIG{Algorithm: k.Algorithm, KeyTag: k.KeyTag, SignerName: "maison.lan.", Inception: now - 60, Expiration: now + 60}
	if err := sig.Sign(k.Signer, []dns.RR{soa}); err != nil {
		t.Fatalf("tag %d: %v", k.KeyTag, err)
	}
	if err := sig.Verify(k.DNSKEY, []dns.RR{soa}); err != nil || calls != 2 {
		t.Fatalf("%v after %d keys", err, calls)
	}
}
