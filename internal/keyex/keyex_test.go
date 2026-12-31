package keyex

import (
	"crypto/tls"
	"testing"
)

func TestOf(t *testing.T) {
	if Of(nil) != nil || Of(&tls.ConnectionState{CurveID: tls.X25519MLKEM768}) != nil {
		t.Fatal("known without a finished handshake")
	}
	for id, want := range map[tls.CurveID]Info{
		tls.X25519MLKEM768:     {"X25519MLKEM768", true},
		tls.SecP256r1MLKEM768:  {"SecP256r1MLKEM768", true},
		tls.SecP384r1MLKEM1024: {"SecP384r1MLKEM1024", true},
		tls.X25519:             {"X25519", false},
		tls.CurveP256:          {"CurveP256", false},
		0:                      {"", false}, // RSA key transport of TLS 1.2
	} {
		if got := Of(&tls.ConnectionState{HandshakeComplete: true, CurveID: id}); got == nil || *got != want {
			t.Errorf("%v: %+v, want %+v", id, got, want)
		}
	}
}
