// Package keyex describes how a TLS connection agreed on its keys.
//
// What is recorded today can be read once a quantum computer breaks elliptic
// curves, unless the keys also come from ML-KEM. Go offers these hybrid
// exchanges by itself as long as Config.CurvePreferences is not set, so no
// configuration of Leazone sets it. The other end may not know them: the
// connection then falls back without an error, and only this shows it.
package keyex

import "crypto/tls"

// Info is the key exchange of a connection.
type Info struct {
	Name        string `json:"name"` // "X25519MLKEM768"; empty when there was none (RSA key transport)
	PostQuantum bool   `json:"postQuantum"`
}

// Of returns the key exchange of a connection, nil when it is not known (no
// TLS, or handshake not done).
func Of(cs *tls.ConnectionState) *Info {
	if cs == nil || !cs.HandshakeComplete {
		return nil
	}
	i := &Info{}
	if cs.CurveID != 0 {
		i.Name = cs.CurveID.String()
	}
	switch cs.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		i.PostQuantum = true
	}
	return i
}
