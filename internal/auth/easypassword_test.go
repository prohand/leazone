package auth

import "testing"

func TestEasyPasswords(t *testing.T) {
	for pw, easy := range map[string]bool{
		"adminadminad": true, "Password1234!": true, "motdepasse2026": true, "aaaaaaaaaaaaaa": true, "123456789012": true,
		"azertyuiop12": true, "Azertyuiop123!": true, "abcabcabcabc": true, "leazone-2026!!": true, "qwerty-qwerty": true, "paul-paul-paul": true,
		"poiuytreza123": true, "P@ssw0rd2025!": true,
		"correct horse battery": false, "a long enough one": false, "Kx7-mQ2p-Zr9t": false, "cheval pile agrafe": false,
		"integration admin password": false, "mon chat dort 12h": false, "paul aime le vélo": false,
	} {
		if err := CheckPasswordPolicy(pw, "paul"); (err != nil) != easy {
			t.Errorf("%q: %v", pw, err)
		}
	}
}
