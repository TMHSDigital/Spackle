package pwaudit

import (
	"encoding/hex"
	"testing"
)

// The RFC 1320 test suite, and known NT hashes.
func TestMD4(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "31d6cfe0d16ae931b73c59d7e0c089c0",
		"a":                          "bde52cb31de33e46245e05fbdbd6fb24",
		"abc":                        "a448017aaf21d8525fc10ae87aa6729d",
		"message digest":             "d9130a8164549fe818874806e1c7014b",
		"abcdefghijklmnopqrstuvwxyz": "d79e1c308aa5bbcdeea8ed63df412da9",
		"12345678901234567890123456789012345678901234567890123456789012345678901234567890": "e33b4ddc9c38f2199c3e7b164fcc0536",
	} {
		got := md4([]byte(in))
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("md4(%q) = %x", in, got)
		}
	}
	for pw, want := range map[string]string{"": "31d6cfe0d16ae931b73c59d7e0c089c0", "password": "8846f7eaee8fb117ad06bdd830b7586c"} {
		got := ntHash(pw)
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("ntHash(%q) = %x", pw, got)
		}
	}
}
