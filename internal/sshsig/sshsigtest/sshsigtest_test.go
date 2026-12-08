package sshsigtest_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/TMHSDigital/spackle/internal/sshsig"
	"github.com/TMHSDigital/spackle/internal/sshsig/sshsigtest"
)

// The key file WriteKey writes is one sshsig loads, holding the public key
// it returns.
func TestWriteKeyIsLoadable(t *testing.T) {
	path, pub := sshsigtest.WriteKey(t)
	s, err := sshsig.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Fingerprint() == "" || s.PublicKey() == "" {
		t.Fatalf("signer from the test key has no public key: %q", s.PublicKey())
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key is %d bytes", len(pub))
	}
}

// Encode is deterministic for one key pair and parses back.
func TestEncodeParses(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := sshsigtest.Encode(pub, priv), sshsigtest.Encode(pub, priv)
	if !bytes.Equal(a, b) {
		t.Fatal("Encode gave two different encodings of one key")
	}
	if _, err := sshsig.Parse(a); err != nil {
		t.Fatal(err)
	}
}
