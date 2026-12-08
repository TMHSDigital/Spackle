// Package sshsigtest writes throwaway signing keys for tests.
package sshsigtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// WriteKey writes a new unencrypted ed25519 key in the openssh-key-v1
// format, as ssh-keygen -t ed25519 with an empty passphrase would, into a temporary
// directory and returns its path and public key. The key exists only for
// the test.
func WriteKey(t testing.TB) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signing_key")
	if err := os.WriteFile(path, Encode(pub, priv), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

// Encode returns an unencrypted ed25519 key in the openssh-key-v1 format.
func Encode(pub ed25519.PublicKey, priv ed25519.PrivateKey) []byte {
	str := func(b, s []byte) []byte {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // short test data
		return append(b, s...)
	}
	pubBlob := str(str(nil, []byte("ssh-ed25519")), pub)
	sec := binary.BigEndian.AppendUint32(nil, 0x5eed)
	sec = binary.BigEndian.AppendUint32(sec, 0x5eed)
	sec = str(sec, []byte("ssh-ed25519"))
	sec = str(sec, pub)
	sec = str(sec, priv)
	sec = str(sec, []byte("spackle test key"))
	for i := byte(1); len(sec)%8 != 0; i++ {
		sec = append(sec, i)
	}
	body := []byte("openssh-key-v1\x00")
	body = str(body, []byte("none"))
	body = str(body, []byte("none"))
	body = str(body, nil)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = str(body, pubBlob)
	body = str(body, sec)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})
}
