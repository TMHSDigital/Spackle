package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test writes its own key in the openssh-key-v1 format with this
// encoder, and checks signatures with its own decoder below, so neither
// side borrows the code under test.

func wireString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // test data
	return append(b, s...)
}

func encodeKey(t *testing.T, typ, cipher string, pub ed25519.PublicKey, priv ed25519.PrivateKey) []byte {
	t.Helper()
	pubBlob := wireString(nil, []byte(typ))
	pubBlob = wireString(pubBlob, pub)
	var sec []byte
	sec = binary.BigEndian.AppendUint32(sec, 0x1234)
	sec = binary.BigEndian.AppendUint32(sec, 0x1234)
	sec = wireString(sec, []byte(typ))
	sec = wireString(sec, pub)
	sec = wireString(sec, priv)
	sec = wireString(sec, []byte("test key, not used anywhere else"))
	for i := byte(1); len(sec)%8 != 0; i++ {
		sec = append(sec, i)
	}
	body := []byte("openssh-key-v1\x00")
	body = wireString(body, []byte(cipher))
	kdf := "none"
	if cipher != "none" {
		kdf = "bcrypt"
	}
	body = wireString(body, []byte(kdf))
	body = wireString(body, nil)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = wireString(body, pubBlob)
	body = wireString(body, sec)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})
}

func newKeyFile(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, encodeKey(t, "ssh-ed25519", "none", pub, priv), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

type wire struct{ b []byte }

func (w *wire) next(t *testing.T) []byte {
	t.Helper()
	if len(w.b) < 4 {
		t.Fatal("signature blob is short")
	}
	n := binary.BigEndian.Uint32(w.b)
	if uint32(len(w.b)-4) < n {
		t.Fatal("signature blob is short")
	}
	s := w.b[4 : 4+n]
	w.b = w.b[4+n:]
	return s
}

// verify is an independent SSHSIG check: parse the armor, rebuild the
// signed data from PROTOCOL.sshsig, and check the ed25519 signature.
func verify(t *testing.T, armored, message []byte, want ed25519.PublicKey) {
	t.Helper()
	text := strings.TrimSpace(string(armored))
	lines := strings.Split(text, "\n")
	if lines[0] != "-----BEGIN SSH SIGNATURE-----" || lines[len(lines)-1] != "-----END SSH SIGNATURE-----" {
		t.Fatalf("armor = %q", text)
	}
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) > 70 {
			t.Fatalf("armor line is %d columns, want at most 70", len(l))
		}
	}
	blob, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte("SSHSIG")) || binary.BigEndian.Uint32(blob[6:]) != 1 {
		t.Fatal("bad magic or version")
	}
	w := &wire{b: blob[10:]}
	pk := &wire{b: w.next(t)}
	if string(pk.next(t)) != "ssh-ed25519" {
		t.Fatal("public key type")
	}
	if got := pk.next(t); !bytes.Equal(got, want) {
		t.Fatal("public key differs")
	}
	ns, reserved, alg := w.next(t), w.next(t), w.next(t)
	if string(ns) != "spackle-report" || len(reserved) != 0 || string(alg) != "sha512" {
		t.Fatalf("namespace %q reserved %q alg %q", ns, reserved, alg)
	}
	sig := &wire{b: w.next(t)}
	if string(sig.next(t)) != "ssh-ed25519" {
		t.Fatal("signature type")
	}
	raw := sig.next(t)
	h := sha512.Sum512(message)
	signed := []byte("SSHSIG")
	signed = wireString(signed, ns)
	signed = wireString(signed, nil)
	signed = wireString(signed, alg)
	signed = wireString(signed, h[:])
	if !ed25519.Verify(want, signed, raw) {
		t.Fatal("signature does not verify")
	}
	tampered := append(bytes.Clone(message), 'x')
	h2 := sha512.Sum512(tampered)
	signed2 := []byte("SSHSIG")
	signed2 = wireString(signed2, ns)
	signed2 = wireString(signed2, nil)
	signed2 = wireString(signed2, alg)
	signed2 = wireString(signed2, h2[:])
	if ed25519.Verify(want, signed2, raw) {
		t.Fatal("signature verifies an edited message")
	}
}

func TestSignFileVerifies(t *testing.T) {
	keyPath, pub := newKeyFile(t)
	s, err := LoadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "report.md")
	msg := []byte("# Spackle report\n\nRun r1, evidence chain head abc.\n")
	if err := os.WriteFile(file, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SignFile(file); err != nil {
		t.Fatal(err)
	}
	armored, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	verify(t, armored, msg, pub)

	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Log("ssh-keygen is not on PATH; checked with the Go verifier only")
		return
	}
	allowed := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowed, []byte("reports@example.test "+s.PublicKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	cmd := exec.Command(keygen, "-Y", "verify", "-f", allowed, "-I", "reports@example.test", "-n", Namespace, "-s", file+".sig")
	cmd.Stdin = in
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "unknown option") || strings.Contains(string(out), "illegal option") {
			t.Skipf("this ssh-keygen cannot verify signatures: %s", out)
		}
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
}

func TestParseRefusesOtherKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		key  []byte
		want string
	}{
		{"encrypted", encodeKey(t, "ssh-ed25519", "aes256-ctr", pub, priv), "encrypted"},
		{"rsa", encodeKey(t, "ssh-rsa", "none", pub, priv), "ed25519 keys only"},
		{"pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}), "not an OpenSSH private key"},
		{"truncated", encodeKey(t, "ssh-ed25519", "none", pub, priv)[:120], ""},
	} {
		if _, err := Parse(c.key); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one containing %q", c.name, err, c.want)
		}
	}
}

func TestFromEnv(t *testing.T) {
	if s, err := FromEnv(""); s != nil || err != nil {
		t.Fatalf("no variable named: %v, %v", s, err)
	}
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", "")
	if _, err := FromEnv("SPACKLE_TEST_SIGNING_KEY"); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("unset variable: %v", err)
	}
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", filepath.Join(t.TempDir(), "missing"))
	if _, err := FromEnv("SPACKLE_TEST_SIGNING_KEY"); err == nil {
		t.Fatal("missing key file: no error")
	}
	keyPath, _ := newKeyFile(t)
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", keyPath)
	if s, err := FromEnv("SPACKLE_TEST_SIGNING_KEY"); err != nil || s == nil || !strings.HasPrefix(s.Fingerprint(), "SHA256:") {
		t.Fatalf("FromEnv = %v, %v", s, err)
	}
}
