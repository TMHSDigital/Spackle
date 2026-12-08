// Package sshsig signs files in the SSH signature format (SSHSIG, as
// described in OpenSSH's PROTOCOL.sshsig), so that a signature Spackle
// writes verifies with "ssh-keygen -Y verify" and needs no Spackle to
// check. It reads an unencrypted OpenSSH ed25519 private key and uses only
// the standard library.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Namespace is the SSHSIG namespace of every signature Spackle writes. A
// verifier passes it with -n.
const Namespace = "spackle-report"

// Ext is appended to a file's name to name its signature.
const Ext = ".sig"

const (
	magic    = "SSHSIG"
	keyMagic = "openssh-key-v1\x00"
	keyType  = "ssh-ed25519"
	hashAlg  = "sha512"
	armorBeg = "-----BEGIN SSH SIGNATURE-----"
	armorEnd = "-----END SSH SIGNATURE-----"
)

// Signer holds an ed25519 key.
type Signer struct {
	key ed25519.PrivateKey
}

// FromEnv returns the signer named by the configuration: envName is the
// name of the environment variable that holds the path of the key file.
// An empty envName means signing is off, and FromEnv returns nil. A named
// variable that is unset or empty, or a key that cannot be read, is an
// error, so a pipeline that expects signatures never silently gets none.
func FromEnv(envName string) (*Signer, error) {
	if envName == "" {
		return nil, nil
	}
	path := strings.TrimSpace(os.Getenv(envName))
	if path == "" {
		return nil, fmt.Errorf("[output] signing_key_env names %s, which is not set: set it to the path of an unencrypted OpenSSH ed25519 private key file, or remove signing_key_env to write unsigned reports", envName)
	}
	s, err := LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the signing key named by %s: %w", envName, err)
	}
	return s, nil
}

// LoadFile reads an OpenSSH private key file.
func LoadFile(path string) (*Signer, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator named the key file
	if err != nil {
		return nil, fmt.Errorf("read the key file: %w", err)
	}
	return Parse(raw)
}

// Parse reads an unencrypted OpenSSH ed25519 private key in the
// openssh-key-v1 format ("-----BEGIN OPENSSH PRIVATE KEY-----").
func Parse(pemBytes []byte) (*Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return nil, errors.New("the key file is not an OpenSSH private key (it must start with -----BEGIN OPENSSH PRIVATE KEY-----; ssh-keygen -t ed25519 writes one)")
	}
	r := reader{b: block.Bytes}
	if !bytes.HasPrefix(r.b, []byte(keyMagic)) {
		return nil, errors.New("the key file is not in the openssh-key-v1 format")
	}
	r.b = r.b[len(keyMagic):]
	cipher, kdf := r.str(), r.str()
	_ = r.str() // kdf options
	n := r.u32()
	if r.err != nil {
		return nil, errors.New("the key file is truncated")
	}
	if string(cipher) != "none" || string(kdf) != "none" {
		return nil, fmt.Errorf("the key is encrypted with a passphrase (%s), and Spackle reads only an unencrypted key: use a key kept for signing reports, without a passphrase, and protect the file instead", cipher)
	}
	if n != 1 {
		return nil, fmt.Errorf("the key file holds %d keys, want 1", n)
	}
	pub := reader{b: r.str()}
	typ := string(pub.str())
	if r.err != nil || pub.err != nil {
		return nil, errors.New("the key file is truncated")
	}
	if typ != keyType {
		return nil, fmt.Errorf("the key is a %s key, and Spackle signs with ed25519 keys only (ssh-keygen -t ed25519)", typ)
	}
	priv := reader{b: r.str()}
	check1, check2 := priv.u32(), priv.u32()
	if r.err != nil || priv.err != nil {
		return nil, errors.New("the key file is truncated")
	}
	if check1 != check2 {
		return nil, errors.New("the key file is damaged (its check numbers differ)")
	}
	if t := string(priv.str()); t != keyType {
		return nil, fmt.Errorf("the key is a %s key, and Spackle signs with ed25519 keys only", t)
	}
	pk, sk := priv.str(), priv.str()
	if priv.err != nil || len(pk) != ed25519.PublicKeySize || len(sk) != ed25519.PrivateKeySize {
		return nil, errors.New("the key file is damaged (the ed25519 key has the wrong length)")
	}
	key := ed25519.PrivateKey(bytes.Clone(sk))
	if !bytes.Equal(key.Public().(ed25519.PublicKey), pk) {
		return nil, errors.New("the key file is damaged (its public and private halves do not match)")
	}
	return &Signer{key: key}, nil
}

// PublicKey returns the public key in the authorized_keys form
// ("ssh-ed25519 AAAA..."), as it goes in an allowed_signers file.
func (s *Signer) PublicKey() string {
	return keyType + " " + base64.StdEncoding.EncodeToString(s.wirePub())
}

// Fingerprint returns the key's SHA256 fingerprint as ssh-keygen -l prints it.
func (s *Signer) Fingerprint() string {
	sum := sha256.Sum256(s.wirePub())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (s *Signer) wirePub() []byte {
	var b []byte
	b = putStr(b, []byte(keyType))
	return putStr(b, s.key.Public().(ed25519.PublicKey))
}

// Sign returns the armored SSH signature of message in Namespace.
func (s *Signer) Sign(message []byte) []byte {
	h := sha512.Sum512(message)
	sig := ed25519.Sign(s.key, SignedData(Namespace, h[:]))
	var sigBlob []byte
	sigBlob = putStr(sigBlob, []byte(keyType))
	sigBlob = putStr(sigBlob, sig)

	blob := []byte(magic)
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = putStr(blob, s.wirePub())
	blob = putStr(blob, []byte(Namespace))
	blob = putStr(blob, nil) // reserved
	blob = putStr(blob, []byte(hashAlg))
	blob = putStr(blob, sigBlob)

	enc := base64.StdEncoding.EncodeToString(blob)
	var out bytes.Buffer
	out.WriteString(armorBeg + "\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return out.Bytes()
}

// SignFile writes the signature of the file at path to path+Ext.
func (s *Signer) SignFile(path string) error { return s.SignFileTo(path, path+Ext) }

// SignFileTo writes the signature of the file at path to sigPath.
func (s *Signer) SignFileTo(path, sigPath string) error {
	raw, err := os.ReadFile(path) //nolint:gosec // a file Spackle just wrote
	if err != nil {
		return fmt.Errorf("sign %s: %w", path, err)
	}
	if err := os.WriteFile(sigPath, s.Sign(raw), 0o600); err != nil {
		return fmt.Errorf("sign %s: %w", path, err)
	}
	return nil
}

// SignedData is the byte string an SSHSIG signature signs: the magic, the
// namespace, an empty reserved field, the hash algorithm and the hash of
// the message.
func SignedData(namespace string, hash []byte) []byte {
	b := []byte(magic)
	b = putStr(b, []byte(namespace))
	b = putStr(b, nil)
	b = putStr(b, []byte(hashAlg))
	return putStr(b, hash)
}

func putStr(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // lengths here are small
	return append(b, s...)
}

// reader reads SSH wire strings; the first short read sets err.
type reader struct {
	b   []byte
	err error
}

func (r *reader) u32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("short")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint64(len(r.b)) < uint64(n) {
		r.err = errors.New("short")
		return nil
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}
