package mailtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// silentRelay accepts connections and never says anything, as a relay on
// port 465 does while it waits for a TLS ClientHello.
func silentRelay(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = c.Read(make([]byte, 1))
			}()
		}
	}()
	return ln.Addr().String()
}

// Ctrl+C ends a send at once, also while the relay keeps quiet (#330).
func TestSendStopsWhenCancelled(t *testing.T) {
	addr := silentRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := Send(ctx, Relay{Addr: addr}, "filter-test@client.example", "filter-test@client.example", Build(params()), func() time.Time { return now })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if e := time.Since(start); e > 3*time.Second {
		t.Errorf("Send took %v to stop", e)
	}
}

// A relay that sends no greeting is given up on after the greeting
// timeout, with a hint about implicit TLS (#330).
func TestSendNamesAMissingGreeting(t *testing.T) {
	old := greetingTimeout
	greetingTimeout = 200 * time.Millisecond
	t.Cleanup(func() { greetingTimeout = old })
	msgs := Build(params())[:1]
	sent, err := Send(context.Background(), Relay{Addr: silentRelay(t)}, "filter-test@client.example", "filter-test@client.example", msgs, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0].Accepted || !strings.Contains(sent[0].Error, "sent no SMTP greeting") || !strings.Contains(sent[0].Error, "port 465") {
		t.Errorf("sent = %+v", sent)
	}
}

// A relay that expects TLS from the first byte gets it (#330).
func TestSendWithImplicitTLS(t *testing.T) {
	cert := selfSigned(t)
	f := &fakeRelay{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	relay := Relay{Addr: ln.Addr().String(), ImplicitTLS: true, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	msgs := Build(params())[:1]
	sent, err := Send(context.Background(), relay, "filter-test@client.example", "filter-test@client.example", msgs, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !sent[0].Accepted {
		t.Fatalf("sent = %+v", sent)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.data) != 1 {
		t.Errorf("the relay got %d messages over TLS", len(f.data))
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
