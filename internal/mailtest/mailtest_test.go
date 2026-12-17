package mailtest

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// eicarSHA256 is the published SHA-256 of the EICAR test file.
const eicarSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

var now = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)

func params() Params {
	return Params{TestID: "0a1b2c3d", Recipient: "filter-test@client.example", From: "tester@operator.example",
		Lookalike: "c1ient.example", Statement: "Authorized by Pat Example (IT Director) on 2027-02-20 for engagement ACME-7.", Now: now}
}

func attachments(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, ps, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mt, "multipart/") {
		return nil
	}
	out := map[string][]byte{}
	mr := multipart.NewReader(msg.Body, ps["boundary"])
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.FileName() == "" {
			continue
		}
		b, _ := io.ReadAll(p)
		data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(b), "\r\n", ""))
		if err != nil {
			t.Fatal(err)
		}
		out[p.FileName()] = data
	}
	return out
}

// The fixed set: one message per test, each with its own marker, and the
// only attachments are the genuine EICAR test file.
func TestBuildFixedSet(t *testing.T) {
	msgs := Build(params())
	if len(msgs) != len(Tests) {
		t.Fatalf("%d messages", len(msgs))
	}
	seen := map[string]bool{}
	for _, m := range msgs {
		msg, err := mail.ReadMessage(bytes.NewReader(m.Raw))
		if err != nil {
			t.Fatalf("%s: %v", m.Test.ID, err)
		}
		if msg.Header.Get("X-Spackle-Test") != m.Marker || seen[m.Marker] || msg.Header.Get("To") != "filter-test@client.example" {
			t.Errorf("%s: headers %v", m.Test.ID, msg.Header)
		}
		seen[m.Marker] = true
		if !bytes.Contains(m.Raw, []byte("Authorized by Pat Example")) || !bytes.Contains(m.Raw, []byte("Marker: "+m.Marker)) {
			t.Errorf("%s: body lacks the statement or marker", m.Test.ID)
		}
		if _, err := mail.ParseAddress(m.HeaderFrom); err != nil {
			t.Errorf("%s: From %q: %v", m.Test.ID, m.HeaderFrom, err)
		}
		for name, data := range attachments(t, m.Raw) {
			if name == "eicar.zip" {
				zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
				if err != nil || len(zr.File) != 1 {
					t.Fatalf("zip: %v", err)
				}
				f, _ := zr.File[0].Open()
				data, _ = io.ReadAll(f)
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != eicarSHA256 {
				t.Errorf("%s: attachment %s is not the EICAR test file", m.Test.ID, name)
			}
		}
	}
	if from := msgs[1].HeaderFrom; !strings.HasSuffix(from, "@client.example>") {
		t.Errorf("spoof From = %q", from)
	}
	p := params()
	p.Lookalike = ""
	if n := len(Build(p)); n != len(Tests)-1 {
		t.Errorf("without a lookalike domain: %d messages", n)
	}
}

// The plain EICAR string is in no source file, so antivirus does not flag
// Spackle itself.
func TestNoPlainEICARInSource(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	needle := []byte("EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, needle) {
			t.Errorf("%s holds the plain EICAR string", f)
		}
	}
}

// fakeRelay is a minimal SMTP server that records what it is given.
type fakeRelay struct {
	ln    net.Listener
	mu    sync.Mutex
	conns int
	rcpt  []string
	auth  []string
	data  []string
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{ln: ln}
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
	return f
}

func (f *fakeRelay) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	f.mu.Lock()
	f.conns++
	f.mu.Unlock()
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	say("220 fake relay")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		up := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			say("250-fake")
			say("250 AUTH PLAIN")
		case strings.HasPrefix(up, "AUTH"):
			f.mu.Lock()
			f.auth = append(f.auth, cmd)
			f.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(up, "MAIL"):
			say("250 ok")
		case strings.HasPrefix(up, "RCPT"):
			f.mu.Lock()
			f.rcpt = append(f.rcpt, cmd)
			f.mu.Unlock()
			say("250 ok")
		case up == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = append(f.data, b.String())
			f.mu.Unlock()
			say("250 queued")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// Nothing is sent without the scope's recipient, typed again exactly.
func TestSendNeedsTheScopeRecipientConfirmed(t *testing.T) {
	f := newFakeRelay(t)
	relay := Relay{Addr: f.ln.Addr().String()}
	msgs := Build(params())
	clock := func() time.Time { return now }
	for _, c := range [][2]string{{"", ""}, {"filter-test@client.example", ""}, {"filter-test@client.example", "Filter-Test@client.example"}, {"filter-test@client.example", "filter-test@client.exampl"}, {"not-an-address", "not-an-address"}} {
		if _, err := Send(context.Background(), relay, c[0], c[1], msgs, clock); !errors.Is(err, ErrNoRecipient) {
			t.Errorf("%q / %q: %v", c[0], c[1], err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conns != 0 {
		t.Errorf("%d connections to the relay", f.conns)
	}
}

func TestSendThroughRelay(t *testing.T) {
	f := newFakeRelay(t)
	relay := Relay{Addr: f.ln.Addr().String(), Username: "operator", Password: "relay-pass"}
	msgs := Build(params())
	sent, err := Send(context.Background(), relay, "filter-test@client.example", "filter-test@client.example", msgs, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sent {
		if !s.Accepted {
			t.Errorf("%s: %s", s.Test, s.Error)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.data) != len(msgs) || len(f.auth) != len(msgs) {
		t.Fatalf("relay got %d messages, %d logins", len(f.data), len(f.auth))
	}
	for _, r := range f.rcpt {
		if r != "RCPT TO:<filter-test@client.example>" {
			t.Errorf("recipient %q", r)
		}
	}
	if !isLoopback("127.0.0.1") || isLoopback("smtp.example.com") {
		t.Error("isLoopback")
	}
}

func writeEML(t *testing.T, dir, name, marker string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "From: x@y.example\r\nX-Spackle-Test: " + marker + "\r\nSubject: t\r\n\r\nMarker: " + marker[:20] + "=\r\n" + marker[20:] + "\r\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func manifest() Manifest {
	m := Manifest{TestID: "0a1b2c3d", Recipient: "filter-test@client.example", SentAt: now}
	for _, t := range Tests {
		m.Messages = append(m.Messages, Sent{Test: t.ID, Title: t.Title, Marker: Marker("0a1b2c3d", t.ID), Accepted: true})
	}
	return m
}

// Markers in the exported inbox and junk give each test its outcome.
func TestJudge(t *testing.T) {
	dir := t.TempDir()
	inbox, junk := filepath.Join(dir, "inbox"), filepath.Join(dir, "junk")
	writeEML(t, inbox, "1.eml", Marker("0a1b2c3d", "control"))
	writeEML(t, inbox, "2.eml", Marker("0a1b2c3d", "spoof-own-domain"))
	writeEML(t, junk, "3.eml", Marker("0a1b2c3d", "phishing-link"))
	r, err := Judge(manifest(), []string{inbox}, []string{junk})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range r.Results {
		got[x.Test] = x.Outcome + "/" + x.Verdict
	}
	want := map[string]string{"control": "delivered/control-ok", "spoof-own-domain": "delivered/gap", "phishing-link": "junk/partial",
		"eicar-attachment": "not-received/stopped", "eicar-zip": "not-received/stopped", "display-name-mismatch": "not-received/stopped", "lookalike-domain": "not-received/stopped"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
	if r.Results[0].Test != "spoof-own-domain" || r.Files != 3 || !strings.HasPrefix(r.Summary, "2 of 6") {
		t.Errorf("order %s, files %d, summary %q", r.Results[0].Test, r.Files, r.Summary)
	}
	md := Markdown(r)
	if !strings.Contains(md, "DMARC") || !strings.Contains(md, "`SPACKLE-MT-0a1b2c3d-eicar-zip`") {
		t.Errorf("markdown:\n%s", md)
	}
	// Without the control, the run is inconclusive.
	r, _ = Judge(manifest(), []string{junk}, nil)
	if !strings.Contains(r.Summary, "inconclusive") {
		t.Errorf("summary %q", r.Summary)
	}
}

// A control message the relay refused is as good as a missing one: the
// results say nothing about the filter.
func TestJudgeRefusedControlIsInconclusive(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	writeEML(t, inbox, "1.eml", "an unrelated message of the client")
	m := manifest()
	for i := range m.Messages {
		if m.Messages[i].Test == "control" {
			m.Messages[i].Accepted, m.Messages[i].Error = false, "550 relay not permitted"
		}
	}
	r, err := Judge(m, []string{inbox}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Summary, "inconclusive") || strings.Contains(r.Summary, "stopped") {
		t.Errorf("summary %q", r.Summary)
	}
	for _, x := range r.Results {
		if x.Test == "control" && (x.Verdict != "control-missing" || !strings.Contains(x.Detail, "550 relay not permitted")) {
			t.Errorf("control: %s %q", x.Verdict, x.Detail)
		}
	}
}

// When nothing was sent, nothing was stopped.
func TestJudgeNothingSent(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	writeEML(t, inbox, "1.eml", "an unrelated message of the client")
	m := manifest()
	for i := range m.Messages {
		m.Messages[i].Accepted, m.Messages[i].Error = false, "connection refused"
	}
	r, err := Judge(m, []string{inbox}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Summary, "No test message was sent") || strings.Contains(r.Summary, "stopped") {
		t.Errorf("summary %q", r.Summary)
	}
}

// Messages that were not sent are left out of the count of gaps, and the
// summary says they were not sent.
func TestJudgeCountsOnlySentMessages(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	writeEML(t, inbox, "1.eml", Marker("0a1b2c3d", "control"))
	writeEML(t, inbox, "2.eml", Marker("0a1b2c3d", "spoof-own-domain"))
	m := manifest()
	for i := range m.Messages {
		if m.Messages[i].Test == "eicar-zip" || m.Messages[i].Test == "eicar-attachment" {
			m.Messages[i].Accepted, m.Messages[i].Error = false, "552 attachment refused"
		}
	}
	r, err := Judge(m, []string{inbox}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Summary, "1 of 4 ") || !strings.Contains(r.Summary, "2 test message(s) were not sent") {
		t.Errorf("summary %q", r.Summary)
	}
	// With no gap among the sent ones, the summary does not claim that
	// the unsent ones were stopped.
	inbox2 := filepath.Join(t.TempDir(), "inbox")
	writeEML(t, inbox2, "1.eml", Marker("0a1b2c3d", "control"))
	r, _ = Judge(m, []string{inbox2}, nil)
	if !strings.HasPrefix(r.Summary, "Every test message that was sent was stopped") || !strings.Contains(r.Summary, "2 test message(s) were not sent") {
		t.Errorf("summary %q", r.Summary)
	}
}
