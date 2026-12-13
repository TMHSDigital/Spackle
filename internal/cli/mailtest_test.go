package cli

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/mailtest"
)

// smtpSink is a fake relay: it accepts every message and records the
// recipients and connections.
type smtpSink struct {
	ln    net.Listener
	mu    sync.Mutex
	conns int
	rcpts []string
}

func newSMTPSink(t *testing.T) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpSink) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	r := bufio.NewReader(c)
	say := func(l string) { _, _ = io.WriteString(c, l+"\r\n") }
	say("220 sink")
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if inData {
			if line == ".\r\n" {
				inData = false
				say("250 queued")
			}
			continue
		}
		up := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(up, "RCPT"):
			s.mu.Lock()
			s.rcpts = append(s.rcpts, strings.TrimSpace(line))
			s.mu.Unlock()
			say("250 ok")
		case up == "DATA":
			inData = true
			say("354 go")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (s *smtpSink) counts() (int, []string) {
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, append([]string(nil), s.rcpts...)
}

func mailConfig(t *testing.T, relay string) (cfg, state, scope string) {
	t.Helper()
	dir := t.TempDir()
	state = filepath.Join(dir, "state")
	cfg = filepath.Join(dir, "spackle.toml")
	body := "state_dir = " + strconv.Quote(filepath.ToSlash(state)) + "\n\n[mailtest]\nrelay = " + strconv.Quote(relay) + "\nfrom = \"tester@operator.example\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	scope = filepath.Join(dir, "scope.toml")
	if err := os.WriteFile(scope, []byte("mail_test_recipient = \"filter-test@client.example\"\nstatement = \"Authorized by Pat Example on 2026-12-01\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, state, scope
}

// Nothing is sent without the recipient in scope typed again exactly, or
// under --offline.
func TestMailTestSendRefusals(t *testing.T) {
	sink := newSMTPSink(t)
	cfg, _, scope := mailConfig(t, sink.ln.Addr().String())
	noRecipient := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(noRecipient, []byte("hosts = [\"localhost:1\"]\nstatement = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--config", cfg, "--recipient", "filter-test@client.example"},
		{"--config", cfg, "--authorize", noRecipient, "--recipient", "filter-test@client.example"},
		{"--config", cfg, "--authorize", scope},
		{"--config", cfg, "--authorize", scope, "--recipient", "someone-else@client.example"},
		{"--config", cfg, "--authorize", scope, "--recipient", "filter-test@client.example", "--offline"},
	} {
		if code, _, stderr := run(append([]string{"mailtest", "send"}, args...)...); code != ExitUsage || !strings.Contains(stderr, "nothing was sent") && !strings.Contains(stderr, "no message was sent") {
			t.Errorf("%v: exit %d\n%s", args, code, stderr)
		}
	}
	if conns, _ := sink.counts(); conns != 0 {
		t.Errorf("%d connections to the relay", conns)
	}
}

// A state directory that cannot hold the record stops the test before any
// message is sent, and a relay that refuses every message still leaves a
// record of the test.
func TestMailTestSendRecordsBeforeSending(t *testing.T) {
	sink := newSMTPSink(t)
	cfg, state, scope := mailConfig(t, sink.ln.Addr().String())
	if err := os.WriteFile(state, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("mailtest", "send", "--config", cfg, "--authorize", scope, "--recipient", "filter-test@client.example"); code != ExitUsage || !strings.Contains(stderr, "nothing was sent") {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if conns, _ := sink.counts(); conns != 0 {
		t.Fatalf("%d connections to the relay", conns)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	cfg, state, scope = mailConfig(t, closed)
	code, _, stderr := run("mailtest", "send", "--config", cfg, "--authorize", scope, "--recipient", "filter-test@client.example")
	if code != ExitError {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	dirs, _ := os.ReadDir(filepath.Join(state, "mailtests"))
	if len(dirs) != 1 || !strings.Contains(stderr, "Sending test "+dirs[0].Name()) {
		t.Fatalf("%d records; stderr:\n%s", len(dirs), stderr)
	}
	var m mailtest.Manifest
	b, _ := os.ReadFile(filepath.Join(state, "mailtests", dirs[0].Name(), "manifest.json"))
	if err := json.Unmarshal(b, &m); err != nil || len(m.Messages) != 6 || m.Messages[0].Accepted || m.Messages[0].Error == "" {
		t.Fatalf("manifest %+v (%v)", m, err)
	}
}

// The --json result of a send that went through fits its published schema.
func TestMailTestSendJSONFitsItsSchema(t *testing.T) {
	sink := newSMTPSink(t)
	cfg, _, scope := mailConfig(t, sink.ln.Addr().String())
	doc, stderr := runJSON(t, "mailtest", "send", "--config", cfg, "--authorize", scope, "--recipient", "filter-test@client.example")
	if doc.ExitCode != ExitOK || doc.Command != "mailtest send" {
		t.Fatalf("exit %d, command %q: %s", doc.ExitCode, doc.Command, stderr)
	}
	if errs := validate(loadSchema(t, "mailtest-send"), doc.Result, "$.result"); len(errs) > 0 {
		t.Fatalf("the result does not fit mailtest-send.schema.json:\n%s", strings.Join(errs, "\n"))
	}
	if msgs, _ := doc.Result.(map[string]any)["messages"].([]any); len(msgs) != 6 {
		t.Fatalf("%d messages in the result", len(msgs))
	}
}

func TestMailTestSendAndResults(t *testing.T) {
	sink := newSMTPSink(t)
	cfg, state, scope := mailConfig(t, sink.ln.Addr().String())
	code, stdout, stderr := run("mailtest", "send", "--config", cfg, "--authorize", scope, "--recipient", "filter-test@client.example")
	if code != ExitOK || !strings.Contains(stdout, "Sent 6 of 6") {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	_, rcpts := sink.counts()
	if len(rcpts) != 6 {
		t.Fatalf("recipients %v", rcpts)
	}
	for _, r := range rcpts {
		if r != "RCPT TO:<filter-test@client.example>" {
			t.Errorf("sent to %q", r)
		}
	}
	dirs, _ := os.ReadDir(filepath.Join(state, "mailtests"))
	if len(dirs) != 1 {
		t.Fatalf("%d manifests", len(dirs))
	}
	var m mailtest.Manifest
	b, _ := os.ReadFile(filepath.Join(state, "mailtests", dirs[0].Name(), "manifest.json"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	for i, test := range []string{"control", "eicar-zip"} {
		if err := os.WriteFile(filepath.Join(inbox, strconv.Itoa(i)+".eml"), []byte("X-Spackle-Test: "+mailtest.Marker(m.TestID, test)+"\r\n\r\nbody\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr = run("mailtest", "results", "latest", "--config", cfg, "--inbox", inbox)
	if code != ExitOK || !strings.Contains(stdout, "| EICAR test file inside a ZIP archive | `SPACKLE-MT-"+m.TestID+"-eicar-zip` | delivered | gap |") {
		t.Errorf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if code, _, _ := run("mailtest", "results", "nope", "--config", cfg, "--inbox", inbox); code != ExitUsage {
		t.Errorf("unknown test: exit %d", code)
	}
}
