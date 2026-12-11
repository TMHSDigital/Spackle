package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/mailtest"
)

// mailNow is the clock of the mail filter test; tests replace it.
var mailNow = time.Now

func runMailTest(env Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "send":
			return runMailTestSend(env, args[1:])
		case "results":
			return runMailTestResults(env, args[1:])
		}
	}
	fs := newFlagSet(env, "mailtest", "send|results", "Test whether a client's mail filter stops spoofed mail, lookalike senders, test malware and phishing\nlinks. \"spackle mailtest send\" sends the fixed set of harmless test messages to the one recipient the\nscope names; \"spackle mailtest results\" reads the messages the client exported.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle mailtest: unknown subcommand %q: use send or results.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle mailtest: name a subcommand: send or results.")
	}
	return ExitUsage
}

func mailTestDir(cfg config.Config) string { return filepath.Join(cfg.StateDir, "mailtests") }

// sendResult is the JSON result of mailtest send.
type sendResult struct {
	TestID   string          `json:"test_id"`
	Manifest string          `json:"manifest"`
	Messages []mailtest.Sent `json:"messages"`
}

func runMailTestSend(env Env, args []string) int {
	fs := newFlagSet(env, "mailtest send", "", "Send the fixed set of harmless test messages (a plain control, a spoof of the client's own domain, a\ndisplay-name mismatch, a lookalike sender, the EICAR test file plain and zipped, and links to Google\nSafe Browsing's test pages) to the mail_test_recipient of the scope, through the relay in [mailtest].\nThe recipient must be typed again to confirm, or given with --recipient. Tell the client's IT in\nwriting first. Refused with --offline.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline)
	scopeFile := fs.String("authorize", "", "scope `file` with mail_test_recipient and statement (default: the [scope] of the config)")
	confirm := fs.String("recipient", "", "the recipient `address`, typed again: it must equal mail_test_recipient exactly (asked for on a terminal when not given)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintln(env.Stderr, "spackle mailtest send: takes no arguments; the recipient comes from the scope.")
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest send: %v\n", err)
		return ExitUsage
	}
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "spackle mailtest send: "+format+"\n", a...)
		return ExitUsage
	}
	if cfg.Offline {
		return refuse("--offline forbids sending mail; nothing was sent.")
	}
	scope := cfg.Scope
	if *scopeFile != "" {
		if scope, err = authz.LoadScopeFile(*scopeFile); err != nil {
			return refuse("%v", err)
		}
	}
	recipient := strings.TrimSpace(scope.MailTestRecipient)
	if recipient == "" {
		return refuse("the scope names no mail_test_recipient, so nothing was sent. Add the one address the client set aside for the test to the --authorize scope file.")
	}
	if strings.TrimSpace(scope.Statement) == "" {
		return refuse("the scope has no statement; every test message quotes it, so the recipient's IT can see who authorized the test. Add statement = \"...\" to the scope file.")
	}
	if cfg.MailTest.Relay == "" || cfg.MailTest.From == "" {
		return refuse("set [mailtest] relay (host:port) and from (your own sender address on that relay) in spackle.toml; nothing was sent.")
	}
	typed := *confirm
	if typed == "" {
		if !env.interactive() {
			return refuse("type the recipient again with --recipient %s to confirm; nothing was sent.", recipient)
		}
		fmt.Fprintf(env.Stderr, "About to send %d test messages through %s to the recipient in scope.\nHave you told the client's IT in writing? Type the recipient address to confirm: ", len(mailtest.Tests), cfg.MailTest.Relay)
		line, _ := bufio.NewReader(env.Stdin).ReadString('\n')
		typed = strings.TrimSpace(line)
	}
	if typed != recipient {
		return refuse("%v", mailtest.ErrNoRecipient)
	}
	now := mailNow()
	p := mailtest.Params{TestID: mailtest.NewTestID(), Recipient: recipient, From: cfg.MailTest.From, Lookalike: scope.MailTestLookalike, Statement: scope.Statement, Now: now}
	msgs := mailtest.Build(p)
	relay := mailtest.Relay{Addr: cfg.MailTest.Relay}
	if k := cfg.MailTest.UsernameEnv; k != "" {
		relay.Username = os.Getenv(k)
	}
	if k := cfg.MailTest.PasswordEnv; k != "" {
		relay.Password = os.Getenv(k)
	}
	sent, err := mailtest.Send(context.Background(), relay, recipient, typed, msgs, mailNow)
	if err != nil {
		return refuse("%v", err)
	}
	dir := filepath.Join(mailTestDir(cfg), p.TestID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest send: %v\n", err)
		return ExitError
	}
	m := mailtest.Manifest{TestID: p.TestID, Recipient: recipient, Relay: cfg.MailTest.Relay, SentAt: now.UTC().Truncate(time.Second), Messages: sent}
	b, _ := json.MarshalIndent(m, "", "  ")
	manifest := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifest, append(b, '\n'), 0o600); err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest send: %v\n", err)
		return ExitError
	}
	accepted := 0
	for _, s := range sent {
		if s.Accepted {
			accepted++
		} else {
			fmt.Fprintf(env.Stderr, "Not accepted by the relay: %s: %s\n", s.Test, s.Error)
		}
	}
	env.setResult(sendResult{TestID: p.TestID, Manifest: filepath.ToSlash(manifest), Messages: sent})
	fmt.Fprintf(env.human(), "Sent %d of %d test messages to %s as test %s.\nWhen they have had time to arrive (an hour is enough), ask the client to export every message whose subject\nhas \"Spackle mail filter test %s\", from the inbox and from junk, as .eml files, then run:\n  spackle mailtest results %s --inbox <folder> --junk <folder>\n", accepted, len(sent), recipient, p.TestID, p.TestID, p.TestID)
	if accepted == 0 {
		return ExitError
	}
	return ExitOK
}

func runMailTestResults(env Env, args []string) int {
	fs := newFlagSet(env, "mailtest results", "<test id|latest>", "Read the test messages the client exported from the inbox and junk folder (.eml files, or any text\nexport that keeps the headers) and report, for each test, whether it was delivered, sent to junk or\nnot received, with the filter setting that closes each gap.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	var inbox, junk listFlag
	fs.Var(&inbox, "inbox", "`path` of messages found in the inbox (a file or a folder); may be repeated")
	fs.Var(&junk, "junk", "`path` of messages found in the junk or spam folder; may be repeated")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 || (len(inbox) == 0 && len(junk) == 0) {
		fmt.Fprintln(env.Stderr, "spackle mailtest results: give the test id (or latest) and --inbox and --junk with the exported messages.")
		return ExitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: %v\n", err)
		return ExitUsage
	}
	id := pos[0]
	if id == "latest" {
		entries, _ := os.ReadDir(mailTestDir(cfg))
		var newest time.Time
		id = ""
		for _, e := range entries {
			if fi, err := e.Info(); err == nil && e.IsDir() && fi.ModTime().After(newest) {
				newest, id = fi.ModTime(), e.Name()
			}
		}
	}
	if id == "" || strings.ContainsAny(id, `/\.`) {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: no such test %q\n", pos[0])
		return ExitUsage
	}
	raw, err := os.ReadFile(filepath.Join(mailTestDir(cfg), id, "manifest.json")) //nolint:gosec // id is a single path element under the state directory, checked above
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: no test %s was sent from this state directory: %v\n", id, err)
		return ExitUsage
	}
	var m mailtest.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: %v\n", err)
		return ExitError
	}
	r, err := mailtest.Judge(m, inbox, junk)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle mailtest results: %v\n", err)
		return ExitUsage
	}
	env.setResult(r)
	body := []byte(mailtest.Markdown(r))
	if *format == "json" {
		b, _ := json.MarshalIndent(r, "", "  ")
		body = append(b, '\n') //nolint:gocritic // the JSON replaces the Markdown body
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle mailtest results: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the results to %s: %s\n", filepath.ToSlash(*out), r.Summary)
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}
