package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/ad"
	"github.com/TMHSDigital/spackle/internal/pwaudit"
	"github.com/TMHSDigital/spackle/internal/textx"
)

func runADPasswords(env Env, args []string) int {
	fs := newFlagSet(env, "ad passwords", "<hash export>", "Audit the password quality of a domain from a hash export made with an established tool: impacket\nsecretsdump (domain\\user:rid:lm:nt:::) or DSInternals Get-ADDBAccount (-View PWDump or HashcatNT).\nReports empty, shared, breached and weak passwords, passwords equal to the account name, and stored\nLM hashes, as counts and account names; no hash or password is written. Every run needs the consent\nrecord: --authorized-by, --authorization-date and --domain.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	by := fs.String("authorized-by", "", "`who` authorized the audit, for example \"Pat Example, IT Director\" (required)")
	date := fs.String("authorization-date", "", "`date` of the authorization, YYYY-MM-DD (required)")
	domain := fs.String("domain", "", "the `domain` the authorization covers (required)")
	breached := fs.String("breached", "", "Have I Been Pwned NTLM `file`, ordered by hash; searched in place, never loaded or sent anywhere")
	var words listFlag
	fs.Var(&words, "word", "an organization `word` (its name, town, product) to try with common suffixes and years; may be repeated")
	wordlist := fs.String("wordlist", "", "`file` of more weak passwords to try, one per line")
	adExport := fs.String("ad", "", "BloodHound or LDIF `export` (as for spackle ad review), to call out privileged accounts")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle ad passwords: give one hash export file.")
		return ExitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	now := adNow()
	consent := pwaudit.Consent{AuthorizedBy: strings.TrimSpace(*by), Date: strings.TrimSpace(*date), Domain: strings.TrimSpace(*domain), RecordedAt: now.UTC().Truncate(1e9)}
	if err := consent.Check(now); err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitUsage
	}
	opts := pwaudit.Options{Breached: *breached, Words: words, Now: now, Privileged: map[string]bool{}}
	if *wordlist != "" {
		// Read whole and decoded like the hash export: Notepad and Windows
		// PowerShell 5.1 write a byte order mark or UTF-16, and a line
		// scanner would stop quietly at a very long line.
		raw, err := os.ReadFile(*wordlist)
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
			return ExitUsage
		}
		for _, line := range strings.Split(string(textx.DecodeBOM(raw)), "\n") {
			if w := strings.TrimSpace(line); w != "" {
				opts.Extra = append(opts.Extra, w)
			}
		}
	}
	if *adExport != "" {
		d, _, err := ad.Load([]string{*adExport})
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad passwords: --ad: %v\n", err)
			return ExitUsage
		}
		opts.Privileged = ad.PrivilegedAccounts(d)
	}
	f, err := os.Open(pos[0])
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitUsage
	}
	export, err := pwaudit.Load(f)
	_ = f.Close()
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitUsage
	}
	r, err := pwaudit.Audit(export, consent, opts)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitUsage
	}
	// The consent record is kept for every run, with the counts and no
	// hash or account name.
	dir, err := newAuditDir(filepath.Join(cfg.StateDir, "password-audits"), now.UTC().Format("20060102-150405"))
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitError
	}
	ignoreState(env, cfg)
	counts := map[string]any{}
	for _, c := range r.Categories {
		if c.Assessed {
			counts[c.Check] = c.Count
		} else {
			counts[c.Check] = "not assessed"
		}
	}
	rec, _ := json.MarshalIndent(map[string]any{"consent": consent, "source": filepath.Base(pos[0]), "accounts": r.Accounts, "counts": counts}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "consent.json"), append(rec, '\n'), 0o600); err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(env.Stderr, "Recorded the consent for this audit in %s. Delete the hash export when you are done with it.\n", filepath.ToSlash(filepath.Join(dir, "consent.json")))
	env.setResult(r)
	body := []byte(pwaudit.Markdown(r))
	if *format == "json" {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
			return ExitError
		}
		body = append(b, '\n') //nolint:gocritic // the JSON replaces the Markdown body
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad passwords: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the password audit to %s.\n", filepath.ToSlash(*out))
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}

// newAuditDir creates a new folder for one audit's consent record under
// parent, named by stamp. A second audit in the same second gets a
// numbered folder instead of overwriting the first one's record.
func newAuditDir(parent, stamp string) (string, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	for i := 1; i < 1000; i++ {
		name := stamp
		if i > 1 {
			name = fmt.Sprintf("%s-%d", stamp, i)
		}
		dir := filepath.Join(parent, name)
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("too many password audits started at %s", stamp)
}
