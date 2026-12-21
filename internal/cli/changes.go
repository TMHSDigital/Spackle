package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/sshsig"
	"github.com/TMHSDigital/spackle/internal/version"
)

const (
	// notifyTimeout bounds the one request that posts a change report.
	notifyTimeout = 30 * time.Second
	// notifyListLimit is how many findings of each group the message text
	// of a notification lists; the attached report has all of them.
	notifyListLimit = 20
)

// changePlan is what scan --compare-to was asked to do, checked before the
// scan starts so a mistake does not cost a scan.
type changePlan struct {
	// olderDir is the run to compare with when it was named by id. It is
	// empty for "latest", which is chosen after the scan from earlier.
	olderDir string
	// earlier holds the runs that existed before the scan, newest first.
	earlier []string
	// notifyFile gets the Markdown change report (--notify).
	notifyFile string
	// hook is where the change report is posted, or nil. hookEnv is the
	// variable that named it: the address itself is never printed.
	hook    *url.URL
	hookEnv string
}

// planChanges checks --compare-to and --notify against the configuration.
// It returns nil when no change report was asked for.
func planChanges(cfg config.Config, compareTo, notifyFile string, diffScan, dryRun bool, stderr io.Writer) (*changePlan, error) {
	if compareTo == "" {
		if notifyFile != "" {
			return nil, errors.New("--notify writes the change report of --compare-to, which is not set. Add --compare-to latest (or a run id)")
		}
		return nil, nil
	}
	if diffScan {
		return nil, errors.New("--compare-to cannot be used with --since, --changed or --staged: such a scan reports only on changed files, so every finding elsewhere would be listed as fixed. Compare full scans")
	}
	if dryRun {
		return nil, errors.New("--compare-to cannot be used with --dry-run: a dry run stores no run to compare")
	}
	p := &changePlan{notifyFile: notifyFile}
	if compareTo == "latest" {
		names, err := report.RunNames(engine.RunsDir(cfg.StateDir))
		if err != nil {
			return nil, err
		}
		p.earlier = names
	} else {
		dir, err := engine.ResolveRun(cfg.StateDir, compareTo)
		if err != nil {
			return nil, err
		}
		p.olderDir = dir
	}
	if name := cfg.Output.NotifyURLEnv; name != "" {
		if cfg.Offline {
			fmt.Fprintf(stderr, "Note: --offline is set, so the change report is not posted to the address in $%s.\n", name)
			return p, nil
		}
		hook, err := notifyURL(os.Getenv(name))
		if err != nil {
			return nil, fmt.Errorf("[output] notify_url_env names $%s, %w", name, err)
		}
		p.hook, p.hookEnv = hook, name
	}
	return p, nil
}

// notifyURL checks the address a change report is posted to. It must be
// https, or http to this machine. Its errors never repeat the value: such
// an address usually holds a token.
func notifyURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("which is not set. Set it to the https address that receives the change report, or remove notify_url_env")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("which does not hold a web address. Set it to an https address")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("which holds an http address that is not on this machine. The change report would cross the network unencrypted: use https")
		}
	default:
		return nil, errors.New("which does not hold an http or https address. Set it to an https address")
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// olderRun returns the directory of the run to compare with, or "" when
// "latest" was asked for and no earlier run scanned the same target.
func (p *changePlan) olderRun(cfg config.Config, run report.Run) string {
	if p.olderDir != "" {
		return p.olderDir
	}
	for _, name := range p.earlier {
		dir := filepath.Join(engine.RunsDir(cfg.StateDir), name)
		// A resumed scan is stored under the id it had before.
		if s, err := report.SummaryOf(dir); err == nil && s.Target == run.Target && s.RunID != run.ID {
			return dir
		}
	}
	return ""
}

// reportChanges compares the finished scan with the earlier run and writes
// the change report: beside the run's reports, into --out when it is set,
// to the --notify file, and to the configured address when something
// changed.
func reportChanges(ctx context.Context, env Env, cfg config.Config, p *changePlan, run report.Run, runDir string, signer *sshsig.Signer) error {
	olderDir := p.olderRun(cfg, run)
	if olderDir == "" {
		fmt.Fprintln(env.Stderr, "No earlier run of this target is stored, so there is nothing to compare with yet. The next scan with --compare-to latest is compared with this one.")
		return nil
	}
	older, err := report.Load(olderDir)
	if err != nil {
		return fmt.Errorf("read the run to compare with: %w", err)
	}
	ch := report.NewChanges(older, run, engine.SourceReader(run.TargetPath))

	dirs := []string{report.OutputDir(runDir)}
	if cfg.Output.Dir != "" {
		dirs = append(dirs, cfg.Output.Dir)
	}
	for _, dir := range dirs {
		for _, ext := range report.ChangesFormats {
			path := filepath.Join(dir, "changes."+ext)
			if err := writeChanges(path, ext, ch); err != nil {
				return err
			}
			if signer != nil {
				if err := signer.SignFile(path); err != nil {
					return err
				}
			}
		}
	}
	fmt.Fprintf(env.Stderr, "\n%s", ch.Text(notifyListLimit))
	fmt.Fprintf(env.Stderr, "Wrote %s\n", report.ChangesFile(runDir, "md"))
	if p.notifyFile != "" {
		if err := writeChanges(p.notifyFile, "md", ch); err != nil {
			return err
		}
		fmt.Fprintf(env.Stderr, "Wrote %s\n", p.notifyFile)
	}
	if p.hook == nil {
		return nil
	}
	if !ch.Any() {
		fmt.Fprintf(env.Stderr, "Nothing changed, so nothing was posted to the address in $%s.\n", p.hookEnv)
		return nil
	}
	if err := postChanges(ctx, p.hook, ch); err != nil {
		return fmt.Errorf("post the change report to the address in $%s: %w", p.hookEnv, err)
	}
	fmt.Fprintf(env.Stderr, "Posted the change report to the address in $%s.\n", p.hookEnv)
	return nil
}

func writeChanges(path, ext string, ch report.Changes) error {
	var buf bytes.Buffer
	if err := report.RenderChanges(ext, ch, &buf); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// notifySchema is the format of the notification body;
// docs/schema/notify.schema.json describes it.
const notifySchema = "spackle.notify/v1"

// notification is the JSON document posted to the configured address.
type notification struct {
	// Schema names the format of the body: notifySchema.
	Schema string `json:"schema"`
	// Text is the change report as plain lines, for receivers that show
	// a message.
	Text string `json:"text"`
	// Changes is the whole change report, as changes.json holds it.
	Changes report.Changes `json:"changes"`
}

// postChanges sends the change report in one POST request. A redirect is
// not followed, so the report goes to the configured address or nowhere.
// An error never holds the address.
func postChanges(ctx context.Context, hook *url.URL, ch report.Changes) error {
	body, err := json.Marshal(notification{Schema: notifySchema, Text: ch.Text(notifyListLimit), Changes: ch})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("the address cannot be used for a request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "spackle/"+version.Version)
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		// A *url.Error prints the address; keep only what went wrong.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return fmt.Errorf("%w. Check the address and the network, then send the report in the run's reports directory by hand", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %s. Check that the address is current and accepts a JSON POST", resp.Status)
	}
	return nil
}
