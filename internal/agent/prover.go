package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/agent/tools"
	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/envelope"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// PoC is a proof of concept: files added to a copy of the target and the
// command that runs them inside the sandbox.
type PoC struct {
	Files       map[string]string `json:"files"`
	Command     []string          `json:"command"`
	Marker      string            `json:"marker"`
	Language    string            `json:"language"`
	Image       string            `json:"image"`
	Explanation string            `json:"explanation,omitempty"`
}

// ProofResult is the outcome of trying to demonstrate a finding.
type ProofResult struct {
	PoC          *PoC
	Demonstrated bool
	Output       string // redacted, clipped
	Isolation    string
	Reason       string // why it was not demonstrated
	Attempts     int
}

// Box runs things in the sandbox and accounts for them. The engine supplies
// it; it is the only way the prover and fixer can execute anything.
type Box struct {
	Runtime sandbox.Runtime
	Profile sandbox.Profile
	Budget  *budget.Budget
	Root    string
	// Exclude holds the operator's [scan] exclude patterns, which the copy of the target a
	// run sees leaves out. Nil means the patterns recorded for Root (walk.SetExcluded).
	Exclude []string
	// Record is called after every sandbox run so the engine can write the
	// ledger event and the evidence file.
	Record func(purpose string, spec sandbox.Spec, res sandbox.Result) error
	// Deps returns the installed dependencies to mount for runs in image,
	// or nil for none. Nil when the operator did not turn installs on.
	Deps func(ctx context.Context, image string) *sandbox.Deps
}

// deps returns the installed dependencies for image, or nil.
func (b *Box) deps(ctx context.Context, image string) *sandbox.Deps {
	if b.Deps == nil {
		return nil
	}
	return b.Deps(ctx, image)
}

// depsNote tells the model which dependencies a run in image can import,
// or returns "" when none are installed. It is Spackle's own text: it names
// only the manifest files, never their content.
func (b *Box) depsNote(ctx context.Context, image string) string {
	d := b.deps(ctx, image)
	if d == nil {
		return ""
	}
	return "\n\nThe target's declared dependencies (" + strings.Join(d.Manifests, " and ") +
		") are installed in the sandbox and can be imported. Nothing else can be installed."
}

// run executes one command against a copy of the target plus extra files.
func (b *Box) run(ctx context.Context, purpose, image string, cmd []string, files map[string]string) (sandbox.Result, error) {
	return b.Exec(ctx, purpose, image, cmd, files, "")
}

// Exec executes one command against a copy of sourceDir (the target when it
// is "") plus extra files. It is the one way to start a sandbox run: it
// counts the run against the sandbox cap, bounds it by the wall time that
// is left, and records it. A run stopped by the wall time cap returns an
// error wrapping budget.ErrExhausted.
func (b *Box) Exec(ctx context.Context, purpose, image string, cmd []string, files map[string]string, sourceDir string) (sandbox.Result, error) {
	if err := b.Budget.UseSandbox(); err != nil {
		return sandbox.Result{}, err
	}
	if sourceDir == "" {
		sourceDir = b.Root
	}
	exclude := b.Exclude
	if exclude == nil {
		exclude = walk.ExcludePatterns(b.Root)
	}
	spec := sandbox.Spec{Image: image, Cmd: cmd, SourceDir: sourceDir, Exclude: exclude, Files: files, Profile: b.Profile, Deps: b.deps(ctx, image)}
	// A sandbox run has its own timeout, but one that starts just under
	// the wall time cap must not outlive the run by that much.
	runCtx, cancel := context.WithTimeout(ctx, b.Budget.Remaining())
	res, err := b.Runtime.Run(runCtx, spec)
	overran := err != nil && runCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
	cancel()
	if overran {
		return res, fmt.Errorf("%w: the wall time cap was reached during a sandbox run, which was stopped", budget.ErrExhausted)
	}
	if err != nil {
		return res, err
	}
	if b.Record != nil {
		if rerr := b.Record(purpose, spec, res); rerr != nil {
			return res, rerr
		}
	}
	return res, nil
}

// pocPrefix is where a proof's files must live. A proof may add files; it
// may never replace a file of the target.
const pocPrefix = "spackle_poc"

// NewMarker returns the random token a proof must print to count as a
// demonstration. It is unguessable so that a proof cannot "succeed" by
// accident, for example by echoing a file that happens to contain it.
func NewMarker() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate proof marker: %w", err)
	}
	return "SPACKLE-PROOF-" + hex.EncodeToString(b[:]), nil
}

func proverSystem(s *envelope.Sealer) string {
	return roleFrame + "\n\n" + s.Preamble() + `

Your job in this step is to demonstrate one finding with a small proof of concept, so the owner
can see the flaw is real and can re-run the proof after fixing it. The proof runs inside an
isolated container against a copy of the owner's code: no network, no access to the host, a
read-only copy of the source, a time limit. Nothing it does can affect a real system.

Write the smallest proof that shows the flaw's effect and nothing more. Call the vulnerable
function or handler directly with a crafted input and assert the observable effect. Use a
harmless effect as evidence: a row the proof itself inserted being returned when it should not be,
a file the proof itself created being read through the traversal, a command that only prints a
fixed word. Do not write anything that would be useful outside this demonstration: no reverse
shells, no persistence, no data exfiltration, no scanning.

Constraints, enforced by the tool that runs your proof:
- Every file you add must be inside a new directory named spackle_poc/, or be named
  spackle_poc_test.go (for Go, placed in the package directory it tests). You cannot replace
  existing files.
- The command is a program and its arguments, not a shell line. Python targets: python. Go
  targets: go (for example ["go","test","-run","TestSpacklePoC","./pkg/..."]). JavaScript and
  TypeScript targets: node. PHP targets: php (for example ["php","spackle_poc/poc.php"]). To
  reach a PHP script as a request would, the proof can set $_GET, $_POST or $_SERVER and include
  the script, or start PHP's built-in server with proc_open(["php","-S","127.0.0.1:8099","-t",
  "<docroot>"]) and request it over the loopback address, which the sandbox allows.
- Only the standard library and what is already in the repository are available, plus the
  target's declared dependencies when the task says they are installed. Nothing else can be
  installed.
- The proof must print the exact marker you are given, and only after it has asserted that the
  flaw's effect happened. It must exit 0 when the flaw is demonstrated and non-zero otherwise.
  If the flaw is not there, the proof must fail without printing the marker.

Reply with one JSON object and nothing else.
If you can write a proof:
{"can_prove":true,"files":{"spackle_poc/poc.py":"file content"},"command":["python","spackle_poc/poc.py"],
 "explanation":"what the proof does and which observation shows the flaw"}
If a proof is not possible in this environment (it needs a network service, a database server,
packages that are not installed, or a running deployment):
{"can_prove":false,"reason":"what is missing"}`
}

type proverReply struct {
	CanProve    bool              `json:"can_prove"`
	Reason      string            `json:"reason"`
	Files       map[string]string `json:"files"`
	Command     []string          `json:"command"`
	Explanation string            `json:"explanation"`
}

// validatePoC checks a model-written proof before anything is run.
func validatePoC(root, language string, reply proverReply) (map[string]string, []string, error) {
	if len(reply.Files) == 0 {
		return nil, nil, errors.New("the proof has no files")
	}
	if len(reply.Files) > 4 {
		return nil, nil, fmt.Errorf("the proof has %d files; at most 4 are allowed", len(reply.Files))
	}
	files := map[string]string{}
	for name, content := range reply.Files {
		clean, err := CheckProofFile(name)
		if err != nil {
			return nil, nil, err
		}
		if len(content) > 64<<10 {
			return nil, nil, fmt.Errorf("proof file %q is larger than 64 KiB", name)
		}
		// A proof adds files. If the path already exists in the target the
		// proof would be replacing the owner's code.
		if _, err := walk.Resolve(root, clean); err == nil {
			return nil, nil, fmt.Errorf("proof file %q already exists in the target; a proof may only add files", name)
		}
		files[clean] = content
	}
	if err := CheckProofCommand(language, reply.Command); err != nil {
		return nil, nil, err
	}
	return files, reply.Command, nil
}

// CheckProofFile checks the name of one proof file and returns it cleaned:
// a relative path inside spackle_poc/, or a file named spackle_poc_test.go.
// A stored proof is held to it again before spackle verify runs it.
func CheckProofFile(name string) (string, error) {
	clean := path.Clean(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/"))
	base := path.Base(clean)
	inDir := strings.HasPrefix(clean, pocPrefix+"/")
	if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") || strings.Contains(clean, ":") {
		return "", fmt.Errorf("proof file %q is not a relative path inside the project", name)
	}
	if !inDir && base != "spackle_poc_test.go" {
		return "", fmt.Errorf("proof file %q must be inside %s/ or be named spackle_poc_test.go", name, pocPrefix)
	}
	return clean, nil
}

// CheckProofCommand checks the command of a proof: 1 to 16 arguments, the
// first a program the language table allows, with no control characters.
// There is no shell: a proof is one program run with an argument vector.
func CheckProofCommand(language string, cmd []string) error {
	if len(cmd) == 0 || len(cmd) > 16 {
		return errors.New("the command must have between 1 and 16 arguments")
	}
	proofLang, _ := lang.Lookup(language)
	allowed := proofLang.Programs
	if !containsStr(allowed, cmd[0]) {
		return fmt.Errorf("the command must start with one of %v for a %s target, not %q", allowed, language, cmd[0])
	}
	for _, arg := range cmd {
		if strings.ContainsAny(arg, "\x00\n\r") || len(arg) > 400 {
			return errors.New("a command argument contains a control character or is too long")
		}
	}
	return nil
}

// Prove asks the model for a proof of concept and runs it in the sandbox. A
// proof that fails is sent back once with its output. The finding counts as
// demonstrated only when the run exits 0 and prints the marker.
func Prove(ctx context.Context, r *Runner, parent int64, sealer *envelope.Sealer, reg *tools.Registry, box *Box, language, image string, f finding.Finding) (ProofResult, error) {
	res := ProofResult{Isolation: box.Profile.WithDefaults().Summary()}
	marker, err := NewMarker()
	if err != nil {
		return res, err
	}
	brief := map[string]any{
		"title": f.Title, "class": f.Class, "location": f.Location.String(), "description": f.Flaw.Description,
		"flow": f.Flaw.Flow, "attack_steps": f.Exploitation.Steps, "language": language,
		"marker_to_print_on_success": marker,
	}
	raw, err := json.MarshalIndent(brief, "", " ")
	if err != nil {
		return res, err
	}
	again := sealer.Wrap("finding to demonstrate", string(raw))
	return attemptPoC(ctx, r, parent, sealer, reg, box, language, image, marker, res, pocSpec{
		purpose:  "poc",
		system:   proverSystem(sealer),
		first:    "Write a proof of concept for this finding." + box.depsNote(ctx, image) + "\n\n" + again,
		again:    again,
		noun:     "proof",
		cannot:   "A proof could not be run in the sandbox: ",
		notShown: "did not show the flaw",
		retry:    "Your proof ran but did not demonstrate the flaw. ",
		advice:   "If the proof was wrong, fix it and reply again in the same JSON format. If the output shows the flaw is not actually present, reply with can_prove false and say so.",
		decode: func(text string) (bool, proverReply, error) {
			var reply proverReply
			err := decodeReply(text, &reply)
			return reply.CanProve, reply, err
		},
	})
}

// pocSpec is everything that differs between proving a finding and
// reproducing an issue. Both ask the model for a few files and one command,
// run them in the sandbox and judge the run by the marker.
type pocSpec struct {
	purpose string // names the sandbox run in the ledger: "poc" or "repro"
	system  string
	first   string // the first prompt
	again   string // the task, repeated after an attempt that failed
	noun    string // "proof" or "reproduction"
	// cannot starts the reason when the model says it cannot do the task.
	cannot string
	// notShown ends the reason for a run without the marker.
	notShown string
	// retry starts the prompt after a run that did not succeed, and advice
	// tells the model how to answer it.
	retry, advice string
	// decode reads the model's reply. ok is the model's own claim that it
	// can do the task; it never decides the outcome.
	decode func(text string) (ok bool, reply proverReply, err error)
}

// attemptPoC is the loop behind Prove and Reproduce. The model writes the
// files and the command, they are checked before anything runs, and the run
// is judged by JudgeProof alone. An attempt that fails is sent back once
// with the reason and its output. res arrives with its isolation set.
func attemptPoC(ctx context.Context, r *Runner, parent int64, sealer *envelope.Sealer, reg *tools.Registry, box *Box,
	language, image, marker string, res ProofResult, spec pocSpec) (ProofResult, error) {
	user := spec.first
	for attempt := 1; attempt <= 2; attempt++ {
		res.Attempts = attempt
		out, err := r.Run(ctx, parent, spec.system, user, reg)
		if err != nil {
			return res, err
		}
		if out.Stopped == StopRefusal || out.Stopped == StopTruncated {
			res.Reason = "The model did not produce a " + spec.noun + " (" + out.Stopped + ")."
			return res, nil
		}
		ok, reply, derr := spec.decode(out.Text)
		if derr != nil {
			res.Reason = "The " + spec.noun + " could not be parsed: " + derr.Error()
			return res, nil
		}
		if !ok {
			res.Reason = spec.cannot + textx.Clip(strings.TrimSpace(reply.Reason), 400)
			return res, nil
		}
		files, cmd, verr := validatePoC(box.Root, language, reply)
		if verr != nil {
			res.Reason = "The " + spec.noun + " was rejected before running: " + verr.Error()
			if attempt == 2 {
				return res, nil
			}
			user = "Your " + spec.noun + " was rejected before running: " + verr.Error() + "\nFix that and reply again in the same JSON format.\n\n" + spec.again
			continue
		}
		run, rerr := box.run(ctx, spec.purpose, image, cmd, files)
		if rerr != nil {
			return res, rerr
		}
		output, _ := redact.Apply(strings.TrimSpace(run.Stdout + "\n" + run.Stderr))
		res.Output = textx.Clip(output, 4000)
		res.PoC = &PoC{Files: files, Command: cmd, Marker: marker, Language: language, Image: image, Explanation: textx.Clip(reply.Explanation, 800)}
		if JudgeProof(run, marker) == ProofSucceeded {
			res.Demonstrated = true
			res.Reason = ""
			return res, nil
		}
		switch {
		case run.TimedOut:
			res.Reason = "The " + spec.noun + " timed out."
		case strings.Contains(run.Stdout+run.Stderr, marker):
			res.Reason = fmt.Sprintf("The %s printed the marker but exited with code %d.", spec.noun, run.ExitCode)
		default:
			res.Reason = fmt.Sprintf("The %s ran (exit code %d) and %s.", spec.noun, run.ExitCode, spec.notShown)
		}
		if attempt == 2 {
			return res, nil
		}
		user = spec.retry + res.Reason + " Its output was:\n" +
			sealer.Wrap(spec.noun+" output", textx.Clip(output, 3000)) +
			"\n\n" + spec.advice + "\n\n" + spec.again
	}
	return res, nil
}

// SortedFiles returns the proof's file names in a stable order.
func (p *PoC) SortedFiles() []string {
	names := make([]string, 0, len(p.Files))
	for n := range p.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
