package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
)

// Shell completion (#316). Each script hands the words typed so far to the
// hidden "spackle __complete", which prints the possible next words, one
// per line, so the scripts stay small and always agree with the binary.
// The protocol: the first argument is "=" followed by the word being
// completed (so it is never empty, which Windows PowerShell 5.1 would drop),
// and the rest are the words before it, without "spackle".

const completeCmd = "__complete"

var completionScripts = map[string]string{
	"bash": `# bash completion for spackle. Load it with:
#   source <(spackle completion bash)
_spackle() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local IFS=$'\n'
  COMPREPLY=($(spackle __complete "=${cur}" "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null))
}
complete -o default -F _spackle spackle
`,
	"zsh": `#compdef spackle
# zsh completion for spackle. Load it with:
#   source <(spackle completion zsh)
_spackle() {
  local -a next
  next=("${(@f)$(spackle __complete "=${words[CURRENT]}" "${(@)words[2,CURRENT-1]}" 2>/dev/null)}")
  if (( ${#next} )) && [[ -n "${next[1]}" ]]; then
    compadd -- "${next[@]}"
  else
    _files
  fi
}
compdef _spackle spackle
`,
	"fish": `# fish completion for spackle. Load it with:
#   spackle completion fish | source
function __spackle_complete
    set -l words (commandline -opc)
    set -e words[1]
    set -l next (spackle __complete "="(commandline -ct) $words 2>/dev/null)
    if test (count $next) -gt 0
        printf '%s\n' $next
    else
        __fish_complete_path (commandline -ct)
    end
end
complete -c spackle -f -a '(__spackle_complete)'
`,
	"powershell": `# PowerShell completion for spackle. Load it with:
#   spackle completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName spackle, spackle.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $before = @($commandAst.CommandElements | Select-Object -Skip 1 |
        Where-Object { $_.Extent.EndOffset -lt $cursorPosition -or ($_.Extent.EndOffset -eq $cursorPosition -and $wordToComplete -eq '') } |
        ForEach-Object { $_.ToString() })
    $next = @(& spackle __complete "=$wordToComplete" @before 2>$null)
    foreach ($n in $next) {
        if ($n) { [System.Management.Automation.CompletionResult]::new($n, $n, 'ParameterValue', $n) }
    }
}
`,
}

func completionShells() []string {
	shells := make([]string, 0, len(completionScripts))
	for s := range completionScripts {
		shells = append(shells, s)
	}
	sort.Strings(shells)
	return shells
}

func runCompletion(env Env, args []string) int {
	fs := newFlagSet(env, "completion", "bash|zsh|fish|powershell",
		"Print a shell completion script for spackle. Load it with:\n"+
			"  bash:        source <(spackle completion bash)\n"+
			"  zsh:         source <(spackle completion zsh)\n"+
			"  fish:        spackle completion fish | source\n"+
			"  PowerShell:  spackle completion powershell | Out-String | Invoke-Expression\n"+
			"Put the line in the shell's startup file to load it in every session.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintf(env.Stderr, "spackle completion: name one shell: %s.\n", strings.Join(completionShells(), ", "))
		return ExitUsage
	}
	script, ok := completionScripts[pos[0]]
	if !ok {
		fmt.Fprintf(env.Stderr, "spackle completion: unknown shell %q: choose %s.\n", pos[0], strings.Join(completionShells(), ", "))
		return ExitUsage
	}
	env.setResult(struct {
		Shell  string `json:"shell"`
		Script string `json:"script"`
	}{pos[0], script})
	if !env.JSON {
		fmt.Fprint(env.Stdout, script)
	}
	return ExitOK
}

// runComplete answers a completion script: it prints the words that may
// come next and always exits 0, so a shell shows nothing rather than an
// error.
func runComplete(env Env, args []string) int {
	if len(args) == 0 || !strings.HasPrefix(args[0], "=") {
		return ExitOK
	}
	cur, before := strings.TrimPrefix(args[0], "="), args[1:]
	for _, w := range complete(before, cur) {
		fmt.Fprintln(env.Stdout, w)
	}
	return ExitOK
}

// complete lists the words that may follow before and start with cur.
func complete(before []string, cur string) []string {
	match := func(cands []string) []string {
		var out []string
		for _, c := range cands {
			if strings.HasPrefix(c, cur) {
				out = append(out, c)
			}
		}
		return out
	}
	if len(before) == 0 {
		names := []string{"help", "completion"}
		for _, c := range commands() {
			names = append(names, c.name)
		}
		sort.Strings(names)
		return match(slices.Compact(names))
	}
	cmd := before[0]
	if cmd == "help" {
		if len(before) == 1 {
			return complete(nil, cur)
		}
		return complete(before[1:2], cur)
	}
	if cmd == "completion" {
		if len(before) == 1 {
			return match(completionShells())
		}
		return nil
	}
	path := []string{cmd}
	if subs := subcommands[cmd]; len(before) > 1 && slices.Contains(subs, before[1]) {
		path = append(path, before[1])
	} else if len(before) == 1 && len(subs) > 0 && !strings.HasPrefix(cur, "-") {
		cands := slices.Clone(subs)
		return match(append(cands, positional(cmd, cur)...))
	}
	flags := commandFlags(path)
	if prev := before[len(before)-1]; strings.HasPrefix(prev, "-") && !strings.Contains(prev, "=") {
		name := strings.TrimLeft(prev, "-")
		if f, ok := flags[name]; ok && f.takesValue {
			return match(flagValues(path, name))
		}
	}
	if strings.HasPrefix(cur, "-") {
		var out []string
		for name := range flags {
			out = append(out, "--"+name)
		}
		sort.Strings(out)
		return match(out)
	}
	return match(positional(strings.Join(path, " "), cur))
}

type flagInfo struct{ takesValue bool }

// flagLine is one flag of a command's help: "  --name type   usage".
var flagLine = regexp.MustCompile(`^  --([a-z0-9-]+)( [a-z][a-z0-9-]*)?\s`)

// commandFlags reads the flags of a command from its own help, so the list
// is the one the command parses.
func commandFlags(path []string) map[string]flagInfo {
	var out bytes.Buffer
	env := Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard, NoInput: true}
	dispatch(env, append(slices.Clone(path), "--help"))
	flags := map[string]flagInfo{}
	for _, l := range strings.Split(out.String(), "\n") {
		if m := flagLine.FindStringSubmatch(l); m != nil {
			flags[m[1]] = flagInfo{takesValue: m[2] != ""}
		}
	}
	// Read by Main for every command; neither takes a value.
	flags["json"], flags["no-input"] = flagInfo{}, flagInfo{}
	return flags
}

// flagValues are the fixed values of a flag, or nil for a free value such
// as a path, which the shell then completes as a file.
func flagValues(path []string, name string) []string {
	switch name {
	case "fail-on":
		return []string{"critical", "high", "medium", "low", "never", "kev"}
	case "fail-on-confidence":
		return []string{"plausible", "high", "demonstrated"}
	case "diff-scope":
		return []string{"file", "lines"}
	case "events":
		return []string{"ndjson"}
	case "provider":
		return []string{config.ProviderAnthropic, config.ProviderOpenAI, config.ProviderOpenAICompatible, config.ProviderOllama, config.ProviderClaudeCode}
	case "format":
		switch path[0] {
		case "scan", "report", "debug", "m365":
			return report.Formats()
		}
		return []string{"text", "json"}
	}
	return nil
}

// positional completes the argument of a command that takes a run id.
func positional(cmd, cur string) []string {
	switch cmd {
	case "verify", "report", "baseline", "scorecard", "runs compare", "runs verify":
	default:
		return nil
	}
	if strings.HasPrefix(cur, "-") {
		return nil
	}
	ids := []string{"latest"}
	cfg, _, err := config.Load("")
	if err != nil {
		return ids
	}
	entries, err := os.ReadDir(engine.RunsDir(cfg.StateDir))
	if err != nil {
		return ids
	}
	for i := len(entries) - 1; i >= 0 && len(ids) <= 20; i-- {
		if entries[i].IsDir() {
			ids = append(ids, entries[i].Name())
		}
	}
	return ids
}
