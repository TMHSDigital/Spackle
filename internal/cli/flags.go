package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/report"
)

// globalFlags are the flags shared by the commands that run or render.
type globalFlags struct {
	configPath    string
	provider      string
	model         string
	baseURL       string
	budgetTokens  int
	budgetUSD     float64
	allowUnpriced bool
	maxFindings   int
	parallel      int
	offline       bool
	fix           bool
	noFix         bool
	pr            bool
	installDeps   bool
	authorize     string
	format        string
	out           string
	yes           bool
	failOn        string
	failOnConf    string
	exclude       listFlag
	baseline      string
	// fs is the flag set the flags were registered on, so load can tell a
	// flag given as false from one not given at all.
	fs *flag.FlagSet
}

// warnIgnored tells the operator which settings of a spackle.toml found in
// the working directory were not applied, and how to apply them.
func warnIgnored(w io.Writer, path string, ignored []string) {
	if len(ignored) == 0 {
		return
	}
	fmt.Fprintf(w, "spackle: %s was found in the working directory, which is often the code being scanned, so these settings in it were not applied: %s. Pass --config %s to use them.\n",
		path, strings.Join(ignored, ", "), path)
}

// dropRemoteModels removes the model and the stages whose provider always
// leaves the machine, and names what it removed.
func dropRemoteModels(cfg *config.Config) []string {
	remote := func(p string) bool { return p == "anthropic" || p == "openai" }
	var dropped []string
	if remote(cfg.Model.Provider) {
		dropped = append(dropped, "[model]")
		cfg.Model = config.Model{}
	}
	names := make([]string, 0, len(cfg.Stages))
	for name := range cfg.Stages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if remote(cfg.Stages[name].Provider) {
			dropped = append(dropped, "[stages."+name+"]")
			delete(cfg.Stages, name)
		}
	}
	return dropped
}

// listFlag collects the values of a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// flagGroup names a set of related flags. A command registers only the
// groups it reads, so a flag that would be ignored is refused as unknown
// (exit 2) instead of being accepted and doing nothing.
type flagGroup uint

const (
	flagsConfig   flagGroup = 1 << iota // --config
	flagsModel                          // --provider, --model, --base-url
	flagsBudget                         // --budget-tokens, --budget-usd, --allow-unpriced, --max-findings
	flagsOffline                        // --offline
	flagsFix                            // --fix, --no-fix
	flagsPR                             // --pr
	flagsScope                          // --authorize
	flagsOutput                         // --format, --out
	flagsYes                            // --yes
	flagsFailOn                         // --fail-on
	flagsExclude                        // --exclude
	flagsBaseline                       // --baseline, for scan only
	flagsParallel                       // --parallel, for scan only
	flagsDeps                           // --install-deps

	flagsAll = flagsConfig | flagsModel | flagsBudget | flagsOffline | flagsFix | flagsPR |
		flagsScope | flagsOutput | flagsYes | flagsFailOn | flagsExclude | flagsDeps
)

// register adds every shared flag. It is for commands that run a scan.
func (g *globalFlags) register(fs *flag.FlagSet) {
	g.registerGroups(fs, flagsAll|flagsBaseline|flagsParallel)
}

// registerGroups adds the flags of the given groups.
func (g *globalFlags) registerGroups(fs *flag.FlagSet, groups flagGroup) {
	g.fs = fs
	has := func(group flagGroup) bool { return groups&group != 0 }
	if has(flagsConfig) {
		fs.StringVar(&g.configPath, "config", "", "`file` to read instead of ./spackle.toml")
	}
	if has(flagsModel) {
		fs.StringVar(&g.provider, "provider", "", "model `provider`: anthropic, openai, openai-compatible, ollama or claude-code")
		fs.StringVar(&g.model, "model", "", "model `name` for the provider")
		fs.StringVar(&g.baseURL, "base-url", "", "endpoint `url` of the provider: required for openai-compatible, not used by claude-code, optional for the others")
	}
	if has(flagsBudget) {
		fs.IntVar(&g.budgetTokens, "budget-tokens", 0, "hard cap on total model `tokens` for the run")
		fs.Float64Var(&g.budgetUSD, "budget-usd", 0, "hard cap on model spend in `USD` for the run")
		fs.BoolVar(&g.allowUnpriced, "allow-unpriced", false, "with --yes, run a model that has no known price although a dollar cap is set; the dollar cap is then not enforced")
		fs.IntVar(&g.maxFindings, "max-findings", 0, "report at most `n` findings, highest severity first")
	}
	if has(flagsParallel) {
		fs.IntVar(&g.parallel, "parallel", 0, fmt.Sprintf("run up to `n` investigations of a code scan at once, 1 to %d (default 4)", config.MaxParallel))
	}
	if has(flagsOffline) {
		fs.BoolVar(&g.offline, "offline", false, "refuse any connection that would leave this machine")
	}
	if has(flagsFix) {
		fs.BoolVar(&g.fix, "fix", false, "write and verify fixes (the default)")
		fs.BoolVar(&g.noFix, "no-fix", false, "find and explain only; do not write fixes")
	}
	if has(flagsPR) {
		fs.BoolVar(&g.pr, "pr", false, "push the fix branch and open a pull request")
	}
	if has(flagsDeps) {
		fs.BoolVar(&g.installDeps, "install-deps", false, "install the target's declared dependencies for proofs, through a proxy that reaches only the package registries; proofs still run with no network")
	}
	if has(flagsScope) {
		fs.StringVar(&g.authorize, "authorize", "", "scope `file` that authorizes a live target")
	}
	if has(flagsOutput) {
		fs.StringVar(&g.format, "format", "", "report `formats`, comma separated: terminal, markdown, html, json, sarif, gitlab-sast, github, brief, brief-markdown")
		fs.StringVar(&g.out, "out", "", "`directory` to write reports into")
	}
	if has(flagsYes) {
		fs.BoolVar(&g.yes, "yes", false, "do not prompt; authorization and budgets must come from flags or config")
	}
	if has(flagsExclude) {
		fs.Var(&g.exclude, "exclude", "`glob` of paths not to scan, relative to the target; may be repeated")
	}
	if has(flagsBaseline) {
		fs.StringVar(&g.baseline, "baseline", "", "baseline `file` of accepted findings (written by spackle baseline); they are reported but do not fail the run")
	}
	if has(flagsFailOn) {
		fs.StringVar(&g.failOn, "fail-on", "", "lowest `severity` that makes the command exit 1: critical, high, medium, low or never; or kev, any finding whose CVE is in the CISA KEV catalog")
		fs.StringVar(&g.failOnConf, "fail-on-confidence", "", "lowest `confidence` a finding needs to count toward --fail-on: plausible (default, every finding), high or demonstrated")
	}
}

// setFlags names the flags given on the command line of fs.
func setFlags(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	if fs != nil {
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	}
	return set
}

// load reads the config file and applies the flags on top of it. When a
// spackle.toml found in the working directory had settings that are not
// taken from an untrusted file, it says so on w.
func (g *globalFlags) load(w io.Writer) (config.Config, error) {
	cfg, path, err := config.Load(g.configPath)
	if err != nil {
		return config.Config{}, err
	}
	warnIgnored(w, path, cfg.Ignored)
	if g.fix && g.noFix {
		return config.Config{}, fmt.Errorf("--fix and --no-fix were both given: choose one")
	}
	if g.provider != "" {
		// Choosing a provider on the command line replaces the configured
		// model wholesale, so a stale model name is never sent to it.
		if g.provider != cfg.Model.Provider {
			cfg.Model = config.Model{}
		}
		cfg.Model.Provider = g.provider
	}
	if g.model != "" {
		cfg.Model.Model = g.model
	}
	if g.baseURL != "" {
		cfg.Model.BaseURL = g.baseURL
	}
	if g.budgetTokens != 0 {
		cfg.Budget.Tokens = g.budgetTokens
	}
	if g.budgetUSD != 0 {
		cfg.Budget.USD = g.budgetUSD
		cfg.Budget.USDSet = true
	}
	// A boolean flag on the command line wins over the file either way, so
	// --offline=false turns off offline = true for one run (#309).
	given := setFlags(g.fs)
	if given["allow-unpriced"] {
		cfg.Budget.AllowUnpriced = g.allowUnpriced
	}
	if g.maxFindings != 0 {
		cfg.Budget.MaxFindings = g.maxFindings
	}
	if g.parallel != 0 {
		cfg.Budget.Parallel = g.parallel
	}
	if given["offline"] {
		cfg.Offline = g.offline
	}
	// A found spackle.toml is usually the code being scanned. Under
	// --offline its remote model would only be refused, which made every
	// offline scan of such a repository fail (the pre-commit hook among
	// them); its deterministic stages run instead.
	if g.offline && g.configPath == "" && path != "" && g.provider == "" {
		if dropped := dropRemoteModels(&cfg); len(dropped) > 0 {
			fmt.Fprintf(w, "spackle: --offline: the model in %s (%s) would send requests to another machine, so this run uses the deterministic stages only. Pass --config %s to make it an error instead.\n", path, strings.Join(dropped, ", "), path)
		}
	}
	if g.noFix {
		off := false
		cfg.Fix.Enabled = &off
	}
	if given["fix"] {
		on := g.fix
		cfg.Fix.Enabled = &on
	}
	if given["pr"] {
		cfg.Fix.PR = g.pr
	}
	if given["install-deps"] {
		cfg.Sandbox.InstallDependencies = g.installDeps
	}
	if cfg.Offline && cfg.Sandbox.InstallDependencies {
		return config.Config{}, fmt.Errorf("--offline and --install-deps (or install_dependencies in [sandbox]) were both given: installing dependencies downloads packages from the registries, which would leave this machine. Drop one of them")
	}
	cfg.Scan.Exclude = append(cfg.Scan.Exclude, g.exclude...)
	if g.baseline != "" {
		cfg.Scan.Baseline = g.baseline
	}
	if g.format != "" {
		cfg.Output.Formats = splitList(g.format)
	}
	if g.out != "" {
		cfg.Output.Dir = g.out
	}
	if g.failOn != "" {
		cfg.Output.FailOn = g.failOn
	}
	if g.failOnConf != "" {
		cfg.Output.FailOnConfidence = g.failOnConf
	}
	cfg.Output.Formats = report.Expand(cfg.Output.Formats)
	for _, f := range cfg.Output.Formats {
		if _, ok := report.Ext(f); !ok {
			return config.Config{}, fmt.Errorf("unknown report format %q: choose from %s", f, strings.Join(report.Formats(), ", "))
		}
	}
	if err := cfg.Validate(); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// wantColor reports whether ANSI color should be written to w: only to a
// real terminal, and never when NO_COLOR is set.
func wantColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		// The legacy console prints escape codes literally. Windows
		// Terminal and the VS Code terminal announce themselves.
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM_PROGRAM") != "" || os.Getenv("TERM") != ""
	}
	return true
}
