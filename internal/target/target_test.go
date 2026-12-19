package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	dir := t.TempDir()
	hostLike := filepath.Join(dir, "example.com")
	if err := os.Mkdir(hostLike, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		arg  string
		kind Kind
	}{
		{dir, KindPath},
		{hostLike, KindPath},
		{"https://github.com/TMHSDigital/Spackle", KindGit},
		{"https://github.com/TMHSDigital/Spackle.git", KindGit},
		{"https://git.example.test/team/app.git", KindGit},
		{"git@github.com:TMHSDigital/Spackle.git", KindGit},
		{"ssh://git@example.test/app.git", KindGit},
		{"http://localhost:8081", KindURL},
		{"https://staging.example.test/app", KindURL},
		{"https://github.com/TMHSDigital/Spackle/issues", KindURL},
		{"HTTP://127.0.0.1:8081/", KindURL},
	}
	for _, tc := range cases {
		got, err := Classify(tc.arg)
		if err != nil {
			t.Errorf("Classify(%q): %v", tc.arg, err)
			continue
		}
		if got.Kind != tc.kind {
			t.Errorf("Classify(%q) = %s, want %s", tc.arg, got.Kind, tc.kind)
		}
		if got.Live() != (tc.kind == KindURL) {
			t.Errorf("Classify(%q).Live() = %v", tc.arg, got.Live())
		}
	}
}

func TestClassifyEmptyIsCurrentDirectory(t *testing.T) {
	got, err := Classify("  ")
	if err != nil || got.Kind != KindPath || got.Raw != "." {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestClassifyRefusesToGuessBareHosts(t *testing.T) {
	for _, arg := range []string{"staging.example.test", "localhost:8081", "10.0.0.5"} {
		_, err := Classify(arg)
		if err == nil || !strings.Contains(err.Error(), "full URL") {
			t.Errorf("Classify(%q) = %v, want an error asking for a full URL", arg, err)
		}
	}
}

func TestClassifyErrors(t *testing.T) {
	for arg, want := range map[string]string{
		"./definitely/not/here": "does not exist",
		"ftp://example.test/x":  "not supported",
		"http://":               "not a valid URL",
	} {
		_, err := Classify(arg)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Classify(%q) = %v, want error containing %q", arg, err, want)
		}
	}
}

func TestDisplayStripsCredentials(t *testing.T) {
	got, err := Classify("https://user:hunter2@staging.example.test/app")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Display, "hunter2") || strings.Contains(got.Display, "user") {
		t.Fatalf("Display leaks credentials: %s", got.Display)
	}
	// A password with a raw "/" makes the URL unparsable; it is still
	// removed from what is shown.
	if got := stripCreds("http://user:a/bhunter2@host/x.git"); strings.Contains(got, "hunter2") || got != "http://host/x.git" {
		t.Fatalf("stripCreds = %q", got)
	}
}

func TestForgeRepositoryURLs(t *testing.T) {
	cases := map[string]Kind{
		"https://gitlab.com/group/project":                KindGit,
		"https://gitlab.com/group/subgroup/project":       KindGit,
		"https://gitlab.com/group/sub/deeper/project/":    KindGit,
		"https://gitlab.com/group/project/-/issues/3":     KindURL,
		"https://gitlab.com/group":                        KindURL,
		"https://github.com/owner/repo":                   KindGit,
		"https://github.com/owner/repo/tree/main/docs":    KindURL,
		"https://example.test/group/subgroup/project":     KindURL,
		"https://example.test/group/subgroup/project.git": KindGit,
	}
	for arg, want := range cases {
		got, err := Classify(arg)
		if err != nil || got.Kind != want {
			t.Errorf("Classify(%q) = %v, %v; want %v", arg, got.Kind, err, want)
		}
	}
	if !KnownForge("GitLab.com") || KnownForge("example.test") {
		t.Error("KnownForge is wrong")
	}
}

func TestClassifyImage(t *testing.T) {
	for _, ref := range []string{"alpine", "alpine:3.18.0", "ghcr.io/owner/App:1.2", "localhost:5000/app@sha256:3758d08e096c", "3758d08e096c", "app_x/y-z"} {
		got, err := Classify("image:" + ref)
		if err != nil {
			t.Errorf("%q: %v", ref, err)
			continue
		}
		if got.Kind != KindImage || got.Image != ref || got.Display != "image:"+ref || got.Live() {
			t.Errorf("%q: %+v", ref, got)
		}
	}
	for _, ref := range []string{"", "-x", "--input=/etc/passwd", "a b", "../x", "a/../b", "a;b", "a\nb", strings.Repeat("a", 300)} {
		if _, err := Classify("image:" + ref); err == nil {
			t.Errorf("%q accepted", ref)
		}
		if ValidImageRef(ref) {
			t.Errorf("ValidImageRef(%q)", ref)
		}
	}
}

// Forms, which the scan help and the target errors print, names every
// prefixed kind of target Classify accepts, and the errors for a target
// that is none of them list it (#313).
func TestFormsNameEveryKindOfTarget(t *testing.T) {
	for _, arg := range []string{"net:192.0.2.0/30", "domain:example.gov", "image:alpine:3.20"} {
		if _, err := Classify(arg); err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		prefix, _, _ := strings.Cut(arg, ":")
		if !strings.Contains(Forms, prefix+":<") {
			t.Errorf("Forms does not name %s:<...>: %s", prefix, Forms)
		}
	}
	for _, want := range []string{"a directory", "a git URL", "http(s) URL"} {
		if !strings.Contains(Forms, want) {
			t.Errorf("Forms lacks %q", want)
		}
	}
	for _, arg := range []string{"ftp://x.example", filepath.Join(t.TempDir(), "missing")} {
		if _, err := Classify(arg); err == nil || !strings.Contains(err.Error(), Forms) {
			t.Errorf("%s: %v, want an error that lists the forms", arg, err)
		}
	}
}
