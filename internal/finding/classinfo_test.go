package finding

import (
	"regexp"
	"strings"
	"testing"
)

var owaspPattern = regexp.MustCompile(`^A(0[1-9]|10):2021 `)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func checkList(t *testing.T, class, field string, items []string, minLen, maxLen int) {
	t.Helper()
	if len(items) < minLen || len(items) > maxLen {
		t.Errorf("%s: %s has %d items, want %d to %d", class, field, len(items), minLen, maxLen)
	}
	for _, s := range items {
		switch {
		case strings.TrimSpace(s) == "":
			t.Errorf("%s: %s has an empty item", class, field)
		case !isASCII(s):
			t.Errorf("%s: %s item %q is not ASCII", class, field, s)
		case strings.HasSuffix(s, "."):
			t.Errorf("%s: %s item %q ends with a period", class, field, s)
		}
	}
}

func TestInfoCoversEveryClass(t *testing.T) {
	for class := range classVectors {
		ci := Info(class)
		if ci.Name == "" || ci.Name == class {
			t.Errorf("%s: missing human Name (got %q)", class, ci.Name)
		}
		if !isASCII(ci.Name) {
			t.Errorf("%s: Name %q is not ASCII", class, ci.Name)
		}
		checkList(t, class, "OWASP", ci.OWASP, 1, 3)
		for _, o := range ci.OWASP {
			if !owaspPattern.MatchString(o) {
				t.Errorf("%s: OWASP %q does not match %s", class, o, owaspPattern)
			}
		}
		checkList(t, class, "Preconditions", ci.Preconditions, 1, 2)
		checkList(t, class, "Steps", ci.Steps, 2, 4)
		checkList(t, class, "ChainsInto", ci.ChainsInto, 1, 2)
		checkList(t, class, "Gains", ci.Gains, 1, 3)
		if ci.Fix == "" {
			t.Errorf("%s: empty Fix", class)
		}
		if !isASCII(ci.Fix) {
			t.Errorf("%s: Fix is not ASCII", class)
		}
		if !strings.HasSuffix(ci.Fix, ".") {
			t.Errorf("%s: Fix does not end with a period", class)
		}
	}
}

func TestInfoHasNoOrphanClasses(t *testing.T) {
	for class := range classInfo {
		if _, ok := classVectors[class]; !ok {
			t.Errorf("classInfo has %q, which is not a key of classVectors", class)
		}
	}
	for class := range plainInfo {
		if _, ok := classVectors[class]; !ok {
			t.Errorf("plainInfo has %q, which is not a key of classVectors", class)
		}
	}
}

// jargon is what the plain-language text must not say: the one-page brief
// is for readers who are not engineers.
var jargon = regexp.MustCompile(`(?i)\b(cwe|cvss|owasp|sql|xss|csrf|ssrf|xxe|jwt|tls|ssl|cors|http|api|payload|exploit|injection|deserializ\w*|vulnerab\w*|attack vector)\b`)

// Every class has plain-language text for the brief: an action, why it
// matters, who usually does it and the rough effort, with no jargon.
func TestPlainCoversEveryClass(t *testing.T) {
	for _, class := range Classes() {
		p := Info(class).Plain
		if p.Action == "" || p.Why == "" || p.Who == "" || p.Effort == "" {
			t.Errorf("%s: plain-language text is incomplete: %+v", class, p)
			continue
		}
		for field, s := range map[string]string{"Action": p.Action, "Why": p.Why} {
			if !isASCII(s) {
				t.Errorf("%s: %s %q is not ASCII", class, field, s)
			}
			if m := jargon.FindString(s); m != "" {
				t.Errorf("%s: %s %q uses the jargon %q", class, field, s, m)
			}
		}
		if strings.HasSuffix(p.Action, ".") || len(p.Action) > 70 {
			t.Errorf("%s: Action %q must be a short title with no period", class, p.Action)
		}
		if !strings.HasSuffix(p.Why, ".") || strings.Count(p.Why, ". ") > 1 {
			t.Errorf("%s: Why %q must be one or two sentences ending with a period", class, p.Why)
		}
		switch p.Who {
		case WhoStaff, WhoITVendor, WhoWebHost, WhoDeveloper:
		default:
			t.Errorf("%s: Who %q is not one of the known roles", class, p.Who)
		}
		switch p.Effort {
		case EffortMinutes, EffortHours, EffortDays:
		default:
			t.Errorf("%s: Effort %q is not minutes, hours or days", class, p.Effort)
		}
	}
	if p := Info("made-up").Plain; p != (Plain{}) {
		t.Errorf("an unknown class has plain-language text: %+v", p)
	}
}

func TestInfoUnknownClass(t *testing.T) {
	ci := Info("made-up")
	if ci.Name != "made-up" {
		t.Errorf("Name = %q, want %q", ci.Name, "made-up")
	}
	if len(ci.OWASP) != 0 || len(ci.Preconditions) != 0 || len(ci.Steps) != 0 ||
		len(ci.ChainsInto) != 0 || len(ci.Gains) != 0 {
		t.Errorf("unknown class has non-empty slices: %+v", ci)
	}
	if ci.Fix != "" {
		t.Errorf("Fix = %q, want empty", ci.Fix)
	}
}

// The infrastructure classes are named by hand. Each must be a real class,
// and SurfaceOf must sort every class one way or the other.
func TestSurfaceOfKnowsEveryClass(t *testing.T) {
	for class := range infraClasses {
		if _, ok := classVectors[class]; !ok {
			t.Errorf("infraClasses names %q, which is not a finding class", class)
		}
	}
	infra := 0
	for class := range classVectors {
		switch SurfaceOf(class) {
		case SurfaceInfra:
			infra++
		case SurfaceCode:
		default:
			t.Errorf("%s: SurfaceOf = %q", class, SurfaceOf(class))
		}
	}
	if infra != len(infraClasses) {
		t.Errorf("%d classes are infrastructure, want %d", infra, len(infraClasses))
	}
	if SurfaceOf("container-privilege") != SurfaceInfra || SurfaceOf("sql-injection") != SurfaceCode || SurfaceOf("no-such-class") != SurfaceCode {
		t.Error("SurfaceOf sorted a known class wrongly")
	}
}
