package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/target"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// ImageSource is the source name of the leads of a container image scan.
const ImageSource = "trivy-image"

// ImageOptions configure ScanImage.
type ImageOptions struct {
	// Ref is the image: a name with an optional tag or digest, or an id.
	Ref string
	// AllowPull lets Trivy fetch the image from a registry when it is not
	// in the local Docker or Podman store. Off, nothing is pulled.
	AllowPull bool
	// Dockerfile is the Dockerfile the image was built from, or "". With
	// it, a finding points at the instruction that added the layer, or at
	// the FROM line when the base image did.
	Dockerfile string
}

// imageRefRe is what an image reference may look like. It never starts
// with "-", so it cannot be read as a flag either.
var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$`)

// ValidImageRef reports whether ref can be passed to Trivy as an image.
func ValidImageRef(ref string) bool {
	return imageRefRe.MatchString(ref) && !strings.Contains(ref, "..")
}

// imageSources is where Trivy may read the image from.
func imageSources(allowPull bool) string {
	if allowPull {
		return "docker,podman,remote"
	}
	return "docker,podman"
}

// ScanImage runs `trivy image` on a locally built image and returns its
// vulnerabilities, secrets and misconfigurations as leads, with a note on
// what was done. Trivy downloads its vulnerability database, so a caller
// in offline mode must not call it.
func ScanImage(ctx context.Context, o ImageOptions) ([]Lead, string, error) {
	if !target.ValidImageRef(o.Ref) {
		return nil, "", fmt.Errorf("%q is not an image reference: write image:<name>[:tag], image:<name>@sha256:<digest> or image:<id>", o.Ref)
	}
	var df *dockerfile
	if o.Dockerfile != "" {
		var err error
		if df, err = readDockerfile(o.Dockerfile); err != nil {
			return nil, "", err
		}
	}
	e := &external{
		name: "trivy", bin: "trivy", network: netDownloads, site: "trivy.dev",
		okExit:      []int{0},
		versionArgs: []string{"--version"},
		leads: func(data []byte, _ string, st *parseStats) ([]Lead, error) {
			return trivyImageLeads(data, o.Ref, df, st)
		},
		args: func(string, []walk.File, string) ([]string, bool, error) {
			// "--" ends the flags: the reference is never read as one.
			return []string{"image", "--format", "json", "--quiet", "--scanners", "vuln,secret,misconfig",
				"--image-src", imageSources(o.AllowPull), "--", o.Ref}, true, nil
		},
	}
	if ok, _ := e.Available(); !ok {
		return nil, "", errors.New("trivy is not installed or not on PATH, and an image scan is Trivy's work. Install it (trivy.dev), then run the scan again")
	}
	leads, err := e.Run(ctx, ".", nil)
	if err != nil {
		return nil, "", err
	}
	for i := range leads {
		leads[i].Source = ImageSource
	}
	note := "The image was read from the local Docker or Podman store only."
	if o.AllowPull {
		note = "The image was read from the local Docker or Podman store, or pulled from its registry (--allow-pull)."
	}
	if n := e.Note(); n != "" {
		note += " " + n
	}
	return leads, note, nil
}

// ---- trivy image report ----

type trivyLayer struct {
	DiffID    string `json:"DiffID"`
	CreatedBy string `json:"CreatedBy"`
}

type trivyImageReport struct {
	Metadata struct {
		DiffIDs     []string `json:"DiffIDs"`
		ImageConfig struct {
			History []struct {
				CreatedBy  string `json:"created_by"`
				EmptyLayer bool   `json:"empty_layer"`
			} `json:"history"`
		} `json:"ImageConfig"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string     `json:"VulnerabilityID"`
			PkgName          string     `json:"PkgName"`
			InstalledVersion string     `json:"InstalledVersion"`
			FixedVersion     string     `json:"FixedVersion"`
			Title            string     `json:"Title"`
			Severity         string     `json:"Severity"`
			Layer            trivyLayer `json:"Layer"`
		} `json:"Vulnerabilities"`
		Secrets []struct {
			RuleID   string     `json:"RuleID"`
			Title    string     `json:"Title"`
			Severity string     `json:"Severity"`
			Layer    trivyLayer `json:"Layer"`
		} `json:"Secrets"`
		Misconfigurations []struct {
			ID          string `json:"ID"`
			Title       string `json:"Title"`
			Description string `json:"Description"`
			Message     string `json:"Message"`
			Resolution  string `json:"Resolution"`
			Severity    string `json:"Severity"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// layerOrigin is where a layer came from, as far as the image and the
// Dockerfile tell.
type layerOrigin struct {
	createdBy string // the history entry, "" when unknown
	line      int    // the Dockerfile line, 0 when not linked
	base      bool   // linked to the FROM line: the base image added it
}

// trivyImageLeads converts `trivy image --format json` output to leads.
func trivyImageLeads(data []byte, ref string, df *dockerfile, st *parseStats) ([]Lead, error) {
	var rep trivyImageReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, badReport("trivy", err)
	}
	// Layers are the history entries that are not empty, in order.
	createdBy := map[string]string{}
	i := 0
	for _, h := range rep.Metadata.ImageConfig.History {
		if h.EmptyLayer {
			continue
		}
		if i < len(rep.Metadata.DiffIDs) {
			createdBy[rep.Metadata.DiffIDs[i]] = h.CreatedBy
		}
		i++
	}
	origin := func(l trivyLayer) layerOrigin {
		o := layerOrigin{createdBy: l.CreatedBy}
		if o.createdBy == "" {
			o.createdBy = createdBy[l.DiffID]
		}
		if df != nil {
			o.line, o.base = df.lineFor(o.createdBy)
		}
		return o
	}
	file := ""
	if df != nil {
		file = df.display
	}
	shown := scrub(ref, 200)
	var leads []Lead
	for _, res := range rep.Results {
		where := scrub(res.Target, 200)
		for _, v := range res.Vulnerabilities {
			id, name, version := scrub(v.VulnerabilityID, 60), scrub(v.PkgName, 100), scrub(v.InstalledVersion, 50)
			title := scrub(v.Title, 300)
			if title == "" {
				title = "No summary was published"
			}
			o := origin(v.Layer)
			fv := scrub(v.FixedVersion, 80)
			detail := fmt.Sprintf("%s %s in image %s (%s): %s.", name, version, shown, where, strings.TrimSuffix(title, "."))
			if o.createdBy != "" {
				detail += fmt.Sprintf(" The package is in the layer added by `%s`.", scrub(o.createdBy, 200))
			}
			fix := fmt.Sprintf("Upgrade %s to a release that is not affected by %s and rebuild the image.", name, id)
			switch {
			case o.base && fv != "":
				fix = fmt.Sprintf("The base image installed %s. Move the FROM line to a base image release that ships %s %s or later, or upgrade the package in a RUN step, and rebuild.", name, name, fv)
			case o.base:
				fix = fmt.Sprintf("The base image installed %s. Move the FROM line to a newer base image release, or remove the package, and rebuild.", name)
			case fv != "":
				fix = fmt.Sprintf("Upgrade %s to %s or later where the image installs it, and rebuild.", name, fv)
			}
			leads = append(leads, Lead{
				RuleID:     id + ":" + name,
				Advisories: advisoryIDs([]string{v.VulnerabilityID}),
				Title:      fmt.Sprintf("%s %s is affected by %s", name, version, id),
				Class:      "vulnerable-dependency",
				Surface:    finding.SurfaceInfra,
				CWE:        []string{"CWE-1395"},
				OWASP:      []string{"A06:2021 Vulnerable and Outdated Components"},
				Severity:   severityWord(v.Severity, "medium"),
				File:       file,
				Line:       o.line,
				Detail:     detail,
				Fix:        fix,
			})
		}
		for _, s := range res.Secrets {
			o := origin(s.Layer)
			detail := fmt.Sprintf("%s found in %s in image %s.", scrub(s.Title, 120), where, shown)
			if o.createdBy != "" {
				detail += fmt.Sprintf(" It is in the layer added by `%s`. A later step that deletes the file does not remove it: every layer ships with the image and can be extracted.", scrub(o.createdBy, 200))
			}
			leads = append(leads, Lead{
				RuleID:   "secret:" + scrub(s.RuleID, 60),
				Title:    fmt.Sprintf("%s in an image layer (%s)", strings.TrimSuffix(scrub(s.Title, 120), "."), where),
				Class:    "hardcoded-secret",
				Surface:  finding.SurfaceInfra,
				CWE:      []string{"CWE-798"},
				OWASP:    []string{"A07:2021 Identification and Authentication Failures"},
				Severity: severityWord(s.Severity, "high"),
				File:     file,
				Line:     o.line,
				Detail:   detail,
				Fix:      "Revoke the credential, then rebuild without copying it into any layer: pass it as a build secret (RUN --mount=type=secret) or at run time.",
			})
		}
		for _, m := range res.Misconfigurations {
			class, cwe := trivyMisconfigClass(res.Type, m.Title+" "+m.Description)
			if class == "" {
				st.unclassified++
				continue
			}
			detail := scrub(m.Message, 400)
			if detail == "" {
				detail = scrub(m.Description, 400)
			}
			fix := scrub(m.Resolution, 300)
			if fix == "" {
				fix = "Apply the remediation described for this check in the Trivy documentation."
			}
			leads = append(leads, Lead{
				RuleID: scrub(m.ID, 60), Title: strings.TrimSuffix(scrub(m.Title, 120), "."),
				Class: class, Surface: finding.SurfaceInfra, CWE: []string{cwe}, OWASP: []string{owaspMisconfig},
				Severity: severityWord(m.Severity, "low"), File: file,
				Detail: detail + fmt.Sprintf(" (image %s, %s)", shown, where), Fix: fix,
			})
		}
	}
	return leads, nil
}

// ---- Dockerfile linking ----

// dockerfile holds what linking needs from the Dockerfile of an image: the
// line of the final stage's FROM, and its layer-adding instructions.
type dockerfile struct {
	display string // the path as shown in findings
	from    int
	steps   []dockerStep
}

type dockerStep struct {
	line int
	text string // normalized: instruction and arguments, one space apart
}

// maxDockerfile bounds the Dockerfile read for linking.
const maxDockerfile = 1 << 20

func readDockerfile(p string) (*dockerfile, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("the Dockerfile %s cannot be read: %w", p, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDockerfile {
		return nil, fmt.Errorf("the Dockerfile %s is not a regular file of at most 1 MiB", p)
	}
	raw, err := os.ReadFile(p) //nolint:gosec // the operator named this file
	if err != nil {
		return nil, fmt.Errorf("the Dockerfile %s cannot be read: %w", p, err)
	}
	df := linkDockerfile(string(raw))
	df.display = filepath.ToSlash(filepath.Clean(p))
	if df.from == 0 {
		return nil, fmt.Errorf("the Dockerfile %s has no FROM line", p)
	}
	return df, nil
}

// linkDockerfile keeps, for the last stage, the FROM line and the RUN,
// COPY and ADD instructions.
func linkDockerfile(src string) *dockerfile {
	df := &dockerfile{}
	for _, in := range parseDockerfile(src) {
		switch in.name {
		case "FROM":
			df.from, df.steps = in.line, nil
		case "RUN", "COPY", "ADD":
			df.steps = append(df.steps, dockerStep{line: in.line, text: normalizeStep(in.name + " " + in.args)})
		}
	}
	return df
}

// buildArgsRe is the "|2 A=b C=d " prefix the builder puts on a RUN that
// had build arguments.
var buildArgsRe = regexp.MustCompile(`^RUN \|\d+ (?:\S+=\S* )*`)

// normalizeStep makes an instruction and an image history entry for it
// comparable.
func normalizeStep(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.TrimSuffix(s, " # buildkit")
	if kw, rest, ok := strings.Cut(s, " "); ok {
		s = strings.ToUpper(kw) + " " + rest
	}
	s = buildArgsRe.ReplaceAllString(s, "RUN ")
	s = strings.Replace(s, "RUN /bin/sh -c ", "RUN ", 1)
	return s
}

// lineFor returns the line of the instruction that made a layer, or the
// FROM line (base true) when no instruction of the final stage did.
func (df *dockerfile) lineFor(createdBy string) (int, bool) {
	if createdBy != "" {
		want := normalizeStep(createdBy)
		for _, s := range df.steps {
			if s.text == want {
				return s.line, false
			}
		}
	}
	return df.from, true
}
