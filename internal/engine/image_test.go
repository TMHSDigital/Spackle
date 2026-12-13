package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

func TestImageScan(t *testing.T) {
	var got seed.ImageOptions
	o := liveOpts(t, "image:spackle-imgtest:1")
	o.Dockerfile = "Dockerfile"
	o.imageScan = func(_ context.Context, io seed.ImageOptions) ([]seed.Lead, string, error) {
		got = io
		return []seed.Lead{{
			Source: seed.ImageSource, RuleID: "CVE-2099-0001:busybox", Advisories: []string{"CVE-2099-0001"},
			Title: "busybox 1.36.0-r9 is affected by CVE-2099-0001", Class: "vulnerable-dependency", Surface: finding.SurfaceInfra,
			Severity: "high", File: "Dockerfile", Line: 1, Detail: "busybox in the base image.", Fix: "Move the FROM line to a newer base image.",
		}}, "The image was read from the local Docker or Podman store only.", nil
	}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if got.Ref != "spackle-imgtest:1" || got.AllowPull || got.Dockerfile != "Dockerfile" {
		t.Errorf("scan options %+v", got)
	}
	if res.Run.TargetKind != "image" || res.Run.Target != "image:spackle-imgtest:1" || len(res.Run.Findings) != 1 {
		t.Fatalf("run %q %q findings %+v", res.Run.Target, res.Run.TargetKind, res.Run.Findings)
	}
	f := res.Run.Findings[0]
	if f.Location.File != "Dockerfile" || f.Location.StartLine != 1 || !slices.Contains(f.Advisories, "CVE-2099-0001") || f.Proof.Status != finding.ProofNotRun {
		t.Errorf("finding %+v", f)
	}

	// A scan that fails is an error, not a clean run.
	o = liveOpts(t, "image:missing:1")
	o.imageScan = func(context.Context, seed.ImageOptions) ([]seed.Lead, string, error) {
		return nil, "", errors.New("unable to find the specified image")
	}
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "unable to find") {
		t.Errorf("err = %v", err)
	}
}

func TestImageFlagsAreRefusedElsewhere(t *testing.T) {
	called := false
	scan := func(context.Context, seed.ImageOptions) ([]seed.Lead, string, error) {
		called = true
		return nil, "", nil
	}
	for name, mod := range map[string]func(*Options){
		"allow-pull on a directory": func(o *Options) { o.Target = t.TempDir(); o.AllowPull = true },
		"dockerfile on a URL":       func(o *Options) { o.Target = "https://example.test/"; o.Dockerfile = "Dockerfile" },
		"offline image":             func(o *Options) { o.Config.Offline = true },
		"dry-run image":             func(o *Options) { o.DryRun = true },
		"ref on an image":           func(o *Options) { o.Ref = "main" },
	} {
		t.Run(name, func(t *testing.T) {
			o := liveOpts(t, "image:app:1")
			o.imageScan = scan
			mod(&o)
			if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) {
				t.Errorf("err = %v", err)
			}
		})
	}
	if called {
		t.Error("Trivy was run for a refused scan")
	}
}
