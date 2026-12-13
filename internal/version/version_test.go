package version

import (
	"runtime/debug"
	"testing"
)

func TestFromBuildInfoFillsTheDefaults(t *testing.T) {
	// A go install pkg@vX.Y.Z build: the module version is set, and a
	// build from a checkout also carries the VCS settings.
	bi := &debug.BuildInfo{
		Main: debug.Module{Path: "github.com/TMHSDigital/spackle", Version: "v0.4.0"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
			{Key: "vcs.time", Value: "2026-12-11T10:00:00Z"},
			{Key: "vcs.modified", Value: "false"},
		},
	}
	v, c, d := fromBuildInfo(bi, "dev", "none", "unknown")
	if v != "v0.4.0" || c != "0123456789ab" || d != "2026-12-11T10:00:00Z" {
		t.Fatalf("got %q %q %q", v, c, d)
	}

	// Two releases never share a version, so they never share the mapper
	// cache key built from it.
	bi.Main.Version = "v0.5.0"
	if v2, _, _ := fromBuildInfo(bi, "dev", "none", "unknown"); v2 == v {
		t.Fatalf("two module versions gave the same version %q", v2)
	}

	bi.Settings[2].Value = "true"
	if _, c, _ := fromBuildInfo(bi, "dev", "none", "unknown"); c != "0123456789ab-dirty" {
		t.Fatalf("a modified tree gave commit %q", c)
	}
}

func TestFromBuildInfoKeepsWhatTheLinkerSet(t *testing.T) {
	bi := &debug.BuildInfo{
		Main:     debug.Module{Version: "v0.4.0"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abcdef"}, {Key: "vcs.time", Value: "2026-01-01T00:00:00Z"}},
	}
	v, c, d := fromBuildInfo(bi, "v0.4.0-3-gabc", "abc1234", "2026-12-11")
	if v != "v0.4.0-3-gabc" || c != "abc1234" || d != "2026-12-11" {
		t.Fatalf("linker values were replaced: %q %q %q", v, c, d)
	}
}

func TestFromBuildInfoWithoutInformation(t *testing.T) {
	v, c, d := fromBuildInfo(nil, "dev", "none", "unknown")
	if v != "dev" || c != "none" || d != "unknown" {
		t.Fatalf("got %q %q %q", v, c, d)
	}
	// A plain go build in a checkout reports "(devel)" with no VCS data.
	v, c, d = fromBuildInfo(&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev", "none", "unknown")
	if v != "dev" || c != "none" || d != "unknown" {
		t.Fatalf("got %q %q %q", v, c, d)
	}
}
