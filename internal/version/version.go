// Package version holds build metadata set by the linker at release time.
package version

import "runtime/debug"

// These are overridden with -ldflags "-X ..." by the release build. A build
// without them, such as one from go install, fills them from the build
// information the Go toolchain embeds instead.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		Version, Commit, Date = fromBuildInfo(bi, Version, Commit, Date)
	}
}

// fromBuildInfo fills each value the linker left at its default from the
// module version and the VCS settings in bi. A value the linker set is kept.
func fromBuildInfo(bi *debug.BuildInfo, version, commit, date string) (string, string, string) {
	if bi == nil {
		return version, commit, date
	}
	if version == "dev" {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			version = v
		}
	}
	var revision, modified string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			if date == "unknown" && s.Value != "" {
				date = s.Value
			}
		case "vcs.modified":
			modified = s.Value
		}
	}
	if commit == "none" && revision != "" {
		if len(revision) > 12 {
			revision = revision[:12]
		}
		if modified == "true" {
			revision += "-dirty"
		}
		commit = revision
	}
	return version, commit, date
}
