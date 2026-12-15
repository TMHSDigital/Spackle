package walk

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrNetworkLink is the error of EvalLinks for a link whose target is a
// network location.
var ErrNetworkLink = errors.New("a link on the path points to a network location, and such links are never followed")

// SkipNetworkLink is the reason List records for a link to a network
// location.
const SkipNetworkLink = "symlink to a network location"

// maxLinks is how many links EvalLinks follows before it gives up, as
// filepath.EvalSymlinks does.
const maxLinks = 255

// canonical gives a path that holds no link its canonical spelling (on
// Windows, long names and the case on disk). Tests replace it to see what
// is passed on.
var canonical = filepath.EvalSymlinks

// EvalLinks is filepath.EvalSymlinks for paths that hold links someone else
// made, such as the files of a scanned repository. It reads every link with
// os.Readlink and judges the target before following it: a target that is
// a network location (see NetworkPath) is refused with ErrNetworkLink, and
// nothing is opened there. Opening such a location reaches another machine,
// which reading local files must never do.
//
// Unlike filepath.EvalSymlinks, it also follows directory junctions and
// other mount points, which Go has not reported as links since 1.23, so the
// result is where the path really leads and a check on it cannot be
// passed by a junction that leaves a directory.
//
// The path itself is taken as given, even on a network share: only targets
// read from links are judged. A relative path is made absolute first.
func EvalLinks(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dest, err := followLinks(abs)
	if err != nil {
		return "", err
	}
	return canonical(dest)
}

// followLinks resolves every link and junction in the absolute, clean path
// p and returns a path that holds none, or an error.
func followLinks(p string) (string, error) {
	vol := filepath.VolumeName(p)
	sep := string(filepath.Separator)
	dest := vol + sep
	todo := components(p[len(vol):])
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case ".":
			continue
		case "..":
			dest = filepath.Dir(dest) // dest holds no link, so its parent is the real one
			continue
		}
		next := filepath.Join(dest, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			if !fi.IsDir() && len(todo) > 0 {
				return "", &fs.PathError{Op: "lstat", Path: next, Err: syscall.ENOTDIR}
			}
			dest = next
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			if fi.Mode()&fs.ModeSymlink != 0 {
				return "", err
			}
			// An irregular entry that is not a junction (a deduplicated
			// file, a socket) is a plain entry here.
			if len(todo) > 0 {
				return "", &fs.PathError{Op: "lstat", Path: next, Err: syscall.ENOTDIR}
			}
			dest = next
			continue
		}
		if NetworkPath(target) {
			return "", &fs.PathError{Op: "follow link", Path: next, Err: ErrNetworkLink}
		}
		links++
		if links > maxLinks {
			return "", &fs.PathError{Op: "follow link", Path: next, Err: errors.New("too many links")}
		}
		switch tvol := filepath.VolumeName(target); {
		case tvol != "":
			// Another volume, or this one named again.
			vol, dest = tvol, tvol+sep
			target = target[len(tvol):]
		case strings.HasPrefix(target, sep) || strings.HasPrefix(target, "/"):
			// Rooted on the current volume.
			dest = vol + sep
		}
		// A relative target is taken from the directory of the link, which
		// dest still is.
		todo = append(components(target), todo...)
	}
	return filepath.Clean(dest), nil
}

// components splits a path below its volume into its names.
func components(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == filepath.Separator || r == '/' })
}

// NetworkPath reports whether opening p could reach another machine. On
// Windows that is a UNC path (\\host\share or //host/share), a path in the
// device namespaces (\\?\, \\.\ and \??\, which also reach UNC paths), and a
// path on a drive letter that is not a local disk: a mapped network drive,
// or a letter with no drive behind it now, which a remembered mapping could
// reconnect. On other systems no path spelling names a network location, and
// it reports false.
func NetworkPath(p string) bool { return networkPath(p) }
