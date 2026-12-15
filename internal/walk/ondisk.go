package walk

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// StoredRel returns the path of abs below root as a forward-slash relative path with every
// segment spelled the way its directory stores it. Both must be absolute with their links
// resolved, and abs must exist. On a file system that ignores case, or on Windows, where
// one file has several spellings (a trailing dot, a short 8.3 name), a path a model wrote
// can reach a file under another name; matching the stored name tells which file it is.
func StoredRel(root, abs string) (string, error) {
	if !Inside(root, abs) {
		return "", errors.New("the path is not inside the target")
	}
	r, err := filepath.Rel(root, abs)
	if err != nil {
		return "", err
	}
	if r == "." {
		return ".", nil
	}
	segs := strings.Split(r, string(filepath.Separator))
	dir := root
	for i, seg := range segs {
		name, err := storedName(dir, seg)
		if err != nil {
			return "", err
		}
		segs[i] = name
		dir = filepath.Join(dir, name)
	}
	return strings.Join(segs, "/"), nil
}

// storedName returns the entry of dir that is the file name reaches: name itself when the
// directory holds an entry spelled that way, otherwise the entry that is the same file.
func storedName(dir, name string) (string, error) {
	want, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	f, err := os.Open(dir) //nolint:gosec // G304: dir is inside the target root
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	var others []string
	for {
		names, rerr := f.Readdirnames(512)
		for _, n := range names {
			if n == name {
				return n, nil
			}
			others = append(others, n)
		}
		if errors.Is(rerr, io.EOF) || len(names) == 0 {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	for _, n := range others {
		if st, err := os.Lstat(filepath.Join(dir, n)); err == nil && os.SameFile(st, want) {
			return n, nil
		}
	}
	return "", errors.New("the stored name of " + name + " cannot be found")
}
