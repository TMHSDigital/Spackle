//go:build !windows

package walk

// networkPath reports false: outside Windows a path names a network
// location only through a mount, which is a local path.
func networkPath(string) bool { return false }
