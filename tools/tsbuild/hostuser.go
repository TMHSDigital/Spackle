package main

import (
	"os"
	"runtime"
	"strconv"
)

// hostUser is the uid:gid the toolchain runs as on Linux, so the files it
// writes into the mounted directory belong to the invoking user. Docker
// Desktop maps ownership itself on macOS and Windows.
func hostUser() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
}
