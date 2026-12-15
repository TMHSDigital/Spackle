package walk

import (
	"strings"
	"syscall"
	"unsafe"
)

// Drive types returned by GetDriveTypeW.
const (
	driveNoRootDir = 1
	driveRemovable = 2
	driveFixed     = 3
	driveRemote    = 4
	driveCDROM     = 5
	driveRAMDisk   = 6
)

var procGetDriveType = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

// driveType returns the type of the drive whose root is root, such as
// `C:\`. It reads the local drive table and opens nothing. Tests replace it.
var driveType = func(root string) uint32 {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return 0
	}
	r, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(p))) //nolint:gosec // G103: a pointer to a NUL-terminated UTF-16 string, as GetDriveTypeW takes
	return uint32(r)
}

func networkPath(p string) bool {
	if len(p) >= 2 && isSlash(p[0]) && isSlash(p[1]) {
		return true // \\host\share, //host/share, \\?\..., \\.\...
	}
	if strings.HasPrefix(p, `\??\`) {
		return true
	}
	if len(p) >= 2 && p[1] == ':' && isLetter(p[0]) {
		switch driveType(strings.ToUpper(p[:1]) + `:\`) {
		case driveFixed, driveRemovable, driveCDROM, driveRAMDisk:
			return false
		}
		return true
	}
	return false
}

func isSlash(c byte) bool { return c == '\\' || c == '/' }

func isLetter(c byte) bool { return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') }
