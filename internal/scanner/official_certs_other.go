//go:build !windows

package scanner

import (
	"io/fs"
	"strings"
)

func certificateLocalPath(path string) bool {
	if strings.HasPrefix(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return false
		}
	}
	for _, prefix := range []string{"/dev/", "/proc/", "/sys/", "/net/"} {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	return true
}

func certificateReparsePoint(fs.FileInfo) bool { return false }
