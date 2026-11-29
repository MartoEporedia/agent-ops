// Package safefile opens files that root reads on behalf of the agent: the opened
// file must be the path itself (no symlink anywhere in it, checked on the
// descriptor, not on the path), and a regular file.
package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Open returns the file if it is safe to read as root, or nil.
func Open(path string) *os.File {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	if real, err := os.Readlink("/proc/self/fd/" + itoa(fd)); err != nil || real != path {
		f.Close()
		return nil
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil
	}
	return f
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

// Globs expands space-separated globs into regular files whose canonical path is the
// matched path (no symlink in the path).
func Globs(globs string) []string {
	var out []string
	for _, g := range strings.Fields(globs) {
		m, _ := filepath.Glob(g)
		for _, p := range m {
			if real, err := filepath.EvalSymlinks(p); err == nil && real == p {
				if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// TailLines returns the last n lines of a file opened with Open (nil file = nothing).
func TailLines(f *os.File, n int, maxBytes int64) []string {
	if f == nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	off := st.Size() - maxBytes
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && len(buf) == 0 {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	if off > 0 && len(lines) > 0 {
		lines = lines[1:] // first line is partial
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	return lines
}
