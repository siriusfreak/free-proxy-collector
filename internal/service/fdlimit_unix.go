//go:build unix

// The limit of open files where the system has one (fdlimit.go).

package service

import "syscall"

// openFileLimit is the soft limit of open files; ok is false where it cannot
// be read.
func openFileLimit() (uint64, bool) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, false
	}
	return rl.Cur, true
}
