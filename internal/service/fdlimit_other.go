//go:build !unix

// No limit of open files to read on this system (fdlimit.go).

package service

func openFileLimit() (uint64, bool) { return 0, false }
