package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFind(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	defer func(p, m []string) { paths, macPaths = p, m }(paths, macPaths)
	paths, macPaths = nil, nil
	if _, err := Find(""); err != ErrNotFound {
		t.Errorf("an empty machine: %v", err)
	}
	if _, err := Find(filepath.Join(dir, "chromium")); err == nil || !strings.Contains(err.Error(), "FPC_CHROME_PATH") {
		t.Errorf("a missing FPC_CHROME_PATH: %v", err)
	}
	exe := filepath.Join(dir, "chromium")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(exe); err == nil {
		t.Error("a file that is not executable was taken")
	}
	if err := os.Chmod(exe, 0o755); err != nil {
		t.Fatal(err)
	}
	if p, err := Find(""); err != nil || p != exe {
		t.Errorf("on PATH: %q %v", p, err)
	}
	if p, err := Find(exe); err != nil || p != exe {
		t.Errorf("explicit: %q %v", p, err)
	}
}

func TestAllocatorSendsEverythingThroughTheGuard(t *testing.T) {
	// The options are functions; what matters is that a proxy adds its
	// flags and none is lost. Counting is all chromedp lets one check.
	plain := len(Options{Headless: true}.Allocator())
	guarded := len(Options{Headless: true, ProxyServer: "http://127.0.0.1:1", NoSandbox: true}.Allocator())
	if guarded < plain+6 {
		t.Errorf("%d options with the guard, %d without", guarded, plain)
	}
}
