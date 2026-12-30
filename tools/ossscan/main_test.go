package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// withDenied replaces the denylist for one test with entries of made-up
// phrases, so that the test names none of the real ones.
func withDenied(t *testing.T, phrases ...string) {
	t.Helper()
	old, oldRe := denied, deniedRe
	denied, deniedRe = map[string]string{}, nil
	for i, p := range phrases {
		for _, h := range phraseHashes(p) {
			denied[h] = string(rune('a' + i))
		}
	}
	t.Cleanup(func() { denied, deniedRe = old, oldRe })
}

func TestDeniedPhrases(t *testing.T) {
	withDenied(t, "acme-intranet", "Project Bluebird", "203.0.113", "198.51.100.77", "Москва")
	for _, tc := range []struct {
		line string
		want string
	}{
		{"REGISTRY ?= registry.acme-intranet.example", "a"},
		{"pushed to ACME_INTRANET", "a"},
		{"// for project bluebird, the importer", "b"},
		{"the Project-Bluebird importer", "b"},
		{"deny 203.0.113.0/24", "c"},
		{"a host at 203.0.113.9:8080", "c"},
		{"the address 198.51.100.77", "d"},
		{"Сервер: Москва", "e"},
		{"nothing here: acme and intranet, bluebird project, 198.51.100.78, 203.0.11.3", ""},
	} {
		if got := strings.Join(deniedIn(tc.line), ","); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestRules(t *testing.T) {
	withDenied(t)
	hex32 := strings.Repeat("0a1b2c3d", 4)
	for _, tc := range []struct {
		line  string
		found bool
	}{
		{`apiKey: ` + hex32, true},
		{`key := "` + hex32 + `"`, true},
		{"-----BEGIN OPENSSH " + "PRIVATE KEY-----", true},
		{"AKIA" + strings.Repeat("Z", 16), true},
		{"ghp_" + strings.Repeat("x", 36), true},
		{"export KEY=sk-" + strings.Repeat("a", 30), true},
		{"https://user:" + strings.Repeat("p", 12) + "@host.example/", true},
		{`FPC_API_TOKEN=` + strings.Repeat("q", 24), true},
		{"a sha256 of 64 digits " + hex32 + hex32, false},
		{"apiKey:", false},
		{`"FPC_API_TOKEN": "s3cret",`, false},
		{"https://user:secret@site.example/", false},
		{"the lease q0n3Xc2lW7kq0bq0-0x2Qg", false},
	} {
		if got := len(scanFile("f.txt", []byte(tc.line), nil)) > 0; got != tc.found {
			t.Errorf("%q: found %v, want %v", tc.line, got, tc.found)
		}
	}
}

func TestForbiddenFiles(t *testing.T) {
	withDenied(t)
	for _, name := range []string{"config/config.yaml", ".env", "deploy/tls.key", "a/b/cert.pem", "id_ed25519"} {
		if len(scanFile(name, []byte("x"), nil)) == 0 {
			t.Errorf("%s is not refused", name)
		}
	}
	for _, name := range []string{"config/config.yaml.example", "docs/key-rotation.md", "internal/x.go"} {
		if out := scanFile(name, []byte("x"), nil); len(out) != 0 {
			t.Errorf("%s: %v", name, out)
		}
	}
}

func TestFindingNeverHoldsTheText(t *testing.T) {
	withDenied(t, "acme-intranet")
	secret := strings.Repeat("0a1b2c3d", 4)
	for _, f := range scanFile("x.go", []byte("host acme-intranet key "+secret), nil) {
		if strings.Contains(f, secret) || strings.Contains(strings.ToLower(f), "acme") {
			t.Errorf("the finding repeats what it found: %s", f)
		}
	}
}

// Binaries and go.sum are scanned too: a binary by its printable runs.
func TestBinaryAndGoSumScanned(t *testing.T) {
	withDenied(t, "acme-intranet", "Москва")
	secret := strings.Repeat("0a1b2c3d", 4)
	if out := scanFile("go.sum", []byte("example.com/m v1.0.0 h1:abc=\n"), nil); len(out) != 0 {
		t.Errorf("a clean go.sum: %v", out)
	}
	if out := scanFile("go.sum", []byte("git.acme-intranet.example/m v1.0.0 h1:abc=\n"), nil); len(out) != 1 {
		t.Errorf("a private module in go.sum: %v", out)
	}
	bin := []byte("\x89PNG\x00\x01\x02" + secret + "\x00\xff\xfehost acme-intranet\x00\x07Москва\x00ab\x00")
	out := scanFile("img.png", bin, nil)
	if len(out) != 3 {
		t.Fatalf("binary: %v", out)
	}
	for _, f := range out {
		if !strings.Contains(f, "(binary)") || strings.Contains(f, secret) {
			t.Errorf("finding %q", f)
		}
	}
	if out := scanFile("clean.bin", []byte("\x00\x01binary\x00data\x00"), nil); len(out) != 0 {
		t.Errorf("a clean binary: %v", out)
	}
}

// The private list: phrases, hashes as -hash prints them, regular
// expressions, comments; a finding names the entry by its number only.
func TestLoadDenied(t *testing.T) {
	withDenied(t)
	h := phraseHashes("Project Bluebird")[0]
	file := filepath.Join(t.TempDir(), "deny")
	if err := os.WriteFile(file, []byte("# private\nacme-intranet\n\nhash:"+h+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := loadDenied(file, "203.0.113\nre:(?i)secret-host-[0-9]+\n")
	if err != nil || n != 4 {
		t.Fatalf("%d, %v", n, err)
	}
	for line, want := range map[string]string{
		"registry.acme-intranet.example":     "entry 1",
		"the project bluebird importer":      "entry 2",
		"deny 203.0.113.0/24":                "entry 3",
		"at Secret-Host-42 today":            "entry 4",
		"nothing: acme bluebird 203.0.114.1": "",
	} {
		if got := strings.Join(deniedIn(line), ","); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	for _, bad := range []string{"hash:xyz", "re:(", "--"} {
		if _, err := loadDenied("", bad); err == nil {
			t.Errorf("%q must be an error", bad)
		}
	}
	if _, err := loadDenied(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Error("a missing file must be an error")
	}
}

// The scanner carries no denylist of its own: it is private (a hash of an
// address or a short word is undone in minutes).
func TestNoBuiltInDenylist(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`"[0-9a-f]{16}"\s*:`).Match(src) {
		t.Error("main.go holds hash entries")
	}
}
