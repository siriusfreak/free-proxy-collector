// Command ossscan fails when a source tree holds something that must not be
// published: names and addresses of the author's own networks and projects,
// and anything shaped like a key or a password.
//
//	go run ./tools/ossscan [-require-deny] [dir]   scan dir (default ".")
//	go run ./tools/ossscan -hash 'phrase'          print the private-list entry of a phrase
//
// In a git work tree only the files git would commit are scanned (tracked, and
// untracked ones that are not ignored); elsewhere every file under dir. A
// finding names the file, the line and the rule, never the text it matched,
// so the output of a failed CI run does not publish what it found. A binary
// file is scanned by its printable runs, as strings(1) shows them.
//
// The denied phrases are not in this program, in no form: a hash of an
// address or a short word is undone in minutes. They are read from a private
// list outside the published tree:
//
//	OSS_SCAN_DENY=<file>        a file of entries (oss-scan.sh and
//	                            oss-export.sh default to
//	                            ~/.config/free-proxy-collector/oss-deny)
//	OSS_SCAN_DENY_LIST=<text>   the same entries in a variable (a CI secret)
//	OSS_SCAN_EXTRA=<file>       plain regular expressions, one per line
//
// An entry is one line: a phrase (its words are matched in lower case, runs of
// letters and digits joined by one space; an IPv4 address or prefix such as
// 192.0.2 also by the addresses in it), "re:<regular expression>", or
// "hash:<hex>" as -hash prints it. Lines starting with # are comments. A
// finding names an entry by its number, never by its text. With
// -require-deny the scan fails when no private entry was loaded.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// salt is prefixed to every phrase before it is hashed. It is public, and so
// is the hash: a "hash:" entry is a convenience of the private list (to match
// a phrase without writing it out), not a secret form of it, and must never be
// published either.
const salt = "free-proxy-collector/ossscan/v1\x00"

// hashLen is how many hex digits of the hash are kept: 64 bits, enough that
// no innocent phrase of a source tree collides.
const hashLen = 16

// maxGram is the longest phrase, in words, that can be denied.
const maxGram = 4

// denied maps the hash of a phrase to its entry's label ("entry 3"); deniedRe
// are the regular expressions of the private list, with their labels. Both
// are filled from the private list at start and empty without one.
var (
	denied   = map[string]string{}
	deniedRe []labelled
)

type labelled struct {
	label string
	re    *regexp.Regexp
}

// rule is a key or password shape. Its text is never printed.
type rule struct {
	name string
	re   *regexp.Regexp
}

var rules = []rule{
	{"a 32-digit hex string (the shape of a ruCaptcha key)", regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{"an AWS access key id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"a GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})`)},
	{"a Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"a Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"an API key with an sk- prefix", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)},
	{"a 1Password service account token", regexp.MustCompile(`\bops_[A-Za-z0-9_-]{40,}`)},
	{"a JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.`)},
	{"a URL with a password", regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^\s/:@'"]+:[^\s/@'"]{8,}@[^\s/]+`)},
	{"a secret assigned a long value", regexp.MustCompile(`(?i)(?:^|[^a-z])(api[_-]?key|apikey|secret|token|password|passwd)["']?\s*[:=]\s*["']?[A-Za-z0-9+/_-]{20,}`)},
}

// forbiddenName are files that never belong in the tree, whatever they hold.
var forbiddenName = regexp.MustCompile(`(?i)(^|/)(config\.ya?ml|\.env(\..*)?|[^/]*\.(pem|key|p12|pfx|jks|keystore)|id_(rsa|ecdsa|ed25519)(\.pub)?|\.npmrc|\.netrc|\.pypirc)$`)

var ipv4 = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)

func main() {
	hash := flag.Bool("hash", false, "print the private-list entry of each argument instead of scanning")
	requireDeny := flag.Bool("require-deny", false, "fail when no private denylist is loaded (the export)")
	flag.Parse()
	if *hash {
		for _, p := range flag.Args() {
			for _, h := range phraseHashes(p) {
				fmt.Println("hash:" + h)
			}
		}
		return
	}
	dir := "."
	if flag.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: ossscan [-require-deny] [dir]")
		os.Exit(2)
	}
	if flag.NArg() == 1 {
		dir = flag.Arg(0)
	}
	n, err := loadDenied(os.Getenv("OSS_SCAN_DENY"), os.Getenv("OSS_SCAN_DENY_LIST"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ossscan:", err)
		os.Exit(2)
	}
	extra, err := loadExtra(os.Getenv("OSS_SCAN_EXTRA"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ossscan:", err)
		os.Exit(2)
	}
	if n == 0 && len(extra) == 0 {
		if *requireDeny {
			fmt.Fprintln(os.Stderr, "ossscan: no private denylist (OSS_SCAN_DENY, OSS_SCAN_DENY_LIST): refusing to pass a tree for publication on key shapes alone")
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "ossscan: no private denylist: only key shapes and forbidden file names are checked")
	}
	files, err := listFiles(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ossscan:", err)
		os.Exit(2)
	}
	var findings []string
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ossscan:", err)
			os.Exit(2)
		}
		findings = append(findings, scanFile(f, data, extra)...)
	}
	for _, f := range findings {
		fmt.Println(f)
	}
	if len(findings) > 0 {
		fmt.Fprintf(os.Stderr, "ossscan: %d finding(s) in %d file(s) scanned\n", len(findings), len(files))
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "ossscan: clean, %d file(s) scanned, %d private entries\n", len(files), n+len(extra))
}

// loadDenied reads the private list from a file and from a variable's text
// and returns how many entries it holds.
func loadDenied(file, text string) (int, error) {
	n := 0
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return 0, fmt.Errorf("OSS_SCAN_DENY: %w", err)
		}
		k, err := addDenied("OSS_SCAN_DENY", string(data), n)
		if err != nil {
			return 0, err
		}
		n += k
	}
	if text != "" {
		k, err := addDenied("OSS_SCAN_DENY_LIST", text, n)
		if err != nil {
			return 0, err
		}
		n += k
	}
	return n, nil
}

var hexHash = regexp.MustCompile(`^[0-9a-f]{16}$`)

// addDenied adds the entries of one list; their labels go on from after.
func addDenied(source, text string, after int) (int, error) {
	n := 0
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		label := fmt.Sprintf("entry %d", after+n+1)
		switch {
		case strings.HasPrefix(l, "hash:"):
			h := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(l, "hash:")))
			if !hexHash.MatchString(h) {
				return 0, fmt.Errorf("%s line %d: a hash is %d hex digits", source, i+1, hashLen)
			}
			denied[h] = label
		case strings.HasPrefix(l, "re:"):
			re, err := regexp.Compile(strings.TrimPrefix(l, "re:"))
			if err != nil {
				return 0, fmt.Errorf("%s line %d: %w", source, i+1, err)
			}
			deniedRe = append(deniedRe, labelled{label, re})
		default:
			hs := phraseHashes(l)
			if len(hs) == 0 {
				return 0, fmt.Errorf("%s line %d: no words in the phrase", source, i+1)
			}
			for _, h := range hs {
				denied[h] = label
			}
		}
		n++
	}
	return n, nil
}

// phraseHashes are the entries a phrase is denied by: the hash of its words
// and, for an IPv4 literal or prefix (192.0.2.7, 192.0.2, 192.0), the hash the
// scanner computes for it.
func phraseHashes(p string) []string {
	if m := regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){1,3}$`).FindString(strings.TrimSpace(p)); m != "" {
		return []string{hashOf("ipv4 " + m)}
	}
	w := words(p)
	if len(w) == 0 {
		return nil
	}
	return []string{hashOf(strings.Join(w, " "))}
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(salt + s))
	return hex.EncodeToString(sum[:])[:hashLen]
}

// words are the lower-case runs of letters and digits of s.
func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// deniedIn returns the labels of the denied phrases in one line.
func deniedIn(line string) []string {
	var out []string
	seen := map[string]bool{}
	hit := func(h string) {
		if l, ok := denied[h]; ok && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	w := words(line)
	for i := range w {
		for n := 1; n <= maxGram && i+n <= len(w); n++ {
			hit(hashOf(strings.Join(w[i:i+n], " ")))
		}
	}
	for _, m := range ipv4.FindAllStringSubmatch(line, -1) {
		hit(hashOf("ipv4 " + m[1] + "." + m[2]))
		hit(hashOf("ipv4 " + m[1] + "." + m[2] + "." + m[3]))
		hit(hashOf("ipv4 " + m[0]))
	}
	for _, d := range deniedRe {
		if d.re.MatchString(line) && !seen[d.label] {
			seen[d.label] = true
			out = append(out, d.label)
		}
	}
	sort.Strings(out)
	return out
}

func scanFile(name string, data []byte, extra []*regexp.Regexp) []string {
	name = filepath.ToSlash(name)
	var out []string
	if forbiddenName.MatchString(name) {
		out = append(out, fmt.Sprintf("%s: a file that must never be published", name))
	}
	for _, l := range deniedIn(name) {
		out = append(out, fmt.Sprintf("%s: the path holds denied phrase %s", name, l))
	}
	where := func(n int) string { return fmt.Sprintf("%s:%d", name, n) }
	lines := textLines(data)
	if bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
		// A binary: its printable runs, numbered by their offset.
		var offs []int
		lines, offs = printableRuns(data)
		where = func(n int) string { return fmt.Sprintf("%s@%d (binary)", name, offs[n-1]) }
	}
	for i, line := range lines {
		n := i + 1
		for _, l := range deniedIn(line) {
			out = append(out, fmt.Sprintf("%s: denied phrase %s", where(n), l))
		}
		for _, r := range rules {
			if r.re.MatchString(line) {
				out = append(out, fmt.Sprintf("%s: %s", where(n), r.name))
			}
		}
		for j, re := range extra {
			if re.MatchString(line) {
				out = append(out, fmt.Sprintf("%s: pattern %d of OSS_SCAN_EXTRA", where(n), j+1))
			}
		}
	}
	return out
}

// textLines are the lines of a text file.
func textLines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// minRun is the shortest printable run of a binary that is scanned, as in
// strings(1).
const minRun = 4

// printableRuns are the runs of printable text in a binary (ASCII and valid
// UTF-8, so Cyrillic too), each with its byte offset.
func printableRuns(data []byte) (runs []string, offsets []int) {
	start := -1
	flush := func(end int) {
		if start >= 0 && utf8.RuneCount(data[start:end]) >= minRun {
			runs = append(runs, string(data[start:end]))
			offsets = append(offsets, start)
		}
		start = -1
	}
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		printable := (r != utf8.RuneError || size > 1) && (r == '\t' || unicode.IsPrint(r))
		if printable {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
		i += size
	}
	flush(len(data))
	return runs, offsets
}

func loadExtra(file string) ([]*regexp.Regexp, error) {
	if file == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("OSS_SCAN_EXTRA: %w", err)
	}
	var out []*regexp.Regexp
	for i, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		re, err := regexp.Compile(l)
		if err != nil {
			return nil, fmt.Errorf("OSS_SCAN_EXTRA line %d: %w", i+1, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// listFiles names the files to scan, relative to dir.
func listFiles(dir string) ([]string, error) {
	if out, err := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree").Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
		out, err := exec.Command("git", "-C", dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate").Output()
		if err != nil {
			return nil, fmt.Errorf("git ls-files: %w", err)
		}
		var files []string
		for _, f := range strings.Split(string(out), "\x00") {
			if f == "" {
				continue
			}
			// A file deleted in the work tree but still in the index.
			if st, err := os.Lstat(filepath.Join(dir, f)); err != nil || !st.Mode().IsRegular() {
				continue
			}
			files = append(files, f)
		}
		return files, nil
	}
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, rel)
		return nil
	})
	return files, err
}
