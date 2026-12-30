// Package browser starts the Chrome the captcha collectors drive.
package browser

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/chromedp/chromedp"
)

// UserAgent is a current desktop Chrome: a reCAPTCHA scores an old one as a
// bot, and the solver is told the same string.
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

// Options say how to start Chrome.
type Options struct {
	ExecPath string // "" = chromedp's own search
	Headless bool
	// NoSandbox turns Chrome's own sandbox off. It needs user namespaces or
	// a setuid helper, which a pod of the "restricted" profile has neither
	// of; the pod is the sandbox then (no capabilities, read-only root,
	// non-root user, its network policy, and the guard proxy below).
	NoSandbox bool
	// ProxyServer is where every request of the browser goes,
	// "http://127.0.0.1:port": the service's guard, which refuses
	// addresses that are not public. "" = straight out (the one-shot
	// command).
	ProxyServer string
	UserAgent   string // "" = UserAgent
	// TempDir holds the profile and the cache; "" = the system's.
	TempDir string
}

// Allocator turns the options into chromedp's.
func (o Options) Allocator() []chromedp.ExecAllocatorOption {
	ua := o.UserAgent
	if ua == "" {
		ua = UserAgent
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", o.Headless),
		chromedp.DisableGPU,
		chromedp.Flag("enable-automation", false),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		// /dev/shm of a pod is 64 MB.
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.UserAgent(ua),
		chromedp.WindowSize(1280, 900),
		// chromedp's own list, and the upgrade of http:// to https://: the
		// list sites are http only, and a failed upgrade is an error page.
		chromedp.Flag("disable-features", "site-per-process,Translate,BlinkGenPropertyTrees,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites"),
	)
	if o.ExecPath != "" {
		opts = append(opts, chromedp.ExecPath(o.ExecPath))
	}
	if o.NoSandbox {
		opts = append(opts, chromedp.NoSandbox)
	}
	if o.TempDir != "" {
		opts = append(opts, chromedp.Flag("disk-cache-dir", filepath.Join(o.TempDir, "cache")),
			chromedp.Flag("crash-dumps-dir", filepath.Join(o.TempDir, "crash")))
	}
	if o.ProxyServer != "" {
		opts = append(opts,
			chromedp.ProxyServer(o.ProxyServer),
			// Chrome sends loopback straight out unless told: "<-loopback>"
			// takes that exception away, so nothing escapes the guard.
			chromedp.Flag("proxy-bypass-list", "<-loopback>"),
			// QUIC and WebRTC are UDP, which no HTTP proxy carries; off,
			// they cannot go around it.
			chromedp.Flag("disable-quic", true),
			chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"),
			chromedp.Flag("webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		)
	}
	return opts
}

// names are the executables chromedp looks for on PATH.
var names = []string{
	"headless_shell", "headless-shell", "chromium", "chromium-browser", "google-chrome",
	"google-chrome-stable", "google-chrome-beta", "google-chrome-unstable",
}

// paths are where a browser lives when it is not on PATH.
var paths = []string{
	"/usr/bin/chromium", "/usr/lib/chromium/chromium", "/usr/bin/google-chrome", "/headless-shell/headless-shell",
}

var macPaths = []string{
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
}

// ErrNotFound is a machine with no browser.
var ErrNotFound = errors.New("no Chrome or Chromium here (FPC_CHROME_PATH names one)")

// Find returns the browser to run: explicit when given (it must exist),
// otherwise the first of the usual names and places.
func Find(explicit string) (string, error) {
	if explicit != "" {
		if err := executable(explicit); err != nil {
			return "", fmt.Errorf("FPC_CHROME_PATH %s: %w", explicit, err)
		}
		return explicit, nil
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	candidates := paths
	if runtime.GOOS == "darwin" {
		candidates = append(append([]string(nil), paths...), macPaths...)
	}
	for _, p := range candidates {
		if executable(p) == nil {
			return p, nil
		}
	}
	return "", ErrNotFound
}

func executable(p string) error {
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	if st.IsDir() || st.Mode()&0o111 == 0 {
		return errors.New("not an executable file")
	}
	return nil
}
