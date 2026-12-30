package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/config"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/browser"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/collector"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// TestLiveFreeProxyCZ runs the free-proxy.cz collector for one page through
// the service's own code: the guard, a headless Chrome, ruCaptcha, at most 3
// solves. It spends money, so only with FPC_LIVE=1; the key is read from
// FPC_LIVE_CONFIG (the one-shot command's YAML) and never printed.
//
//	FPC_LIVE=1 FPC_LIVE_CONFIG=/path/to/config.yaml go test -run TestLiveFreeProxyCZ -v ./internal/service/
func TestLiveFreeProxyCZ(t *testing.T) {
	if os.Getenv("FPC_LIVE") != "1" {
		t.Skip("FPC_LIVE=1 runs it, with a ruCaptcha key in FPC_LIVE_CONFIG; it spends up to 3 solves")
	}
	file := os.Getenv("FPC_LIVE_CONFIG")
	if file == "" {
		t.Fatal("FPC_LIVE_CONFIG names the YAML with ruCaptcha.apiKey")
	}
	_ = log.Setup(cmpOr(os.Getenv("FPC_LOG_LEVEL"), "info"), false)
	ctx := context.Background()
	cfg, err := config.New(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	key := cfg.GetRuCaptchaApiKey(ctx)
	if key == "" {
		t.Fatal("no ruCaptcha.apiKey in the config")
	}
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_DAILY": "3", "FPC_CAPTCHA_MAX_PAGES": "1",
		"FPC_CHROME_PATH": os.Getenv("FPC_CHROME_PATH"), "FPC_CHROME_NO_SANDBOX": os.Getenv("FPC_CHROME_NO_SANDBOX")})
	s.StateFile = "" // the budget in memory: 3 solves for this run
	plan := captchaPlan{key: key, collectors: []string{"free-proxy-cz"},
		tuning: map[string]collectorTuning{"free-proxy-cz": {pageOpenTries: 1, captchaBypassTries: 3, captchaBypassWait: 4 * time.Minute}}}
	r, err := newCaptchaRunner(plan, s, netguard.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.reason != "" {
		t.Fatal(r.reason)
	}
	start := time.Now()
	got, err := r.sources()[0].Collect(ctx)
	st := r.status("free-proxy-cz")
	bal := "unknown"
	if st.Balance != nil {
		bal = formatFloat(*st.Balance)
	}
	t.Logf("free-proxy.cz, one page: %d proxies in %s; solves %d, failed %d, spent %s, balance %s, guard refused %d, err %v",
		len(got), time.Since(start).Round(time.Second), st.Solves, st.Failures, formatFloat(st.Spent), bal, st.RefusedByGuard, err)
	for i, p := range got {
		if i == 5 {
			break
		}
		t.Logf("  %s %s", p.Scheme(), p.Addr())
	}
	if c := Candidates(got); len(got) > 0 && len(c) == 0 {
		t.Error("none of them is a candidate")
	}
	if st.Solves+st.Failures > 3 {
		t.Errorf("%d solves, the budget was 3", st.Solves+st.Failures)
	}
	if len(got) == 0 {
		t.Errorf("no proxies: %v", err)
	}
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', 5, 64) }

// dryRun is a solver that refuses: the run shows the browser got through the
// guard to the captcha and read its site key, for nothing.
type dryRun struct{ fakeSolver }

func (d *dryRun) AddRequest(_ context.Context, pageURL, siteKey string) (string, error) {
	d.mu.Lock()
	d.created++
	d.mu.Unlock()
	return "", fmt.Errorf("dry run: a captcha at %s, site key %q", pageURL, siteKey)
}

// TestLiveDryFreeProxyCZ opens free-proxy.cz in Chrome through the guard and
// stops at its captcha: no key, no money. FPC_LIVE=dry runs it.
func TestLiveDryFreeProxyCZ(t *testing.T) {
	if os.Getenv("FPC_LIVE") != "dry" {
		t.Skip("FPC_LIVE=dry runs it (network and a browser, no solves)")
	}
	_ = log.Setup(cmpOr(os.Getenv("FPC_LOG_LEVEL"), "info"), false)
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_MAX_PAGES": "1",
		"FPC_CHROME_PATH": os.Getenv("FPC_CHROME_PATH"), "FPC_CHROME_NO_SANDBOX": os.Getenv("FPC_CHROME_NO_SANDBOX")})
	plan := captchaPlan{key: "none", collectors: []string{"free-proxy-cz"},
		tuning: map[string]collectorTuning{"free-proxy-cz": {pageOpenTries: 1, captchaBypassTries: 1}}}
	r, err := newCaptchaRunner(plan, s, netguard.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.reason != "" {
		t.Fatal(r.reason)
	}
	d := &dryRun{}
	r.solver = d
	if dir := os.Getenv("FPC_LIVE_DUMP"); dir != "" {
		// Every page the parser sees goes to dir, to look at.
		real := r.newNavigator
		r.newNavigator = func(ctx context.Context, name string, o browser.Options) (collector.Navigator, func(), error) {
			n, c, err := real(ctx, name, o)
			if err != nil {
				return nil, nil, err
			}
			return &dumpNav{Navigator: n, dir: dir}, c, nil
		}
	}
	got, err := r.sources()[0].Collect(context.Background())
	t.Logf("%d proxies, %d captchas met, guard refused %d: %v", len(got), d.created, r.status("free-proxy-cz").RefusedByGuard, err)
	if d.created == 0 && len(got) == 0 {
		t.Errorf("neither a captcha nor a list: %v", err)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type dumpNav struct {
	collector.Navigator
	dir string
	n   int
}

func (d *dumpNav) GetPage() (string, error) {
	p, err := d.Navigator.GetPage()
	d.n++
	_ = os.WriteFile(filepath.Join(d.dir, fmt.Sprintf("page-%d.html", d.n)), []byte(p), 0o600)
	return p, err
}
