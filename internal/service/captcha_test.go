package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/browser"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/collector"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/common"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	ruCaptcha "github.com/siriusfreak/free-proxy-collector/pkg/captcha/ru-captcha"
)

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func settingsFrom(t *testing.T, env map[string]string) Settings {
	t.Helper()
	if _, ok := env["FPC_LISTEN"]; !ok {
		env["FPC_LISTEN"] = "127.0.0.1:0"
	}
	s, err := LoadSettings(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPlanCaptcha(t *testing.T) {
	ctx := context.Background()
	key := strings.Repeat("ab", 16)
	cases := []struct {
		name string
		env  map[string]string
		yaml string
		want []string
	}{
		{"nothing", map[string]string{}, "", nil},
		{"a key alone runs the default set", map[string]string{"FPC_RUCAPTCHA_KEY": key}, "", []string{"free-proxy-cz"}},
		{"collectors without a key are off", map[string]string{"FPC_CAPTCHA_COLLECTORS": "free-proxy-cz"}, "", nil},
		{"none", map[string]string{"FPC_RUCAPTCHA_KEY": key, "FPC_CAPTCHA_COLLECTORS": "none"}, "", []string{}},
		{"both", map[string]string{"FPC_RUCAPTCHA_KEY": key, "FPC_CAPTCHA_COLLECTORS": "free-proxy-lists-net, free-proxy-cz"}, "", []string{"free-proxy-lists-net", "free-proxy-cz"}},
		{"a daily budget of 0 is off", map[string]string{"FPC_RUCAPTCHA_KEY": key, "FPC_CAPTCHA_DAILY": "0"}, "", nil},
		{"the YAML as today", map[string]string{}, "ruCaptcha:\n  apiKey: " + key + "\ncollectors:\n  - nane: github-monosans-http\n  - nane: free-proxy-cz\n    captchaBypassTries: 3\n", []string{"free-proxy-cz"}},
		{"the YAML without a key", map[string]string{}, "ruCaptcha:\n  apiKey: \"\"\ncollectors:\n  - nane: free-proxy-cz\n", nil},
		{"the YAML's text lists alone", map[string]string{}, "collectors:\n  - nane: github-monosans-http\n", nil},
		{"the YAML's list, the key of the environment", map[string]string{"FPC_RUCAPTCHA_KEY": key}, "collectors:\n  - nane: free-proxy-lists-net\n", []string{"free-proxy-lists-net"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := settingsFrom(t, c.env)
			if c.yaml != "" {
				s.ConfigFile = writeYAML(t, c.yaml)
			}
			p, err := planCaptcha(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(p.collectors) != fmt.Sprint(c.want) {
				t.Errorf("collectors %v, want %v", p.collectors, c.want)
			}
			if len(p.collectors) > 0 && p.key != key {
				t.Error("the key did not come through")
			}
		})
	}
	s := settingsFrom(t, map[string]string{})
	s.ConfigFile = filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := planCaptcha(ctx, s); err == nil {
		t.Error("a missing config must be an error")
	}
}

func TestCaptchaSettings(t *testing.T) {
	key := strings.Repeat("0f", 16)
	s := settingsFrom(t, map[string]string{"FPC_RUCAPTCHA_KEY": key, "FPC_CAPTCHA_DAILY": "3", "FPC_CAPTCHA_MAX_PAGES": "1",
		"FPC_CHROME_NO_SANDBOX": "true", "FPC_CHROME_PATH": "/usr/bin/chromium"})
	if s.CaptchaDaily != 3 || s.CaptchaMaxPages != 1 || !s.ChromeNoSandbox || s.ChromePath != "/usr/bin/chromium" || s.RuCaptchaKey != key {
		t.Errorf("settings %v", s)
	}
	if strings.Contains(s.String(), key) || strings.Contains(fmt.Sprint(s), key) || strings.Contains(fmt.Sprintf("%v", s), key) {
		t.Error("a printed Settings carries the key")
	}
	d := settingsFrom(t, map[string]string{})
	if d.CaptchaDaily != DefaultCaptchaDaily || d.CaptchaInterval != 6*time.Hour || d.CaptchaCollectors != nil {
		t.Errorf("defaults %v", d)
	}
	for _, bad := range []map[string]string{
		{"FPC_CAPTCHA_DAILY": "-1"},
		{"FPC_CAPTCHA_DAILY": "lots"},
		{"FPC_CAPTCHA_COLLECTORS": "some-site.example"},
		{"FPC_CHROME_NO_SANDBOX": "maybe"},
		{"FPC_RUCAPTCHA_KEY": "\"" + key + "\""},
		{"FPC_CAPTCHA_MAX_PAGES": "0"},
	} {
		bad["FPC_LISTEN"] = "127.0.0.1:0"
		_, err := LoadSettings(func(k string) string { return bad[k] })
		if err == nil {
			t.Errorf("%v accepted", bad)
		} else if strings.Contains(err.Error(), key) {
			t.Errorf("the error quotes the key: %v", err)
		}
	}
}

// fakeSolver is ruCaptcha in the test process.
type fakeSolver struct {
	mu      sync.Mutex
	next    int
	created int
	fail    error // AddRequest answers with it
	cost    float64
}

func (f *fakeSolver) AddRequest(context.Context, string, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return "", f.fail
	}
	f.next++
	f.created++
	return fmt.Sprint(f.next), nil
}

func (f *fakeSolver) WaitForSolution(_ context.Context, id string) (ruCaptcha.Solution, error) {
	return ruCaptcha.Solution{Token: "tok-" + id, Cost: f.cost}, nil
}

func (f *fakeSolver) Balance(context.Context) (float64, error) { return 42, nil }

// fakeNav is a list site behind a captcha: every page asks for one until a
// token is handed over, `pages` pages of two proxies each.
type fakeNav struct {
	pages    int
	page     int
	locked   bool
	tokens   []string
	running  *atomic.Int32
	maxSeen  *atomic.Int32
	closed   *atomic.Int32
	hold     time.Duration
	proxyURL string
}

func (n *fakeNav) LoadFirstPage() error {
	if c := n.running.Add(1); c > n.maxSeen.Load() {
		n.maxSeen.Store(c)
	}
	time.Sleep(n.hold)
	n.page, n.locked = 1, true
	return nil
}

func (n *fakeNav) LoadNextPage() error {
	if n.page >= n.pages {
		return errors.New("no next page")
	}
	n.page++
	n.locked = true
	return nil
}

func (n *fakeNav) GetPage() (string, error) {
	if n.locked {
		return "", errors.New("the captcha is in the way")
	}
	// The parser of free-proxy.cz: the address after "))", its port, its kind.
	row := func(ip string) string {
		return `<tr><td>document.write(Base64.decode("x"))` + ip + `</td><td>8080</td><td>http</td><td>DE</td></tr>`
	}
	return `<html><body><table id="proxy_list"><tbody>` + row(fmt.Sprintf("45.83.%d.1", n.page)) + row(fmt.Sprintf("45.83.%d.2", n.page)) +
		`</tbody></table></body></html>`, nil
}

func (n *fakeNav) IsCaptcha() (bool, error) { return n.locked, nil }

func (n *fakeNav) BypassCaptcha(ctx context.Context, by common.ReCaptchaByPasser) error {
	id, err := by.AddRequest(ctx, "http://free-proxy.cz/", "site-key")
	if err != nil {
		return err
	}
	tok, err := by.WaitForResult(ctx, id)
	if err != nil {
		return err
	}
	n.tokens = append(n.tokens, tok)
	n.locked = false
	return nil
}

type navRig struct {
	running, maxSeen, closed atomic.Int32
	pages                    int
	hold                     time.Duration
	proxies                  []string
	mu                       sync.Mutex
}

func (r *navRig) factory(_ context.Context, _ string, o browser.Options) (collector.Navigator, func(), error) {
	r.mu.Lock()
	r.proxies = append(r.proxies, o.ProxyServer)
	r.mu.Unlock()
	n := &fakeNav{pages: r.pages, running: &r.running, maxSeen: &r.maxSeen, closed: &r.closed, hold: r.hold, proxyURL: o.ProxyServer}
	return n, func() { r.running.Add(-1); r.closed.Add(1) }, nil
}

func testRunner(t *testing.T, s Settings, collectors []string, sol *fakeSolver, nav *navRig) *captchaRunner {
	t.Helper()
	s.ChromePath = ""
	plan := captchaPlan{key: "k", collectors: collectors, tuning: map[string]collectorTuning{}}
	r, err := newCaptchaRunner(plan, s, netguard.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	r.reason = "" // as if Chrome were here: the navigator is the fake
	r.solver = sol
	r.newNavigator = nav.factory
	return r
}

func TestCaptchaRunnerSolvesWithinTheBudget(t *testing.T) {
	ctx := context.Background()
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_DAILY": "3", "FPC_CAPTCHA_MAX_PAGES": "5"})
	s.StateFile = filepath.Join(t.TempDir(), "state.json")
	sol := &fakeSolver{cost: 0.003}
	nav := &navRig{pages: 2}
	r := testRunner(t, s, []string{"free-proxy-cz"}, sol, nav)
	src := r.sources()
	if len(src) != 1 || src[0].Kind != "captcha" || src[0].Name != "free-proxy-cz" {
		t.Fatalf("sources %+v", src)
	}

	// Two pages, a captcha before each.
	got, err := src[0].Collect(ctx)
	if err != nil || len(got) != 4 || sol.created != 2 {
		t.Fatalf("first run: %d proxies, %d solves, %v", len(got), sol.created, err)
	}
	if !strings.HasPrefix(nav.proxies[0], "http://127.0.0.1:") {
		t.Errorf("the browser was not sent through the guard: %q", nav.proxies[0])
	}
	if nav.closed.Load() != 1 {
		t.Error("the browser was left running")
	}
	st := r.status("free-proxy-cz")
	if !st.Available || st.Runs != 1 || st.Solves != 2 || st.Failures != 0 || st.BudgetLeft != 1 || st.Spent < 0.0059 ||
		st.Balance == nil || *st.Balance != 42 || st.LastRunAt == nil || st.NextRunAt == nil {
		t.Errorf("status after the first run: %+v", st)
	}

	// One solve left: the first page, then the budget stops it. What was
	// read is kept.
	got, err = src[0].Collect(ctx)
	if !errors.Is(err, errBudgetSpent) || len(got) != 2 || sol.created != 3 {
		t.Fatalf("second run: %d proxies, %d solves, %v", len(got), sol.created, err)
	}
	// None left: no browser is started at all.
	before := nav.closed.Load()
	if _, err := src[0].Collect(ctx); !errors.Is(err, errBudgetSpent) || nav.closed.Load() != before {
		t.Errorf("third run: %v, browsers %d -> %d", err, before, nav.closed.Load())
	}

	// A restart reads the budget and the last run back.
	r2 := testRunner(t, s, []string{"free-proxy-cz"}, sol, nav)
	if left := r2.budget.left(time.Now()); left != 0 {
		t.Errorf("after a restart %d solves left, want 0", left)
	}
	if w := r2.firstWait(time.Now()); w < 5*time.Hour || w > 6*time.Hour {
		t.Errorf("after a restart the first run waits %s, want the rest of 6 h", w)
	}
	if next := r2.budget.nextFree(time.Now()); time.Until(next) < 23*time.Hour {
		t.Errorf("next free solve at %s", next)
	}
	// The window slides: a day later the budget is whole again.
	if left := r2.budget.left(time.Now().Add(25 * time.Hour)); left != 3 {
		t.Errorf("a day later %d left, want 3", left)
	}
}

func TestCaptchaRunStopsAtMaxPages(t *testing.T) {
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_MAX_PAGES": "1"})
	sol := &fakeSolver{}
	nav := &navRig{pages: 3}
	r := testRunner(t, s, []string{"free-proxy-cz"}, sol, nav)
	got, err := r.sources()[0].Collect(context.Background())
	if err != nil || len(got) != 2 || sol.created != 1 {
		t.Errorf("one page: %d proxies, %d solves, %v", len(got), sol.created, err)
	}
	// A page with no list on it is a failure, not an empty source.
	nav.pages = 0
	r.newNavigator = func(ctx context.Context, name string, o browser.Options) (collector.Navigator, func(), error) {
		n, c, _ := nav.factory(ctx, name, o)
		return emptyNav{n}, c, nil
	}
	if _, err := r.sources()[0].Collect(context.Background()); err == nil {
		t.Error("a page without proxies was taken for a reading")
	}
}

type emptyNav struct{ collector.Navigator }

func (emptyNav) GetPage() (string, error) { return "<html><body>no connection</body></html>", nil }

func TestCaptchaCollectorsRunOneAtATime(t *testing.T) {
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_DAILY": "100"})
	sol := &fakeSolver{}
	nav := &navRig{pages: 1, hold: 50 * time.Millisecond}
	r := testRunner(t, s, []string{"free-proxy-cz", "free-proxy-lists-net"}, sol, nav)
	var wg sync.WaitGroup
	for _, src := range r.sources() {
		for range 2 {
			wg.Go(func() { _, _ = src.Collect(context.Background()) })
		}
	}
	wg.Wait()
	if nav.maxSeen.Load() != 1 {
		t.Errorf("%d browsers at once, want 1", nav.maxSeen.Load())
	}
	if nav.closed.Load() != 4 {
		t.Errorf("%d runs, want 4", nav.closed.Load())
	}
}

func TestCaptchaRunnerStopsOnAPermanentError(t *testing.T) {
	s := settingsFrom(t, map[string]string{})
	sol := &fakeSolver{fail: &ruCaptcha.APIError{ID: 10, Code: "ERROR_ZERO_BALANCE"}}
	nav := &navRig{pages: 1}
	r := testRunner(t, s, []string{"free-proxy-cz"}, sol, nav)
	src := r.sources()[0]
	if _, err := src.Collect(context.Background()); err == nil {
		t.Fatal("no error with an empty balance")
	}
	st := r.status("free-proxy-cz")
	if st.Failures == 0 || !strings.Contains(st.Reason, "ERROR_ZERO_BALANCE") || st.BudgetLeft != DefaultCaptchaDaily {
		t.Errorf("status %+v: failures counted, the reason shown, nothing taken from the budget", st)
	}
	runs := nav.closed.Load()
	if _, err := src.Collect(context.Background()); err == nil || nav.closed.Load() != runs {
		t.Errorf("a halted collector ran again: %v", err)
	}
}

// A failing or slow captcha collector never holds the lists up.
func TestCaptchaLoopDoesNotHoldTheListsUp(t *testing.T) {
	block := make(chan struct{})
	slow := Source{Name: "free-proxy-cz", Kind: "captcha", Collect: func(ctx context.Context) ([]collection.Proxy, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return nil, errors.New("no browser today")
	}}
	var reads atomic.Int32
	list := Source{Name: "list", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
		reads.Add(1)
		return []collection.Proxy{{IP: net.ParseIP("45.83.0.1"), Port: 8080}}, nil
	}}
	p := &countingOfferer{}
	f := newFeeder(p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.loopFrom(ctx, []Source{slow}, time.Hour, captchaRetry, 0)
	go f.loopFrom(ctx, []Source{list}, 20*time.Millisecond, time.Millisecond, 0)
	deadline := time.Now().Add(5 * time.Second)
	for reads.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if reads.Load() < 3 {
		t.Fatalf("the lists were read %d times while the captcha collector ran", reads.Load())
	}
	close(block)
}

type countingOfferer struct{ mu sync.Mutex }

func (c *countingOfferer) OfferSources(lists [][]pool.Candidate) []pool.OfferResult {
	return make([]pool.OfferResult, len(lists))
}
func (c *countingOfferer) SourcesRead([]pool.SourceStatus, bool) {}
func (c *countingOfferer) Forget() pool.ForgetResult             { return pool.ForgetResult{} }

func TestCaptchaWithoutABrowser(t *testing.T) {
	defer func(f func(string) (string, error)) { findBrowser = f }(findBrowser)
	findBrowser = func(explicit string) (string, error) {
		if explicit != "" {
			return browser.Find(explicit)
		}
		return "", browser.ErrNotFound
	}
	s := settingsFrom(t, map[string]string{})
	plan := captchaPlan{key: "k", collectors: []string{"free-proxy-cz"}}
	r, err := newCaptchaRunner(plan, s, netguard.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.reason == "" {
		t.Fatal("no reason without a browser")
	}
	if st := r.status("free-proxy-cz"); st.Available || !strings.Contains(st.Reason, "unavailable") {
		t.Errorf("status %+v", st)
	}
	// FPC_CHROME_PATH that names nothing is a failed start.
	s.ChromePath = filepath.Join(t.TempDir(), "chromium")
	if _, err := newCaptchaRunner(plan, s, netguard.New(nil)); err == nil || !strings.Contains(err.Error(), "FPC_CHROME_PATH") {
		t.Errorf("a missing FPC_CHROME_PATH: %v", err)
	}
}

func TestStatsAndMetricsShowTheCaptchaCollectors(t *testing.T) {
	s := settingsFrom(t, map[string]string{"FPC_CAPTCHA_DAILY": "5"})
	sol := &fakeSolver{cost: 0.5}
	nav := &navRig{pages: 1}
	r := testRunner(t, s, []string{"free-proxy-cz"}, sol, nav)
	if _, err := r.sources()[0].Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	w, err := wire.New(wire.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pool.New(pool.Config{Sender: w, DialAddr: w.DialAddr, LivenessURL: pool.DefaultLivenessURL})
	if err != nil {
		t.Fatal(err)
	}
	p.SourcesRead([]pool.SourceStatus{{Name: "free-proxy-cz", Kind: "captcha", Listed: 2}, {Name: "list", Kind: "list"}}, true)
	a := NewAPI(p, "", nil, nil)
	a.captcha = r.status
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	get := func(path string) string {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	stats := get("/v1/stats")
	if !strings.Contains(stats, `"captcha":{"available":true`) || !strings.Contains(stats, `"solves":1`) || !strings.Contains(stats, `"budget_left":4`) {
		t.Errorf("stats: %s", stats)
	}
	m := get("/metrics")
	for _, want := range []string{
		`fpc_captcha_solves_total{source="free-proxy-cz"} 1`,
		`fpc_captcha_spent_total{source="free-proxy-cz"} 0.5`,
		`fpc_captcha_available{source="free-proxy-cz"} 1`,
		"fpc_captcha_budget_left 4",
		"fpc_captcha_balance 42",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

// The browser's guard: only public addresses, only web ports.
func TestBrowserGuard(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "page "+r.URL.Path)
	}))
	defer site.Close()
	_, sitePort, _ := net.SplitHostPort(site.Listener.Addr().String())

	var dialled []string
	var mu sync.Mutex
	g := newBrowserGuard(netguard.New(nil), netip.Prefix{})
	// 45.83.0.7 stands for a public host and is the test site; everything
	// else keeps the real rule.
	public := netip.MustParseAddr("45.83.0.7")
	g.allow = func(a netip.Addr) bool { return a == public || netguard.New(nil).Public(a) }
	g.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "lists.example.com":
			// A private address first: it must be skipped, not dialled.
			return []netip.Addr{netip.MustParseAddr("10.0.0.76"), public}, nil
		case "home.example.com":
			return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
		}
		return nil, errors.New("NXDOMAIN")
	}
	g.ports[sitePort] = true
	g.connectTo = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	}
	proxyURL, err := g.start()
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	pu, _ := url.Parse(proxyURL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}

	fetch := func(u string) (int, string) {
		resp, err := c.Get(u)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := fetch("http://lists.example.com:" + sitePort + "/list"); code != 200 || body != "page /list" {
		t.Errorf("a public site: %d %q", code, body)
	}
	for _, u := range []string{
		"http://home.example.com:" + sitePort + "/", // resolves to a home address
		"http://127.0.0.1:" + sitePort + "/",        // loopback literal
		"http://10.0.0.76:" + sitePort + "/",        // a home host
		"http://router.lan:" + sitePort + "/",       // a local name
		"http://45.83.0.7:22/",                      // not a web port
		"http://[::1]:" + sitePort + "/",            // IPv6
	} {
		if code, _ := fetch(u); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", u, code)
		}
	}
	// CONNECT goes the same way.
	conn, err := net.Dial("tcp", pu.Host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "CONNECT home.example.com:%s HTTP/1.1\r\nHost: home.example.com:%s\r\n\r\n", sitePort, sitePort)
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "403") {
		t.Errorf("CONNECT to a home address: %q", buf[:n])
	}
	conn.Close()
	conn, err = net.Dial("tcp", pu.Host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "CONNECT lists.example.com:%s HTTP/1.1\r\nHost: lists.example.com:%s\r\n\r\nGET /tunnel HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", sitePort, sitePort)
	all, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(all), "200 Connection established") || !strings.Contains(string(all), "page /tunnel") {
		t.Errorf("CONNECT to a public site: %q", all)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, d := range dialled {
		if strings.HasPrefix(d, "10.") || strings.HasPrefix(d, "192.168.") || strings.HasPrefix(d, "127.") {
			t.Errorf("dialled %s", d)
		}
	}
	if g.refusedCount() < 7 {
		t.Errorf("refused %d", g.refusedCount())
	}
}

// serve --config uses ruCaptcha.rateLimit and ruCaptcha.timeOut of the YAML,
// as the one-shot command does.
func TestPlanCaptchaRateLimitAndTimeout(t *testing.T) {
	key := strings.Repeat("ab", 16)
	s := settingsFrom(t, map[string]string{})
	s.ConfigFile = writeYAML(t, "ruCaptcha:\n  apiKey: "+key+"\n  rateLimit: 2\n  timeOut: 7s\ncollectors:\n  - nane: free-proxy-cz\n")
	p, err := planCaptcha(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if p.rateLimit != 2 || p.timeOut != 7*time.Second {
		t.Fatalf("rateLimit %d, timeOut %s", p.rateLimit, p.timeOut)
	}
	o := solverOptions(p)
	lim, ok := o.RateLimiter.(*perSecond)
	if !ok || lim.n != 2 {
		t.Fatalf("rate limiter %#v", o.RateLimiter)
	}
	if o.Client == nil || o.Client.Timeout != 7*time.Second {
		t.Fatalf("client %#v", o.Client)
	}
	if o.APIKey != key {
		t.Error("the key did not come through")
	}
	// Without them: no limiter of ours, the client's default timeout.
	if o := solverOptions(captchaPlan{key: key}); o.RateLimiter != nil || o.Client != nil {
		t.Errorf("defaults: %#v", o)
	}
}

func TestPerSecond(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newPerSecond(2)
	l.now = func() time.Time { return now }
	ctx := context.Background()
	if l.Acquire(ctx) != nil || l.Acquire(ctx) != nil {
		t.Fatal("two calls in a second must pass")
	}
	if l.Acquire(ctx) == nil {
		t.Fatal("the third call in a second must wait")
	}
	now = now.Add(999 * time.Millisecond)
	if l.Acquire(ctx) == nil {
		t.Fatal("still the same second")
	}
	now = now.Add(time.Millisecond)
	if l.Acquire(ctx) != nil {
		t.Fatal("a new second must let a call through")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(l.Acquire(cctx), context.Canceled) {
		t.Error("a cancelled context must say so")
	}
}
