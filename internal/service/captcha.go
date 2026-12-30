package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/config"
	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/browser"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/collector"
	freeProxyCZNavigator "github.com/siriusfreak/free-proxy-collector/internal/collection/navigators/free-proxy-cz"
	freeProxyListsNetNavigator "github.com/siriusfreak/free-proxy-collector/internal/collection/navigators/free-proxy-lists-net"
	freeProxyCZParser "github.com/siriusfreak/free-proxy-collector/internal/collection/parsers/free-proxy-cz"
	freeProxyListsNetParser "github.com/siriusfreak/free-proxy-collector/internal/collection/parsers/free-proxy-lists-net"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	ruCaptcha "github.com/siriusfreak/free-proxy-collector/pkg/captcha/ru-captcha"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// The captcha collectors read proxy-list sites that stand behind a
// reCAPTCHA, in a headless Chrome, with the captcha solved by ruCaptcha for
// money. They are only these list sites: the service never solves a captcha
// or a JS challenge of a site a caller registers, where a challenge stays a
// refusal.

// CaptchaCollectorNames are the collectors there are, in their order.
var CaptchaCollectorNames = []string{"free-proxy-cz", "free-proxy-lists-net"}

// DefaultCaptchaCollectors run when FPC_RUCAPTCHA_KEY is set and
// FPC_CAPTCHA_COLLECTORS is not. freeproxylists.net answers "Access denied"
// to every client tried on 2026-12-30, so it is there to be asked for, not
// by default.
var DefaultCaptchaCollectors = []string{"free-proxy-cz"}

func isCaptchaCollector(name string) bool {
	for _, n := range CaptchaCollectorNames {
		if n == name {
			return true
		}
	}
	return false
}

// Defaults of the captcha collectors.
const (
	DefaultCaptchaDaily    = 20
	DefaultCaptchaMaxPages = 5
	// captchaRunTimeout bounds one run of one collector: the browser, every
	// page and every solve.
	captchaRunTimeout = 20 * time.Minute
	// captchaRetry is the first wait after a failed run (30 s for the
	// lists): a run costs money and a browser start.
	captchaRetry = 15 * time.Minute
	// captchaHalt is how long the collectors stay off after the solver said
	// something only a human can fix (a wrong key, no money).
	captchaHalt         = 24 * time.Hour
	defaultBypassTries  = 2
	defaultBypassWait   = 4 * time.Minute
	defaultPageOpens    = 2
	budgetWindow        = 24 * time.Hour
	captchaStateVersion = 1
)

// collectorTuning are the per-collector settings of the one-shot YAML.
type collectorTuning struct {
	pageOpenTries      int32
	captchaBypassTries int32
	captchaBypassWait  time.Duration
}

// captchaPlan is what the settings and the YAML ask for.
type captchaPlan struct {
	key        string
	collectors []string
	tuning     map[string]collectorTuning
	rateLimit  int32         // ruCaptcha.rateLimit: API calls per second, 0 = no limit of ours
	timeOut    time.Duration // ruCaptcha.timeOut: of one API call, 0 = the client's default
}

// planCaptcha decides which captcha collectors run. The key comes from
// FPC_RUCAPTCHA_KEY or the YAML (the environment wins); the collectors from
// FPC_CAPTCHA_COLLECTORS, else the YAML's, else the default set. Without a
// key there are none.
func planCaptcha(ctx context.Context, s Settings) (captchaPlan, error) {
	p := captchaPlan{key: s.RuCaptchaKey, tuning: map[string]collectorTuning{}}
	var fromYAML []string
	if s.ConfigFile != "" {
		cfg, err := config.New(ctx, s.ConfigFile)
		if err != nil {
			return p, errors.New("the config file " + s.ConfigFile + " cannot be read")
		}
		for _, name := range cfg.GetCollectors(ctx) {
			switch {
			case isCaptchaCollector(name):
				fromYAML = append(fromYAML, name)
				p.tuning[name] = collectorTuning{
					pageOpenTries:      cfg.GetPageOpenTries(ctx, name),
					captchaBypassTries: cfg.GetCaptchaBypassTries(ctx, name),
					captchaBypassWait:  cfg.GetCaptchaBypassTimeout(ctx, name),
				}
			case isTextList(name):
				log.Info(ctx, "config: a text list in the config is not read by the service, FPC_LISTS names the lists", zap.String("collector", name))
			default:
				log.Warn(ctx, "config: unknown collector, ignored", zap.String("collector", name))
			}
		}
		if p.key == "" {
			p.key = cfg.GetRuCaptchaApiKey(ctx)
		}
		p.rateLimit = cfg.GetRuCaptchaRateLimit(ctx)
		p.timeOut = cfg.GetRuCaptchaTimeOut(ctx)
	}
	switch {
	case s.CaptchaCollectors != nil:
		p.collectors = s.CaptchaCollectors
	case s.ConfigFile != "":
		p.collectors = fromYAML
	case p.key != "":
		p.collectors = DefaultCaptchaCollectors
	}
	if len(p.collectors) > 0 && p.key == "" {
		log.Warn(ctx, "captcha collectors are asked for but there is no ruCaptcha key (FPC_RUCAPTCHA_KEY or ruCaptcha.apiKey); they are off",
			zap.Strings("collectors", p.collectors))
		p.collectors = nil
	}
	if s.CaptchaDaily == 0 && len(p.collectors) > 0 {
		log.Warn(ctx, "FPC_CAPTCHA_DAILY=0: the captcha collectors are off", zap.Strings("collectors", p.collectors))
		p.collectors = nil
	}
	return p, nil
}

// solverOptions are the ruCaptcha client's: the key, and the rate limit and
// call timeout of the YAML when it sets them.
func solverOptions(plan captchaPlan) ruCaptcha.Options {
	o := ruCaptcha.Options{APIKey: plan.key, UserAgent: browser.UserAgent}
	if plan.rateLimit > 0 {
		o.RateLimiter = newPerSecond(int(plan.rateLimit))
	}
	if plan.timeOut > 0 {
		o.Client = &http.Client{Timeout: plan.timeOut}
	}
	return o
}

// perSecond lets at most n calls through in each second. It needs no
// goroutine of its own, so a runner that is dropped leaves nothing behind.
type perSecond struct {
	n   int
	now func() time.Time

	mu     sync.Mutex
	window time.Time
	used   int
}

func newPerSecond(n int) *perSecond { return &perSecond{n: n, now: time.Now} }

var errOverRate = errors.New("ruCaptcha.rateLimit: no call left in this second")

// Acquire takes a call of the current second, or says there is none left
// (ruCaptcha's client then tries again shortly).
func (l *perSecond) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.window) >= time.Second || now.Before(l.window) {
		l.window, l.used = now, 0
	}
	if l.used >= l.n {
		return errOverRate
	}
	l.used++
	return nil
}

// captchaCounters are one collector's.
type captchaCounters struct {
	runs, solves, failures int
	spent                  float64
	lastRun                time.Time
}

// solver is what the runner needs of ruCaptcha; the tests put a fake in.
type solver interface {
	AddRequest(ctx context.Context, pageURL, siteKey string) (string, error)
	WaitForSolution(ctx context.Context, id string) (ruCaptcha.Solution, error)
	Balance(ctx context.Context) (float64, error)
}

// navigatorFactory starts a browser for a collector.
type navigatorFactory func(ctx context.Context, name string, o browser.Options) (collector.Navigator, func(), error)

// captchaRunner runs the captcha collectors: one at a time, within the
// daily budget of solves.
type captchaRunner struct {
	solver   solver
	budget   *solveBudget
	interval time.Duration
	maxPages int
	tuning   map[string]collectorTuning
	browser  browser.Options // ProxyServer is set per run
	// reason is "" when the collectors can run here; otherwise why not.
	reason       string
	newGuard     func() *browserGuard
	newNavigator navigatorFactory
	runTimeout   time.Duration

	sem chan struct{}

	mu          sync.Mutex
	counters    map[string]*captchaCounters
	balance     *float64
	refused     int
	haltedUntil time.Time
	haltReason  string
	nextRun     time.Time
}

func newCaptchaRunner(plan captchaPlan, s Settings, guard *netguard.Policy) (*captchaRunner, error) {
	r := &captchaRunner{
		interval:     s.CaptchaInterval,
		maxPages:     s.CaptchaMaxPages,
		tuning:       plan.tuning,
		newNavigator: realNavigator,
		runTimeout:   captchaRunTimeout,
		sem:          make(chan struct{}, 1),
		counters:     map[string]*captchaCounters{},
		browser:      browser.Options{Headless: true, NoSandbox: s.ChromeNoSandbox, TempDir: os.TempDir()},
	}
	r.solver = ruCaptcha.NewWithOptions(solverOptions(plan))
	r.newGuard = func() *browserGuard { return newBrowserGuard(guard, s.NAT64) }
	path, err := findBrowser(s.ChromePath)
	switch {
	case err != nil && s.ChromePath != "":
		return nil, err // a typo in the manifest is a failed start, with the name
	case err != nil:
		r.reason = "unavailable: " + err.Error()
	default:
		r.browser.ExecPath = path
	}
	file := ""
	if s.StateFile != "" {
		file = s.StateFile + ".captcha"
	}
	r.budget = newSolveBudget(s.CaptchaDaily, file)
	for _, n := range plan.collectors {
		r.counters[n] = &captchaCounters{}
	}
	return r, nil
}

// findBrowser is browser.Find; the tests stand in for a machine without one.
var findBrowser = browser.Find

// realNavigator starts Chrome for a collector.
func realNavigator(ctx context.Context, name string, o browser.Options) (collector.Navigator, func(), error) {
	switch name {
	case "free-proxy-cz":
		n := freeProxyCZNavigator.NewWithOptions(ctx, o)
		return n, n.Close, nil
	case "free-proxy-lists-net":
		n := freeProxyListsNetNavigator.NewWithOptions(ctx, o)
		return n, n.Close, nil
	}
	return nil, nil, fmt.Errorf("no navigator for %s", name)
}

func parserFor(name string) collector.Parser {
	if name == "free-proxy-lists-net" {
		return freeProxyListsNetParser.New()
	}
	return freeProxyCZParser.New()
}

// sources are the collectors as sources of the feeder, in a stable order.
func (r *captchaRunner) sources() []Source {
	names := make([]string, 0, len(r.counters))
	for n := range r.counters {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Source, 0, len(names))
	for _, n := range names {
		out = append(out, Source{Name: n, Kind: "captcha", Collect: func(ctx context.Context) ([]collection.Proxy, error) {
			return r.collect(ctx, n)
		}})
	}
	return out
}

// firstWait is how long the loop waits before the first run: the rest of
// the interval since the last run before a restart, so that a pod that
// restarts does not pay for a run each time.
func (r *captchaRunner) firstWait(now time.Time) time.Duration {
	last := r.budget.lastRun()
	if last.IsZero() {
		return 0
	}
	return max(last.Add(r.interval).Sub(now), 0)
}

var errBudgetSpent = errors.New("the daily budget of captcha solves is spent")

func (r *captchaRunner) collect(ctx context.Context, name string) ([]collection.Proxy, error) {
	if r.reason != "" {
		return nil, errors.New(r.reason)
	}
	r.mu.Lock()
	halted, why := r.haltedUntil, r.haltReason
	r.mu.Unlock()
	if time.Now().Before(halted) {
		return nil, fmt.Errorf("off until %s: %s", halted.UTC().Format(time.RFC3339), why)
	}
	if r.budget.left(time.Now()) == 0 {
		return nil, fmt.Errorf("%w (%d in 24 h), the next is free at %s", errBudgetSpent, r.budget.limit,
			r.budget.nextFree(time.Now()).UTC().Format(time.RFC3339))
	}
	// One at a time: a browser is a few hundred megabytes, and two runs
	// would race for the budget.
	select {
	case r.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-r.sem }()

	ctx, cancel := context.WithTimeout(ctx, r.runTimeout)
	defer cancel()
	start := time.Now()
	r.budget.markRun(start)
	r.mu.Lock()
	c := r.counters[name]
	c.runs++
	c.lastRun = start
	r.nextRun = start.Add(r.interval)
	r.mu.Unlock()

	g := r.newGuard()
	proxyURL, err := g.start()
	if err != nil {
		return nil, fmt.Errorf("the browser's guard cannot listen: %w", err)
	}
	defer func() {
		g.close()
		r.mu.Lock()
		r.refused += g.refusedCount()
		r.mu.Unlock()
	}()
	o := r.browser
	o.ProxyServer = proxyURL
	nav, closeNav, err := r.newNavigator(ctx, name, o)
	if err != nil {
		return nil, err
	}
	defer closeNav()

	t := r.tuning[name]
	if t.captchaBypassTries <= 0 {
		t.captchaBypassTries = defaultBypassTries
	}
	if t.captchaBypassWait <= 0 {
		t.captchaBypassWait = defaultBypassWait
	}
	if t.pageOpenTries <= 0 {
		t.pageOpenTries = defaultPageOpens
	}
	bs := &budgetedSolver{r: r, name: name}
	col := collector.New(name, nav, parserFor(name), bs, 0, t.captchaBypassTries, t.captchaBypassWait, t.pageOpenTries).
		WithMaxPages(r.maxPages)
	proxies, err := col.Collect(ctx)
	if bs.solved > 0 {
		bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		if b, berr := r.solver.Balance(bctx); berr == nil {
			r.mu.Lock()
			r.balance = &b
			r.mu.Unlock()
		}
		bcancel()
	}
	log.Info(ctx, "captcha collector run", zap.String("source", name), zap.Int("listed", len(proxies)),
		zap.Int("solves", bs.solved), zap.Int("failed_solves", bs.failed), zap.Float64("spent", bs.spent),
		zap.Int("budget_left", r.budget.left(time.Now())), zap.Duration("took", time.Since(start)), zap.Error(err))
	if bs.budgetHit && err != nil {
		err = fmt.Errorf("%w; %v", errBudgetSpent, err)
	}
	if err == nil && len(proxies) == 0 {
		// A page that loaded but holds no list (an error page, a new
		// layout) is a failed reading, not an empty source.
		err = errors.New("the pages held no proxies")
	}
	return proxies, err
}

// budgetedSolver takes a solve from the budget before every task, and
// counts what came of it.
type budgetedSolver struct {
	r              *captchaRunner
	name           string
	solved, failed int
	spent          float64
	budgetHit      bool
	mu             sync.Mutex
}

func (b *budgetedSolver) AddRequest(ctx context.Context, pageURL, siteKey string) (string, error) {
	if !b.r.budget.take(time.Now()) {
		b.mu.Lock()
		b.budgetHit = true
		b.mu.Unlock()
		return "", errBudgetSpent
	}
	id, err := b.r.solver.AddRequest(ctx, pageURL, siteKey)
	if err != nil {
		// Nothing was created, nothing is charged.
		b.r.budget.giveBack()
		b.fail(err)
		return "", err
	}
	return id, nil
}

func (b *budgetedSolver) WaitForResult(ctx context.Context, id string) (string, error) {
	s, err := b.r.solver.WaitForSolution(ctx, id)
	if err != nil {
		b.fail(err)
		return "", err
	}
	b.mu.Lock()
	b.solved++
	b.spent += s.Cost
	b.mu.Unlock()
	b.r.mu.Lock()
	c := b.r.counters[b.name]
	c.solves++
	c.spent += s.Cost
	b.r.mu.Unlock()
	return s.Token, nil
}

func (b *budgetedSolver) fail(err error) {
	b.mu.Lock()
	b.failed++
	b.mu.Unlock()
	b.r.mu.Lock()
	defer b.r.mu.Unlock()
	b.r.counters[b.name].failures++
	var ae *ruCaptcha.APIError
	if errors.As(err, &ae) && ae.Permanent() {
		b.r.haltedUntil = time.Now().Add(captchaHalt)
		b.r.haltReason = ae.Error()
	}
}

// status is a collector's status for /v1/stats and the metrics.
func (r *captchaRunner) status(name string) *pool.CaptchaStatus {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.counters[name]
	if !ok {
		return nil
	}
	st := &pool.CaptchaStatus{
		Available: r.reason == "", Reason: r.reason,
		Runs: c.runs, Solves: c.solves, Failures: c.failures, Spent: c.spent,
		BudgetDaily: r.budget.limit, BudgetLeft: r.budget.left(now),
		RefusedByGuard: r.refused,
	}
	if r.reason == "" && now.Before(r.haltedUntil) {
		st.Reason = "off until " + r.haltedUntil.UTC().Format(time.RFC3339) + ": " + r.haltReason
	}
	if r.balance != nil {
		b := *r.balance
		st.Balance = &b
	}
	if !c.lastRun.IsZero() {
		t := c.lastRun
		st.LastRunAt = &t
	}
	if !r.nextRun.IsZero() && r.reason == "" {
		t := r.nextRun
		st.NextRunAt = &t
	}
	return st
}

// solveBudget counts the solves of the last 24 hours. With a file it is
// kept across restarts: a pod in a crash loop must not spend a day's
// budget every start.
type solveBudget struct {
	limit int
	file  string

	mu    sync.Mutex
	times []time.Time
	last  time.Time
}

type budgetFile struct {
	Version int         `json:"version"`
	Solves  []time.Time `json:"solves"`
	LastRun time.Time   `json:"last_run"`
}

func newSolveBudget(limit int, file string) *solveBudget {
	b := &solveBudget{limit: limit, file: file}
	if file == "" {
		return b
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return b
	}
	var f budgetFile
	if json.Unmarshal(data, &f) == nil && f.Version == captchaStateVersion {
		b.times, b.last = f.Solves, f.LastRun
	}
	return b
}

func (b *solveBudget) pruneLocked(now time.Time) {
	keep := b.times[:0]
	for _, t := range b.times {
		if now.Sub(t) < budgetWindow && !t.After(now.Add(time.Minute)) {
			keep = append(keep, t)
		}
	}
	b.times = keep
}

func (b *solveBudget) left(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	return max(b.limit-len(b.times), 0)
}

func (b *solveBudget) nextFree(now time.Time) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	if len(b.times) < b.limit || len(b.times) == 0 {
		return now
	}
	return b.times[len(b.times)-b.limit].Add(budgetWindow)
}

func (b *solveBudget) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	if len(b.times) >= b.limit {
		return false
	}
	b.times = append(b.times, now)
	b.saveLocked()
	return true
}

func (b *solveBudget) giveBack() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.times) > 0 {
		b.times = b.times[:len(b.times)-1]
		b.saveLocked()
	}
}

func (b *solveBudget) markRun(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = now
	b.saveLocked()
}

func (b *solveBudget) lastRun() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.last
}

// saveLocked writes the file through a temporary one; a failure is logged
// and the budget goes on in memory.
func (b *solveBudget) saveLocked() {
	if b.file == "" {
		return
	}
	data, _ := json.Marshal(budgetFile{Version: captchaStateVersion, Solves: b.times, LastRun: b.last})
	dir := filepath.Dir(b.file)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(b.file)+".*.tmp")
	if err == nil {
		_, err = tmp.Write(data)
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), b.file)
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}
	if err != nil {
		log.Warn(context.Background(), "the captcha budget cannot be saved, it is kept in memory", zap.String("file", b.file), zap.Error(err))
	}
}

func isTextList(name string) bool {
	_, ok := textlists.ByName(name)
	return ok
}
