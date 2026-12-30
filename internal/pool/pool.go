// Package pool is the service's pool of free public proxies: it knows which
// addresses the lists name, which of them are proxies at all right now, which
// of those a given site accepts, and which one the next request should take.
//
// "Alive" is not "accepted by a site": of the live proxies the airline sites
// measured on 2026-12-26 accepted 4 to 22%, and those wore out within tens of
// requests. So the pool is sifted all the time and per site:
//
//   - candidates are offered by the sources (Offer) and kept only when they
//     are public IPv4 addresses;
//   - a liveness check, one small HTTPS request with TLS verified, tells which
//     candidates are proxies and what address sites see them as (liveness.go);
//   - a validation pass sends a site's own probe through the live ones that
//     the site has not judged yet and marks each accepted, refused or failed
//     (pass.go);
//   - a score per proxy and site decides who is handed out next; one refusal
//     or two failures in a row retire a proxy for that site (score.go);
//   - callers take a proxy with Lease and tell with Report how it went, which
//     moves the scores exactly as the pool's own probes do (lease.go).
//
// Sites refuse by address, so two candidates that go out from the same
// address are one proxy: the first live one speaks for the address, the others
// are its doubles and are neither probed nor handed out.
//
// Everything is guarded by one mutex. No lock is held across a network call.
package pool

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// Defaults of the pool.
const (
	// DefaultLivenessURL answers with the caller's address and nothing else.
	DefaultLivenessURL = "https://api.ipify.org"
	// DefaultLivenessTimeout bounds one liveness check. The wire gives up on
	// a SYN that is not answered much sooner.
	DefaultLivenessTimeout = 12 * time.Second
	DefaultLiveInterval    = 5 * time.Minute
	DefaultDeadInterval    = 2 * time.Hour
	// DefaultDeadMax is where the growing interval of a dead candidate stops.
	DefaultDeadMax = 24 * time.Hour
	// DefaultComeback is how soon a proxy that worked and then missed a check
	// is looked at again: free proxies hiccup, and most that miss one check
	// answer the next.
	DefaultComeback = time.Minute
	// DefaultSecondLook is how soon an address that missed its first check
	// is looked at once more before the schedule of the dead. A free proxy
	// answers about every other check: in the live run of 2026-12-27 a third
	// of the addresses that answered once missed their next check, and 3 % of
	// those that had never answered did answer, twice in a row, half an hour
	// later. With the dead interval alone they waited two hours, and the live
	// count fell from 380 to 64 in the first half hour.
	DefaultSecondLook = 15 * time.Minute
	// DefaultForgetAfter: a candidate no source has named for this long, and
	// that is not alive, is dropped. The service sets it from the interval of
	// its lists: three readings without the address.
	DefaultForgetAfter = 24 * time.Hour
	// DefaultForgetFails and DefaultForgetDead: under the cap, a candidate
	// that missed this many checks in a row and has not answered for this
	// long gives its place to an address that waits outside (lifecycle.go).
	// On the dead schedule that is the third miss, about six hours after the
	// first look; for one that worked, four hours after its last answer.
	DefaultForgetFails = 3
	DefaultForgetDead  = 4 * time.Hour
	// DefaultFailedRetryBelowFloor is how soon a site below its floor probes
	// again a proxy whose first probe failed: a free proxy that timed out once
	// often answers the next time, and while the site lacks proxies a second
	// look is worth one more request from that address.
	DefaultFailedRetryBelowFloor = 5 * time.Minute
	// DefaultStaleAfter: what a site made of a proxy is void once the proxy
	// was gone for longer than this.
	DefaultStaleAfter          = time.Hour
	DefaultLivenessConcurrency = 150
	DefaultValidateConcurrency = 30
	// DefaultProbeConcurrency bounds the probes in flight over all sites
	// together. With the liveness checks and the gateway's tunnels it is what
	// the process can have open at once, whatever the number of sites.
	DefaultProbeConcurrency = 120
	// DefaultTopUpGap is the least pause between two passes of a site that is
	// below its floor: long enough for the liveness checks to bring new
	// candidates, short enough to fill a new pool quickly.
	DefaultTopUpGap = 15 * time.Second
	DefaultLeaseTTL = 2 * time.Minute
	DefaultTopK     = 5
	DefaultTick     = 500 * time.Millisecond
	// A blackout is suspected when this many proxies that used to answer
	// missed their check and nothing at all has answered for this long.
	DefaultBlackoutMisses = 8
	DefaultBlackoutAfter  = time.Minute
)

// Sender sends one request once through one proxy and hands the answer to
// handle. *wire.Wire is the real one; the pool never opens connections itself.
type Sender interface {
	Do(ctx context.Context, via wire.Proxy, r wire.Request, handle func(*http.Response) error) error
}

// Config is what New needs. Zero numbers and durations mean the defaults.
type Config struct {
	// Sender carries the liveness checks and the probes. Required.
	Sender Sender
	// Guard says which addresses may be candidates. nil = the built-in rule.
	Guard *netguard.Policy
	// DialAddr is the address a caller connects to for a proxy: the proxy's
	// own, or its NAT64 form. nil = the proxy's own.
	DialAddr func(netip.AddrPort) string

	LivenessURL     string
	LivenessTimeout time.Duration
	LiveInterval    time.Duration // how often a live candidate is checked again
	DeadInterval    time.Duration // how often a dead one is; doubles with every further miss
	DeadMax         time.Duration // where the doubling stops
	Comeback        time.Duration
	// SecondLook: how soon a candidate that never answered is checked again
	// after its first miss; then the dead schedule. Not below Comeback, and
	// no second look when it is not shorter than DeadInterval.
	SecondLook  time.Duration
	ForgetAfter time.Duration
	StaleAfter  time.Duration
	// ForgetFails and ForgetDead: when a candidate that does not answer gives
	// its place away under the cap.
	ForgetFails int
	ForgetDead  time.Duration
	// FailedRetryBelowFloor: how soon a site below min_usable probes again a
	// proxy retired after its first failed round.
	FailedRetryBelowFloor time.Duration

	LivenessConcurrency int // liveness checks in flight
	ValidateConcurrency int // probes in flight per site
	ProbeConcurrency    int // probes in flight over all sites
	// MaxCandidates caps the pool. 0 = no cap. Under the cap the pool keeps
	// the live candidates and turns the dead ones over: every reading of the
	// lists gives the places of the dead to addresses never tried, then to
	// those whose next check is due (lifecycle.go). A cap for development:
	// the whole lists take ten minutes to look through.
	MaxCandidates int

	TopUpGap time.Duration
	LeaseTTL time.Duration
	// TopK is among how many of the best proxies a lease chooses.
	TopK int
	// NoJitter makes every interval exact. Tests only: in production checks
	// that fall due together are spread by a tenth.
	NoJitter bool
	// Tick is how often the loops look for work that is due.
	Tick time.Duration

	BlackoutMisses int
	BlackoutAfter  time.Duration
}

// Candidate is an address a source named.
type Candidate struct {
	Scheme wire.Scheme
	Addr   netip.AddrPort
}

// URL is the candidate as the pool names it: "http://203.0.113.7:8080".
func (c Candidate) URL() string { return string(c.Scheme) + "://" + c.Addr.String() }

// candidate is one address of the lists. Everything is guarded by Pool.mu.
type candidate struct {
	key    string // scheme://ip:port
	scheme wire.Scheme
	addr   netip.AddrPort

	firstSeen time.Time
	listedAt  time.Time // the last time a source named it
	checkedAt time.Time // the last liveness check; zero = never
	aliveAt   time.Time // the last time it answered; zero = never
	nextAt    time.Time // when the next check is due
	fails     int       // liveness checks missed in a row
	recheck   bool      // look at it now, whatever its schedule says
	checking  bool      // a check is in flight
	first     bool      // still counted in the pool's first look at everything

	alive   bool
	exit    netip.Addr // the address sites see it as
	latency float64    // ms, moving average over the checks it answered
	// dupOf is the candidate that speaks for the same exit address; nil =
	// this one does.
	dupOf *candidate
}

func (c *candidate) proxy() wire.Proxy { return wire.Proxy{Scheme: c.scheme, Addr: c.addr} }

// speaks reports whether the candidate can carry requests: alive, and the
// speaker of its exit address.
func (c *candidate) speaks() bool { return c.alive && c.dupOf == nil }

// Pool is the pool. It is safe for concurrent use.
type Pool struct {
	cfg      Config
	wakeLive chan struct{} // new candidates, or one to look at now
	wakePass chan struct{} // a site wants a pass
	// probeSlots bounds the probes of all sites together (ProbeConcurrency).
	probeSlots chan struct{}

	mu      sync.Mutex
	rnd     *rand.Rand
	started time.Time
	cands   map[string]*candidate
	// outside are addresses the lists name that were candidates and gave
	// their place away under the cap: what is known of them decides when
	// they come back (lifecycle.go).
	outside map[string]*outsider
	exits   map[netip.Addr]*candidate // exit address → the candidate that speaks for it
	sites   map[string]*site          // the registered sites
	any     *site                     // the built-in site "": every live proxy
	leases  map[string]*lease

	// Readiness: the first look at everything the sources named.
	sourcesRead bool
	firstLeft   int
	ready       bool
	readyAt     time.Time

	// Blackout watch (liveness.go).
	lastAnswer   time.Time
	misses       int
	ownTroubleAt time.Time // the last warning about this process's own lack of sockets

	listsAt  time.Time
	sources  []SourceStatus
	inFlight int // liveness checks in flight
	counts   counters

	passes sync.WaitGroup // passes in flight
}

// counters are totals since start, for the metrics.
type counters struct {
	checksAlive, checksDead, checksFrozen uint64
	droppedReports                        uint64
	// The lifecycle of candidates (lifecycle.go).
	forgotUnlisted, forgotDead, replaced, readmitted uint64
}

// New checks the configuration and fills in the defaults. It sends nothing
// and starts nothing: Run does.
func New(cfg Config) (*Pool, error) {
	if cfg.Sender == nil {
		return nil, errors.New("pool: Config.Sender is required")
	}
	for _, d := range []*time.Duration{&cfg.LivenessTimeout, &cfg.LiveInterval, &cfg.DeadInterval, &cfg.DeadMax, &cfg.Comeback,
		&cfg.ForgetAfter, &cfg.StaleAfter, &cfg.TopUpGap, &cfg.LeaseTTL, &cfg.Tick, &cfg.BlackoutAfter,
		&cfg.ForgetDead, &cfg.FailedRetryBelowFloor, &cfg.SecondLook} {
		if *d < 0 {
			return nil, errors.New("pool: a negative duration in the configuration")
		}
	}
	for _, n := range []int{cfg.LivenessConcurrency, cfg.ValidateConcurrency, cfg.ProbeConcurrency, cfg.MaxCandidates, cfg.TopK,
		cfg.BlackoutMisses, cfg.ForgetFails} {
		if n < 0 {
			return nil, errors.New("pool: a negative number in the configuration")
		}
	}
	setDuration := func(d *time.Duration, def time.Duration) {
		if *d == 0 {
			*d = def
		}
	}
	setInt := func(n *int, def int) {
		if *n == 0 {
			*n = def
		}
	}
	setDuration(&cfg.LivenessTimeout, DefaultLivenessTimeout)
	setDuration(&cfg.LiveInterval, DefaultLiveInterval)
	setDuration(&cfg.DeadInterval, DefaultDeadInterval)
	setDuration(&cfg.DeadMax, DefaultDeadMax)
	setDuration(&cfg.Comeback, DefaultComeback)
	setDuration(&cfg.SecondLook, DefaultSecondLook)
	if cfg.SecondLook < cfg.Comeback {
		cfg.SecondLook = cfg.Comeback
	}
	setDuration(&cfg.ForgetAfter, DefaultForgetAfter)
	setDuration(&cfg.StaleAfter, DefaultStaleAfter)
	setDuration(&cfg.ForgetDead, DefaultForgetDead)
	setDuration(&cfg.FailedRetryBelowFloor, DefaultFailedRetryBelowFloor)
	setDuration(&cfg.TopUpGap, DefaultTopUpGap)
	setDuration(&cfg.LeaseTTL, DefaultLeaseTTL)
	setDuration(&cfg.Tick, DefaultTick)
	setDuration(&cfg.BlackoutAfter, DefaultBlackoutAfter)
	setInt(&cfg.LivenessConcurrency, DefaultLivenessConcurrency)
	setInt(&cfg.ValidateConcurrency, DefaultValidateConcurrency)
	setInt(&cfg.ProbeConcurrency, DefaultProbeConcurrency)
	setInt(&cfg.ForgetFails, DefaultForgetFails)
	setInt(&cfg.TopK, DefaultTopK)
	setInt(&cfg.BlackoutMisses, DefaultBlackoutMisses)
	if cfg.DeadMax < cfg.DeadInterval {
		cfg.DeadMax = cfg.DeadInterval
	}
	if cfg.LivenessURL == "" {
		cfg.LivenessURL = DefaultLivenessURL
	}
	if u, err := url.Parse(cfg.LivenessURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("pool: Config.LivenessURL must be an https URL")
	}
	if cfg.Guard == nil {
		cfg.Guard = netguard.New(nil)
	}
	if cfg.DialAddr == nil {
		cfg.DialAddr = func(ap netip.AddrPort) string { return ap.String() }
	}
	now := time.Now()
	p := &Pool{
		cfg:        cfg,
		wakeLive:   make(chan struct{}, 1),
		wakePass:   make(chan struct{}, 1),
		probeSlots: make(chan struct{}, cfg.ProbeConcurrency),
		rnd:        rand.New(rand.NewPCG(uint64(now.UnixNano()), uint64(now.Unix())^0x9e3779b97f4a7c15)),
		started:    now,
		cands:      map[string]*candidate{},
		outside:    map[string]*outsider{},
		exits:      map[netip.Addr]*candidate{},
		sites:      map[string]*site{},
		leases:     map[string]*lease{},
		lastAnswer: now,
	}
	p.any = newSite("", SiteConfig{PerProxyHour: DefaultPerProxyHour, RefusedRestS: DefaultRefusedRestS}, now)
	p.any.builtin = true
	return p, nil
}

// wake tells a loop that there is work, without waiting for it.
func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// jitter spreads an interval by a tenth either way, so that candidates that
// were checked together do not fall due together for ever.
func (p *Pool) jitter(d time.Duration) time.Duration {
	if p.cfg.NoJitter || d <= 0 {
		return d
	}
	return time.Duration(float64(d) * (0.9 + 0.2*p.rnd.Float64()))
}

func (p *Pool) dropLocked(key string, c *candidate) {
	if c.alive {
		c.alive = false
		p.leaveExit(c)
	}
	if c.first {
		c.first = false
		p.firstLeft--
	}
	delete(p.cands, key)
	delete(p.any.verdicts, key)
	for _, s := range p.sites {
		delete(s.verdicts, key)
	}
	p.maybeReadyLocked(time.Now())
}

// SourceStatus is what one source of candidates gave when it was last read.
type SourceStatus struct {
	Name   string    `json:"name"`
	Kind   string    `json:"kind"` // "list", "file" or "captcha"
	ReadAt time.Time `json:"read_at"`
	Listed int       `json:"listed"` // addresses it named
	New    int       `json:"new"`    // of them, not known before
	// Dropped are the addresses left out: not public, of a kind the service
	// does not speak, or over the cap.
	Dropped int `json:"dropped"`
	// Under the cap (lifecycle.go): tried addresses that took a place again,
	// tried ones left waiting outside, and dead candidates that gave their
	// place to this source's newcomers.
	Back     int    `json:"back"`
	Waiting  int    `json:"waiting"`
	Replaced int    `json:"replaced"`
	Error    string `json:"error,omitempty"` // why it could not be read; "" = read
	// Captcha is the solver's side of a captcha collector, filled in by the
	// service when it answers; nil for the other kinds.
	Captcha *CaptchaStatus `json:"captcha,omitempty"`
}

// CaptchaStatus is how a captcha collector stands. Money is in the
// solver account's currency, as its API reports it.
type CaptchaStatus struct {
	// Available is false when it cannot run here at all (no browser);
	// Reason says why.
	Available bool    `json:"available"`
	Reason    string  `json:"reason,omitempty"`
	Runs      int     `json:"runs"`     // since start
	Solves    int     `json:"solves"`   // captchas solved since start
	Failures  int     `json:"failures"` // solves that failed since start
	Spent     float64 `json:"spent"`    // since start
	// The budget is shared by every captcha collector: solves in the last
	// 24 hours, counted across restarts when there is a state file.
	BudgetDaily int        `json:"budget_daily"`
	BudgetLeft  int        `json:"budget_left"`
	Balance     *float64   `json:"balance,omitempty"` // the account's, after the last run that solved one
	LastRunAt   *time.Time `json:"last_run_at,omitempty"`
	NextRunAt   *time.Time `json:"next_run_at,omitempty"`
	// RefusedByGuard are the browser's requests the guard refused since
	// start: addresses that are not public, ports a page does not use.
	RefusedByGuard int `json:"refused_by_guard"`
}

// SourcesRead records a reading of the sources. ok says that at least one
// source was read: only then is "the lists were read at" moved, and only then
// can the first look at everything be complete.
func (p *Pool) SourcesRead(status []SourceStatus, ok bool) {
	now := time.Now()
	p.mu.Lock()
	p.sources = append([]SourceStatus(nil), status...)
	if ok {
		p.listsAt = now
		p.sourcesRead = true
	}
	p.maybeReadyLocked(now)
	p.mu.Unlock()
}

// maybeReadyLocked marks the pool ready once the sources were read and every
// candidate they named has been looked at once. It stays ready afterwards:
// candidates of later readings are ordinary work.
func (p *Pool) maybeReadyLocked(now time.Time) {
	if p.ready || !p.sourcesRead || p.firstLeft > 0 || len(p.cands) == 0 {
		return
	}
	p.ready = true
	p.readyAt = now
	p.signalAllLocked()
}

// Health is what the health endpoint answers: whether the first look at
// everything has finished, and how many proxies answer right now.
func (p *Pool) Health() (ready bool, alive int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ready, p.aliveLocked()
}

func (p *Pool) aliveLocked() int {
	n := 0
	for _, c := range p.cands {
		if c.alive {
			n++
		}
	}
	return n
}

// joinExit records the address c goes out from. The first live candidate of
// an address speaks for it; the others are its doubles until the speaker dies.
func (p *Pool) joinExit(c *candidate, exit netip.Addr) {
	if c.exit != exit && c.exit.IsValid() {
		p.leaveExit(c)
	}
	c.exit = exit
	if speaker := p.exits[exit]; speaker != nil && speaker != c {
		c.dupOf = speaker
		return
	}
	p.exits[exit] = c
	c.dupOf = nil
}

// leaveExit takes c out of its exit address, because it died or goes out from
// another address now. If it spoke for the address, the quickest live double
// takes over, and with the address it takes over the refusals: a site that
// turned the address away does not care through which door it came.
func (p *Pool) leaveExit(c *candidate) {
	exit := c.exit
	c.dupOf = nil
	if p.exits[exit] != c {
		return
	}
	delete(p.exits, exit)
	var heir *candidate
	for _, o := range p.cands {
		if o == c || !o.alive || o.exit != exit {
			continue
		}
		if heir == nil || o.latency < heir.latency || (o.latency == heir.latency && o.key < heir.key) {
			heir = o
		}
	}
	if heir == nil {
		return
	}
	p.exits[exit] = heir
	heir.dupOf = nil
	for _, o := range p.cands {
		if o != c && o != heir && o.alive && o.exit == exit {
			o.dupOf = heir
		}
	}
	for _, s := range p.sites {
		old := s.verdicts[c.key]
		if old == nil || old.state != stRefused {
			continue
		}
		v := s.verdict(heir.key)
		if v.state != stRefused {
			v.state, v.judgedAt, v.retryAt = stRefused, old.judgedAt, old.retryAt
		}
	}
}
