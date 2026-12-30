package pool

import (
	"context"
	"fmt"
	"math"
	"time"
)

// Outcome is how one request through a proxy ended, for the proxy's score.
type Outcome uint8

const (
	// OK: the answer held the site's data.
	OK Outcome = iota + 1
	// Refused: the site turned the address away (403, 429, a bot page).
	Refused
	// Failed: no answer in time, or one that was not the site's.
	Failed
)

func (o Outcome) String() string {
	switch o {
	case OK:
		return "ok"
	case Refused:
		return "refused"
	case Failed:
		return "failed"
	}
	return "unknown"
}

// ParseOutcome reads an outcome as a caller reports it.
func ParseOutcome(s string) (Outcome, error) {
	switch s {
	case "ok":
		return OK, nil
	case "refused":
		return Refused, nil
	case "failed":
		return Failed, nil
	}
	return 0, fmt.Errorf("%q is not an outcome: want ok, refused or failed", s)
}

// standing is what a site made of a proxy.
type standing uint8

const (
	// stUnjudged: the site has not seen the proxy, or what it made of it is
	// void. The next pass probes it.
	stUnjudged standing = iota
	// stAccepted: usable; handed out to callers.
	stAccepted
	// stRefused: the site turned the address away. Retired until a pass
	// tries it again after the rest.
	stRefused
	// stFailed: it brought nothing usable twice in a row, or its probe did.
	// Retired until a pass tries it again.
	stFailed
)

func (s standing) String() string {
	switch s {
	case stAccepted:
		return "accepted"
	case stRefused:
		return "refused"
	case stFailed:
		return "failed"
	}
	return "unjudged"
}

func parseStanding(s string) standing {
	switch s {
	case "accepted":
		return stAccepted
	case "refused":
		return stRefused
	case "failed":
		return stFailed
	}
	return stUnjudged
}

// verdict is what the pool knows of one proxy at one site.
type verdict struct {
	state standing

	ok, fail, refused int
	strikes           int     // failures in a row; an answer clears them
	rounds            int     // times in a row it was retired as failed; lengthens the rest
	latency           float64 // ms, moving average over the answers with data
	lastStatus        int     // the HTTP status of the last answer, when known

	lastOK, lastFail, lastRefused time.Time
	judgedAt                      time.Time // when the state last changed
	retryAt                       time.Time // when a pass may try a retired one again

	uses []time.Time // leases within the last hour, oldest first
}

// trim drops the uses older than an hour.
func (v *verdict) trim(now time.Time) {
	i := 0
	for i < len(v.uses) && now.Sub(v.uses[i]) >= time.Hour {
		i++
	}
	v.uses = v.uses[i:]
}

// rank orders the usable proxies of a site, best first: the share of attempts
// that brought data (smoothed, so that one lucky answer does not outrank a
// long good record; a refusal weighs double), divided down by slowness,
// halved while the last attempt was a failure, a little lower the longer the
// last answer is ago, and stepping back behind its peers as it uses up its
// hour, so that the work spreads before the cap stops it.
func (v *verdict) rank(c *candidate, now time.Time, perHour int) float64 {
	share := float64(v.ok+1) / float64(v.ok+v.fail+2*v.refused+2)
	latency := v.latency
	if latency == 0 {
		latency = c.latency
	}
	r := share / (1 + latency/3000)
	if v.strikes > 0 {
		r /= 2
	}
	if !v.lastOK.IsZero() {
		r *= 0.75 + 0.25*math.Exp(-now.Sub(v.lastOK).Hours())
	}
	if perHour > 0 {
		r *= 1 - 0.5*math.Min(float64(len(v.uses))/float64(perHour), 1)
	}
	return r
}

// minute is one minute of a site's leases and of what callers reported.
type minute struct {
	n                           int64 // minutes since the epoch
	leases, ok, refused, failed int
}

// hour is the last sixty minutes, by minute.
type hour [60]minute

func (h *hour) at(now time.Time) *minute {
	n := now.Unix() / 60
	m := &h[n%60]
	if m.n != n {
		*m = minute{n: n}
	}
	return m
}

func (h *hour) sum(now time.Time) minute {
	n := now.Unix() / 60
	var out minute
	for _, m := range h {
		if n-m.n < 60 && n >= m.n {
			out.leases += m.leases
			out.ok += m.ok
			out.refused += m.refused
			out.failed += m.failed
		}
	}
	return out
}

// PassResult is the outcome of one validation pass.
type PassResult struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Probed     int       `json:"probed"`
	Accepted   int       `json:"accepted"`
	Refused    int       `json:"refused"`
	Failed     int       `json:"failed"`
	Usable     int       `json:"usable"` // the site's usable proxies after the pass
}

// site is one site's side of the pool. Guarded by Pool.mu.
type site struct {
	name    string
	builtin bool // the site "": no probe, the liveness check is its judge
	cfg     SiteConfig
	rules   string // what decides the meaning of an answer; see SiteConfig.rules
	// gen changes with the rules: the answer to a probe sent under the old
	// ones says nothing any more.
	gen              uint64
	created, updated time.Time

	verdicts map[string]*verdict // by candidate

	lastLease time.Time // the last lease, for the pace
	nextSlot  time.Time // the first moment not yet promised to a waiting caller

	validating bool
	stopPass   context.CancelFunc
	passDone   int
	passTotal  int
	passEnd    time.Time // end of the last pass; zero = none yet
	lastPass   PassResult

	hour    hour
	leases  uint64
	reports [4]uint64 // what callers reported, by Outcome
	probes  [4]uint64 // what the pool's own probes found, by Outcome

	// changed is closed, and replaced, whenever a proxy may have become
	// available: callers that wait for one look again.
	changed chan struct{}
}

func newSite(name string, cfg SiteConfig, now time.Time) *site {
	return &site{
		name:     name,
		cfg:      cfg,
		rules:    cfg.rules(),
		gen:      1,
		created:  now,
		updated:  now,
		verdicts: map[string]*verdict{},
		changed:  make(chan struct{}),
	}
}

// verdict returns the pair's verdict, starting one when there is none.
func (s *site) verdict(key string) *verdict {
	v := s.verdicts[key]
	if v == nil {
		v = &verdict{}
		s.verdicts[key] = v
	}
	return v
}

func (s *site) signalLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (p *Pool) signalAllLocked() {
	p.any.signalLocked()
	for _, s := range p.sites {
		s.signalLocked()
	}
}

func (s *site) refusedRest() time.Duration {
	return time.Duration(s.cfg.RefusedRestS) * time.Second
}

// failedRest is how long a proxy retired as failed rests before a pass tries
// it again: until the site's next pass on its timer the first time, and twice
// as long with every further time in a row, up to the rest of a refused one.
// Without the growth a site would get a probe from every address that cannot
// reach it, with every pass, for ever.
func (s *site) failedRest(rounds int) time.Duration {
	base := time.Duration(s.cfg.RevalidateS) * time.Second
	if base <= 0 {
		return 0
	}
	rest := base << min(max(rounds-1, 0), 10)
	return min(rest, max(s.refusedRest(), base))
}

// source says who learnt an outcome.
type source uint8

const (
	fromReport   source = iota // a caller, or the gateway
	fromProbe                  // the site's validation pass
	fromLiveness               // the liveness check, the judge of the site ""
)

// settleLocked folds one outcome into what site s knows of candidate c.
// latency and status are zero when not known.
//
// The rules are the same whoever learnt the outcome:
//   - an answer with the site's data clears the strikes and makes the proxy
//     usable, with one exception: a caller's answer does not lift a refusal.
//     It may be older than the refusal, or luck; the site's word stands until
//     the rest is over and the pool's own probe passes (for the site "", the
//     liveness check);
//   - a refusal retires the proxy for the rest of a refused one;
//   - a failure is a strike, and two in a row retire the proxy.
func (p *Pool) settleLocked(s *site, c *candidate, o Outcome, latency time.Duration, status int, now time.Time, src source) {
	v := s.verdict(c.key)
	if status > 0 {
		v.lastStatus = status
	}
	switch o {
	case OK:
		v.ok++
		v.strikes = 0
		v.lastOK = now
		if ms := float64(latency) / float64(time.Millisecond); ms > 0 {
			if v.latency == 0 {
				v.latency = ms
			} else {
				v.latency = 0.7*v.latency + 0.3*ms
			}
		}
		lift := v.state != stAccepted
		if v.state == stRefused {
			// A refusal that came while a probe was on its way moved the rest
			// into the future, so the probe's answer does not lift it either.
			lift = src != fromReport && !now.Before(v.retryAt)
		}
		if lift {
			v.state, v.judgedAt, v.retryAt, v.rounds = stAccepted, now, time.Time{}, 0
			s.signalLocked()
		}
	case Refused:
		v.refused++
		v.lastRefused = now
		v.state, v.judgedAt = stRefused, now
		v.retryAt = now.Add(s.refusedRest())
	case Failed:
		v.fail++
		v.strikes++
		v.lastFail = now
		switch {
		case v.state == stRefused:
			// Still refused; a failure does not shorten the rest.
		case v.state == stAccepted && v.strikes < 2:
			// One failure is a strike, not a retirement: free proxies hiccup.
		case v.state == stFailed && src == fromReport:
			// Already out; the report of a request sent before adds nothing
			// to the rest.
		default:
			v.rounds++
			v.state, v.judgedAt = stFailed, now
			v.retryAt = now.Add(s.failedRest(v.rounds))
		}
		if src == fromReport && c.alive {
			// It may simply be gone: find out before the next caller gets it
			// for another site.
			c.recheck = true
			wake(p.wakeLive)
		}
	}
}

// usableLocked is the number of proxies a lease could choose from for the
// site right now, the hourly cap aside.
func (p *Pool) usableLocked(s *site) int {
	n := 0
	for key, v := range s.verdicts {
		if v.state != stAccepted {
			continue
		}
		if c := p.cands[key]; c != nil && c.speaks() {
			n++
		}
	}
	return n
}
