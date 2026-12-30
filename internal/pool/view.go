package pool

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// MaxSites bounds the registry: every site costs a probe per live proxy.
const MaxSites = 64

// ErrTooManySites is returned for a new site when the registry is full.
var ErrTooManySites = errors.New("pool: the registry of sites is full")

// PassProgress is how far a running pass has come.
type PassProgress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

// ReportCounts are outcomes callers reported.
type ReportCounts struct {
	OK      int `json:"ok"`
	Refused int `json:"refused"`
	Failed  int `json:"failed"`
}

// SiteNumbers are a site's numbers as of now. A proxy is counted once per
// exit address, and only while it answers its liveness checks.
type SiteNumbers struct {
	// Usable proxies: accepted by the site and not retired.
	Usable int `json:"usable"`
	// Available are the usable ones that still have a lease to spare this
	// hour.
	Available int `json:"available"`
	// Retired = Refused + Failed: out until a pass tries them again.
	Retired int `json:"retired"`
	Refused int `json:"refused"`
	Failed  int `json:"failed"`
	// Unjudged live proxies: the next pass probes them.
	Unjudged   int           `json:"unjudged"`
	Validating bool          `json:"validating"`
	Pass       *PassProgress `json:"pass,omitempty"`

	LeasesLastHour  int          `json:"leases_last_hour"`
	ReportsLastHour ReportCounts `json:"reports_last_hour"`
	// PassRateLastHour is the share of the last hour's reports that were
	// "ok"; null without reports.
	PassRateLastHour *float64 `json:"pass_rate_last_hour"`
	// LastValidation is the last pass that ran to its end; null before the
	// first.
	LastValidation *PassResult `json:"last_validation"`

	// Totals since the service started, for the metrics.
	LeasesTotal  uint64    `json:"-"`
	ReportsTotal [4]uint64 `json:"-"` // by Outcome
	ProbesTotal  [4]uint64 `json:"-"` // by Outcome
}

// SiteView is a registered site with its settings and its numbers.
type SiteView struct {
	Site string `json:"site"`
	SiteConfig
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
	Numbers   SiteNumbers `json:"numbers"`
}

// SiteStats is one site's part of Stats. The built-in site of every live
// proxy is the one with the empty name.
type SiteStats struct {
	Site string `json:"site"`
	SiteNumbers
}

// PutSite registers a site or replaces its settings. New limits take effect
// at once. A new probe or new rules void what the site made of every proxy
// before: the proxies are judged again, starting now.
func (p *Pool) PutSite(name string, in SiteInput) (view SiteView, created bool, err error) {
	cfg, err := in.normalize(name, p.cfg.Guard)
	if err != nil {
		return SiteView{}, false, err
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sites[name]
	switch {
	case s == nil:
		if len(p.sites) >= MaxSites {
			return SiteView{}, false, ErrTooManySites
		}
		s = newSite(name, cfg, now)
		p.sites[name] = s
		created = true
	case s.rules != cfg.rules():
		s.cfg, s.rules, s.updated = cfg, cfg.rules(), now
		s.gen++
		if s.stopPass != nil {
			s.stopPass()
		}
		// Only the uses stay: the site did see those requests this hour.
		for key, v := range s.verdicts {
			if len(v.uses) == 0 {
				delete(s.verdicts, key)
				continue
			}
			s.verdicts[key] = &verdict{uses: v.uses}
		}
		s.passEnd, s.lastPass = time.Time{}, PassResult{}
	default:
		s.cfg, s.updated = cfg, now
	}
	wake(p.wakePass)
	return p.siteViewLocked(s, now), created, nil
}

// DeleteSite removes a site and what it made of every proxy.
func (p *Pool) DeleteSite(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sites[name]
	if s == nil {
		return false
	}
	if s.stopPass != nil {
		s.stopPass()
	}
	delete(p.sites, name)
	for id, l := range p.leases {
		if l.site == s && !l.held {
			delete(p.leases, id)
		}
	}
	// Callers that wait for a proxy of the site learn that it is gone.
	s.signalLocked()
	return true
}

// Site returns one registered site.
func (p *Pool) Site(name string) (SiteView, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sites[name]
	if s == nil {
		return SiteView{}, false
	}
	return p.siteViewLocked(s, time.Now()), true
}

// Sites returns the registered sites, by name.
func (p *Pool) Sites() []SiteView {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]SiteView, 0, len(p.sites))
	for _, s := range p.sites {
		out = append(out, p.siteViewLocked(s, now))
	}
	slices.SortFunc(out, func(a, b SiteView) int { return strings.Compare(a.Site, b.Site) })
	return out
}

func (p *Pool) siteViewLocked(s *site, now time.Time) SiteView {
	return SiteView{Site: s.name, SiteConfig: s.cfg, CreatedAt: s.created, UpdatedAt: s.updated, Numbers: p.numbersLocked(s, now)}
}

func (p *Pool) numbersLocked(s *site, now time.Time) SiteNumbers {
	n := SiteNumbers{Validating: s.validating, LeasesTotal: s.leases, ReportsTotal: s.reports, ProbesTotal: s.probes}
	for _, c := range p.exits {
		v := s.verdicts[c.key]
		switch {
		case v == nil || v.state == stUnjudged:
			n.Unjudged++
		case v.state == stAccepted:
			n.Usable++
			v.trim(now)
			if len(v.uses) < s.cfg.PerProxyHour {
				n.Available++
			}
		case v.state == stRefused:
			n.Refused++
		default:
			n.Failed++
		}
	}
	n.Retired = n.Refused + n.Failed
	if s.validating {
		n.Pass = &PassProgress{Done: s.passDone, Total: s.passTotal}
	}
	h := s.hour.sum(now)
	n.LeasesLastHour = h.leases
	n.ReportsLastHour = ReportCounts{OK: h.ok, Refused: h.refused, Failed: h.failed}
	if all := h.ok + h.refused + h.failed; all > 0 {
		rate := float64(h.ok) / float64(all)
		n.PassRateLastHour = &rate
	}
	if !s.passEnd.IsZero() {
		last := s.lastPass
		n.LastValidation = &last
	}
	return n
}

// ProxyView is one usable proxy of a site with its score.
type ProxyView struct {
	Scheme string `json:"scheme"`
	Addr   string `json:"addr"`
	URL    string `json:"url"`
	// Dial is the address to connect to: Addr, or its NAT64 form.
	Dial   string `json:"dial"`
	ExitIP string `json:"exit_ip"`
	// Score orders the proxies, best first; see verdict.rank.
	Score     float64 `json:"score"`
	LatencyMS int     `json:"latency_ms"`
	Successes int     `json:"successes"`
	Failures  int     `json:"failures"`
	Refusals  int     `json:"refusals"`
	// Strikes are failures in a row; the second retires the proxy.
	Strikes        int        `json:"strikes"`
	LastSuccess    *time.Time `json:"last_success"`
	LastStatus     int        `json:"last_status,omitempty"`
	LeasesLastHour int        `json:"leases_last_hour"`
	// Capped: at its hourly cap, not handed out right now.
	Capped bool `json:"capped"`
}

// Best lists the usable proxies of a site, best first, at most limit of them
// (0 = all). Those at their hourly cap come last.
func (p *Pool) Best(siteName string, limit int) ([]ProxyView, error) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.siteLocked(siteName)
	if s == nil {
		return nil, ErrUnknownSite
	}
	out := []ProxyView{}
	for key, v := range s.verdicts {
		if v.state != stAccepted {
			continue
		}
		c := p.cands[key]
		if c == nil || !c.speaks() {
			continue
		}
		v.trim(now)
		latency := v.latency
		if latency == 0 {
			latency = c.latency
		}
		pv := ProxyView{
			Scheme:         string(c.scheme),
			Addr:           c.addr.String(),
			URL:            c.key,
			Dial:           p.cfg.DialAddr(c.addr),
			ExitIP:         c.exit.String(),
			Score:          v.rank(c, now, s.cfg.PerProxyHour),
			LatencyMS:      int(latency + 0.5),
			Successes:      v.ok,
			Failures:       v.fail,
			Refusals:       v.refused,
			Strikes:        v.strikes,
			LastStatus:     v.lastStatus,
			LeasesLastHour: len(v.uses),
			Capped:         len(v.uses) >= s.cfg.PerProxyHour,
		}
		if !v.lastOK.IsZero() {
			t := v.lastOK
			pv.LastSuccess = &t
		}
		out = append(out, pv)
	}
	slices.SortFunc(out, func(a, b ProxyView) int {
		if a.Capped != b.Capped {
			if b.Capped {
				return -1
			}
			return 1
		}
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.URL, b.URL)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Stats is the state of the pool as of now.
type Stats struct {
	// Ready: the first look at everything the sources named has finished.
	Ready     bool       `json:"ready"`
	StartedAt time.Time  `json:"started_at"`
	ReadyAt   *time.Time `json:"ready_at"`
	// Candidates are the addresses known from the sources.
	Candidates int `json:"candidates"`
	// Alive answered their last liveness check.
	Alive int `json:"alive"`
	// Exits are the different addresses the live ones go out from: what a
	// site can tell apart.
	Exits int `json:"exits"`
	// Unchecked were never looked at yet.
	Unchecked int `json:"unchecked"`
	// Outside are listed addresses that were looked at and gave their place
	// away under the cap: they come back when their check is due and a place
	// is free. Always 0 without a cap.
	Outside int `json:"outside"`
	// Checking are the liveness checks in flight.
	Checking int `json:"checking"`
	// Blackout: nothing answers, which is taken for this side's trouble and
	// not for the death of every proxy.
	Blackout bool `json:"blackout"`
	// ListsReadAt is the last reading of the sources that got at least one.
	ListsReadAt *time.Time     `json:"lists_read_at"`
	Sources     []SourceStatus `json:"sources"`
	OpenLeases  int            `json:"open_leases"`
	Sites       []SiteStats    `json:"sites"`

	// Totals since the service started, for the metrics.
	ChecksAlive    uint64 `json:"-"`
	ChecksDead     uint64 `json:"-"`
	ChecksFrozen   uint64 `json:"-"`
	DroppedReports uint64 `json:"-"`
	// The lifecycle of candidates: dropped because no list names them,
	// put outside because they are dead for long, put outside for a
	// newcomer, and taken back in.
	ForgottenUnlisted uint64 `json:"-"`
	ForgottenDead     uint64 `json:"-"`
	Replaced          uint64 `json:"-"`
	Readmitted        uint64 `json:"-"`
}

// Stats returns the numbers as of now. The built-in site comes first, the
// registered ones follow by name.
func (p *Pool) Stats() Stats {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Stats{
		Ready:          p.ready,
		StartedAt:      p.started,
		Candidates:     len(p.cands),
		Exits:          len(p.exits),
		Checking:       p.inFlight,
		Blackout:       p.blackoutLocked(now),
		Sources:        append([]SourceStatus{}, p.sources...),
		OpenLeases:     len(p.leases),
		ChecksAlive:    p.counts.checksAlive,
		ChecksDead:     p.counts.checksDead,
		ChecksFrozen:   p.counts.checksFrozen,
		DroppedReports: p.counts.droppedReports,
		Outside:        len(p.outside),

		ForgottenUnlisted: p.counts.forgotUnlisted,
		ForgottenDead:     p.counts.forgotDead,
		Replaced:          p.counts.replaced,
		Readmitted:        p.counts.readmitted,
	}
	if p.ready {
		t := p.readyAt
		st.ReadyAt = &t
	}
	if !p.listsAt.IsZero() {
		t := p.listsAt
		st.ListsReadAt = &t
	}
	for _, c := range p.cands {
		if c.alive {
			st.Alive++
		}
		if c.checkedAt.IsZero() {
			st.Unchecked++
		}
	}
	st.Sites = append(st.Sites, SiteStats{Site: "", SiteNumbers: p.numbersLocked(p.any, now)})
	names := make([]string, 0, len(p.sites))
	for name := range p.sites {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		st.Sites = append(st.Sites, SiteStats{Site: name, SiteNumbers: p.numbersLocked(p.sites[name], now)})
	}
	return st
}
