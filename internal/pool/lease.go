package pool

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// MaxWait is the longest a caller may wait for a proxy.
const MaxWait = time.Minute

var (
	// ErrUnknownSite: the site was never registered, or was removed.
	ErrUnknownSite = errors.New("pool: unknown site")
	// ErrUnknownLease: the lease is unknown, expired, or reported already.
	ErrUnknownLease = errors.New("pool: unknown or expired lease")
	// ErrUnknownProxy: no candidate of the pool has that address.
	ErrUnknownProxy = errors.New("pool: unknown proxy")
)

// Reasons why no proxy could be handed out.
const (
	// NoProxy: the site has no usable proxy that is free right now.
	NoProxy = "no_proxy"
	// Pace: the site's next free moment is further away than the caller
	// waits.
	Pace = "pace"
	// Validating: nothing usable yet, but the pool is still looking.
	Validating = "validating"
)

// Unavailable is the error of Lease when nothing can be handed out in time.
type Unavailable struct {
	Code       string        // NoProxy, Pace or Validating
	RetryAfter time.Duration // when asking again makes sense
	Usable     int           // usable proxies of the site, the hourly cap aside
	Detail     string
	// freeIn is when the first proxy leaves its hourly cap; 0 = none is
	// capped. Only that is worth waiting for inside Lease: a pass that may
	// bring a proxy would be running already (Validating) if it had anybody
	// to probe.
	freeIn time.Duration
}

func (e *Unavailable) Error() string {
	return fmt.Sprintf("pool: %s: %s", e.Code, e.Detail)
}

// LeaseRequest asks for one proxy.
type LeaseRequest struct {
	// Site is a registered site, or "" for any live proxy.
	Site string
	// Wait is how long the caller waits for the site's pace and for a proxy
	// to turn up. At most MaxWait.
	Wait time.Duration
	// Exclude are proxies not to hand out, as "ip:port" or as URLs: the ones
	// a caller already tried for this item. A proxy that goes out from the
	// same address as an excluded one is left out too.
	Exclude []string
	// Unpaced takes the proxy without waiting for the site's pace. The lease
	// still counts toward the pace: the request it carries reaches the site,
	// so the next paced caller is spaced from it.
	Unpaced bool
	// Held keeps the lease until Release, however long that takes: the
	// gateway's tunnels outlive LeaseTTL.
	Held bool
}

// Lease is one proxy handed out for one request.
type Lease struct {
	ID        string
	Site      string
	Proxy     wire.Proxy
	Dial      string     // the address to connect to; differs from the proxy's under NAT64
	Exit      netip.Addr // the address the site will see
	LatencyMS int
	ExpiresIn time.Duration
}

// lease is the pool's record of a Lease.
type lease struct {
	id      string
	site    *site
	key     string
	issued  time.Time
	expires time.Time
	held    bool
	// auto is what the gateway saw of the tunnel. A caller's own report on
	// the same lease goes on top of it, and the same outcome is not counted
	// twice.
	auto Outcome
}

// siteLocked finds a site by name; "" is the built-in one.
func (p *Pool) siteLocked(name string) *site {
	if name == "" {
		return p.any
	}
	return p.sites[name]
}

// Lease hands out one proxy for the site: one of the best usable ones, within
// its hourly cap and none of the excluded. It keeps the site's pace by
// waiting, and waits for a proxy to turn up while the pool is still looking,
// but never longer than the caller said. The error is ErrUnknownSite, an
// *Unavailable, or the context's.
func (p *Pool) Lease(ctx context.Context, req LeaseRequest) (*Lease, error) {
	wait := min(max(req.Wait, 0), MaxWait)
	start := time.Now()
	deadline := start.Add(wait)

	p.mu.Lock()
	s := p.siteLocked(req.Site)
	if s == nil {
		p.mu.Unlock()
		return nil, ErrUnknownSite
	}
	pace := time.Duration(s.cfg.PaceMS) * time.Millisecond
	if req.Unpaced {
		pace = 0
	}
	// A place in the queue: callers that wait for the pace are served in the
	// order they came, and one that cannot be served in time learns it now
	// instead of after its wait.
	var slot time.Time
	if pace > 0 {
		slot = start
		if s.nextSlot.After(slot) {
			slot = s.nextSlot
		}
		if slot.After(deadline) {
			usable := p.usableLocked(s)
			p.mu.Unlock()
			return nil, &Unavailable{Code: Pace, RetryAfter: slot.Sub(start), Usable: usable,
				Detail: fmt.Sprintf("the site's next free moment is in %d ms", slot.Sub(start).Milliseconds())}
		}
		s.nextSlot = slot.Add(pace)
	}
	exclude := p.excludedLocked(req.Exclude)
	p.mu.Unlock()

	giveBack := func() {
		// Nobody queued behind this caller: its slot is free again.
		if pace > 0 && s.nextSlot.Equal(slot.Add(pace)) {
			s.nextSlot = slot
		}
	}
	for {
		now := time.Now()
		p.mu.Lock()
		if p.siteLocked(req.Site) != s {
			p.mu.Unlock()
			return nil, ErrUnknownSite
		}
		// The pace is kept against the last lease itself, whatever was
		// promised: a caller ahead may have been served late.
		ready := slot
		if pace > 0 && s.lastLease.Add(pace).After(ready) {
			ready = s.lastLease.Add(pace)
		}
		var changed <-chan struct{}
		var until time.Time
		var unavailable *Unavailable
		if now.Before(ready) {
			if ready.After(deadline) {
				giveBack()
				usable := p.usableLocked(s)
				p.mu.Unlock()
				return nil, &Unavailable{Code: Pace, RetryAfter: ready.Sub(now), Usable: usable,
					Detail: fmt.Sprintf("the site's next free moment is in %d ms", ready.Sub(now).Milliseconds())}
			}
			until = ready
		} else {
			c, v, why := p.pickLocked(s, exclude, now)
			if c != nil {
				l := p.issueLocked(s, c, v, now, req.Held)
				p.mu.Unlock()
				return l, nil
			}
			unavailable = why
			// Waiting helps only while something may still turn up: the
			// pool is looking, or a proxy leaves its hourly cap in time.
			until = deadline
			if why.Code == NoProxy && (why.freeIn <= 0 || now.Add(why.freeIn).After(deadline)) {
				until = now
			}
			if !until.After(now) {
				giveBack()
				p.mu.Unlock()
				return nil, unavailable
			}
			changed = s.changed
			if why.Code == NoProxy && now.Add(why.freeIn).Before(until) {
				until = now.Add(why.freeIn)
			}
		}
		p.mu.Unlock()

		timer := time.NewTimer(until.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			p.mu.Lock()
			giveBack()
			p.mu.Unlock()
			return nil, ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// excludedLocked reads a caller's list of proxies to leave out into the
// candidates and exit addresses it means.
func (p *Pool) excludedLocked(list []string) map[any]bool {
	if len(list) == 0 {
		return nil
	}
	out := map[any]bool{}
	for _, item := range list {
		for _, c := range p.findLocked(item, "") {
			out[c] = true
			if c.exit.IsValid() {
				out[c.exit] = true
			}
		}
	}
	return out
}

// findLocked resolves a proxy as a caller names it: a URL
// ("socks5://203.0.113.7:1080") names one candidate, a bare "ip:port" every
// candidate at that address, unless scheme narrows it.
func (p *Pool) findLocked(name, scheme string) []*candidate {
	name = strings.TrimSpace(name)
	if c := p.cands[name]; c != nil {
		return []*candidate{c}
	}
	ap, err := netip.ParseAddrPort(name)
	if err != nil {
		return nil
	}
	var out []*candidate
	for _, sch := range []wire.Scheme{wire.HTTP, wire.SOCKS5} {
		if scheme != "" && scheme != string(sch) {
			continue
		}
		if c := p.cands[string(sch)+"://"+ap.String()]; c != nil {
			out = append(out, c)
		}
	}
	return out
}

// pickLocked chooses the proxy of the next lease, or says why there is none.
func (p *Pool) pickLocked(s *site, exclude map[any]bool, now time.Time) (*candidate, *verdict, *Unavailable) {
	type option struct {
		c    *candidate
		v    *verdict
		rank float64
	}
	var free []option
	usable, capped, excluded := 0, 0, 0
	var freeAt time.Time // when the first capped proxy has a use to spare again
	for key, v := range s.verdicts {
		if v.state != stAccepted {
			continue
		}
		c := p.cands[key]
		if c == nil || !c.speaks() {
			continue
		}
		usable++
		if exclude[c] || exclude[c.exit] {
			excluded++
			continue
		}
		v.trim(now)
		if len(v.uses) >= s.cfg.PerProxyHour {
			capped++
			if at := v.uses[len(v.uses)-s.cfg.PerProxyHour].Add(time.Hour); freeAt.IsZero() || at.Before(freeAt) {
				freeAt = at
			}
			continue
		}
		free = append(free, option{c, v, v.rank(c, now, s.cfg.PerProxyHour)})
	}
	if len(free) == 0 {
		why := &Unavailable{Code: NoProxy, Usable: usable}
		switch {
		case p.lookingLocked(s, now):
			why.Code, why.RetryAfter = Validating, 5*time.Second
			why.Detail = "no usable proxy yet, the pool is still looking"
		case capped > 0:
			// Whichever comes first: a proxy of the site leaves its hourly
			// cap, or a pass may bring a new one. On 2026-12-27 callers of
			// Ryanair heard 3,393 s while passes ran every few minutes.
			why.freeIn = max(freeAt.Sub(now), time.Second)
			why.RetryAfter = min(why.freeIn, p.nextLookLocked(s, now))
			why.Detail = fmt.Sprintf("%d usable, %d at the hourly cap, %d excluded", usable, capped, excluded)
		default:
			why.RetryAfter = p.nextLookLocked(s, now)
			why.Detail = fmt.Sprintf("%d usable, %d excluded", usable, excluded)
		}
		return nil, nil, why
	}
	// The best few, and among them by chance: the best gets the most, the
	// second half as much, the third a third. The work spreads instead of
	// wearing the single best one out, and what a proxy has taken of its hour
	// lowers its rank, so that equals take turns.
	slices.SortFunc(free, func(a, b option) int {
		if a.rank != b.rank {
			if a.rank > b.rank {
				return -1
			}
			return 1
		}
		return strings.Compare(a.c.key, b.c.key)
	})
	free = free[:min(p.cfg.TopK, len(free))]
	total := 0.0
	for i := range free {
		total += 1 / float64(i+1)
	}
	chosen := free[0]
	x := p.rnd.Float64() * total
	for i, o := range free {
		if w := 1 / float64(i+1); x < w {
			chosen = o
			break
		} else {
			x -= w
		}
	}
	return chosen.c, chosen.v, nil
}

// lookingLocked reports whether usable proxies for the site may still turn up
// by themselves soon: a pass is running or about to, or the pool has not
// looked at everything once yet.
func (p *Pool) lookingLocked(s *site, now time.Time) bool {
	if !p.ready {
		return true
	}
	if s.builtin {
		return false
	}
	if s.validating {
		return true
	}
	// A pass that is due starts within a tick.
	return !p.blackoutLocked(now) && len(p.passDueLocked(s, now)) > 0
}

// nextLookLocked estimates when asking again for a site without a free proxy
// makes sense: when its next pass may have answers, or when the liveness
// checks have come round. Below the floor a pass may start every TopUpGap,
// and its answers come within the probe's timeout; at or above it the next
// pass is the one on the site's timer. Between 5 s and 5 minutes.
func (p *Pool) nextLookLocked(s *site, now time.Time) time.Duration {
	wait := p.cfg.LiveInterval
	if !s.builtin {
		probe := time.Duration(s.cfg.Probe.TimeoutMS) * time.Millisecond
		var next time.Duration
		switch {
		case s.validating:
			next = probe
		case p.usableLocked(s) < s.cfg.MinUsable:
			next = max(s.passEnd.Add(p.cfg.TopUpGap).Sub(now), 0) + probe
		default:
			next = s.passEnd.Add(time.Duration(s.cfg.RevalidateS) * time.Second).Sub(now)
		}
		wait = min(wait, next)
	}
	return min(max(wait, 5*time.Second), 5*time.Minute)
}

// issueLocked records a lease of c for s.
// Every lease counts toward the site's pace, an unpaced one too: pace_ms is
// the least time between two leases over all callers, and a lease that did
// not wait still sends a request to the site.
func (p *Pool) issueLocked(s *site, c *candidate, v *verdict, now time.Time, held bool) *Lease {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	l := &lease{
		id:      base64.RawURLEncoding.EncodeToString(raw[:]),
		site:    s,
		key:     c.key,
		issued:  now,
		expires: now.Add(p.cfg.LeaseTTL),
		held:    held,
	}
	p.leases[l.id] = l
	v.uses = append(v.uses, now)
	if s.cfg.PaceMS > 0 {
		s.lastLease = now
		if next := now.Add(time.Duration(s.cfg.PaceMS) * time.Millisecond); next.After(s.nextSlot) {
			s.nextSlot = next
		}
	}
	s.leases++
	s.hour.at(now).leases++
	latency := v.latency
	if latency == 0 {
		latency = c.latency
	}
	return &Lease{
		ID:        l.id,
		Site:      s.name,
		Proxy:     c.proxy(),
		Dial:      p.cfg.DialAddr(c.addr),
		Exit:      c.exit,
		LatencyMS: int(latency + 0.5),
		ExpiresIn: p.cfg.LeaseTTL,
	}
}

// Report is what a caller tells about one request through a proxy.
type Report struct {
	// Lease is the lease the request used. Without it, Site and Addr name
	// the pair.
	Lease string
	Site  string
	// Addr is the proxy as "ip:port" or as a URL; Scheme narrows a bare
	// address that is known as both kinds.
	Addr      string
	Scheme    string
	Outcome   Outcome
	LatencyMS int // of the request; 0 = not known
	Status    int // the HTTP status the caller saw; 0 = none
}

// Report folds a caller's outcome into the scores, exactly as an outcome of
// the pool's own probes. A lease is reported once: afterwards, and after it
// expired, it is unknown.
func (p *Pool) Report(r Report) error {
	if r.Outcome != OK && r.Outcome != Refused && r.Outcome != Failed {
		return errors.New("pool: a report needs an outcome: ok, refused or failed")
	}
	now := time.Now()
	latency := time.Duration(max(r.LatencyMS, 0)) * time.Millisecond
	p.mu.Lock()
	defer p.mu.Unlock()

	if r.Lease != "" {
		l := p.leases[r.Lease]
		if l == nil || (!l.held && now.After(l.expires)) {
			return ErrUnknownLease
		}
		if l.auto == r.Outcome {
			// The gateway saw the same of its tunnel: counted already.
			if !l.held {
				delete(p.leases, l.id)
			}
			return nil
		}
		if l.held {
			// The gateway still holds the lease for its tunnel. Remember the
			// caller's word, so that what the gateway sees later is not put
			// on top of it.
			l.auto = r.Outcome
		} else {
			delete(p.leases, l.id)
		}
		p.reportLocked(l.site, l.key, r.Outcome, latency, r.Status, now)
		return nil
	}

	s := p.siteLocked(r.Site)
	if s == nil {
		return ErrUnknownSite
	}
	found := p.findLocked(r.Addr, r.Scheme)
	if len(found) > 1 {
		// The same address as an HTTP and as a SOCKS5 proxy: the caller used
		// the one that carries requests.
		found = slices.DeleteFunc(found, func(c *candidate) bool { return !c.speaks() })
	}
	if len(found) == 0 {
		return ErrUnknownProxy
	}
	for _, c := range found {
		p.reportLocked(s, c.key, r.Outcome, latency, r.Status, now)
	}
	return nil
}

// reportLocked settles a caller's outcome for the pair, if both still exist.
func (p *Pool) reportLocked(s *site, key string, o Outcome, latency time.Duration, status int, now time.Time) {
	if p.siteLocked(s.name) != s {
		return // the site was removed since the lease
	}
	c := p.cands[key]
	if c == nil {
		return // the proxy was forgotten since the lease
	}
	m := s.hour.at(now)
	switch o {
	case OK:
		m.ok++
	case Refused:
		m.refused++
	default:
		m.failed++
	}
	s.reports[o]++
	if o == Failed && p.blackoutLocked(now) {
		// Everything fails while this side's network is away. Counting that
		// against the proxies would retire the whole pool for nothing.
		p.counts.droppedReports++
		return
	}
	p.settleLocked(s, c, o, latency, status, now, fromReport)
	if o != OK && !s.builtin && p.usableLocked(s) < s.cfg.MinUsable {
		wake(p.wakePass)
	}
}

// Observe is the gateway's own word on a held lease: what it saw of the
// tunnel. It counts once per lease and never undoes what the caller reported
// on the same lease.
func (p *Pool) Observe(leaseID string, o Outcome, latency time.Duration) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.leases[leaseID]
	if l == nil || l.auto != 0 {
		return
	}
	l.auto = o
	p.reportLocked(l.site, l.key, o, latency, 0, now)
}

// Release ends a held lease. A caller may still report on it for LeaseTTL.
func (p *Pool) Release(leaseID string) {
	now := time.Now()
	p.mu.Lock()
	if l := p.leases[leaseID]; l != nil && l.held {
		l.held = false
		l.expires = now.Add(p.cfg.LeaseTTL)
	}
	p.mu.Unlock()
}

// sweepLeases drops the leases nobody reported in time. A lease that is never
// reported changes nothing.
func (p *Pool) sweepLeases(now time.Time) {
	p.mu.Lock()
	for id, l := range p.leases {
		if !l.held && now.After(l.expires) {
			delete(p.leases, id)
		}
	}
	p.mu.Unlock()
}
