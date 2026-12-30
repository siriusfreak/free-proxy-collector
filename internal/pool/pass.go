package pool

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// A validation pass sends a site's probe through every live proxy the site
// has not judged yet, and through the retired ones whose rest is over, and
// marks each accepted, refused or failed. It is the one place where a site
// sees more than its pace allows from this service: one request per address,
// ValidateConcurrency at a time, each from another address.
//
// A pass starts
//   - as soon as a new site has live proxies to try;
//   - when fewer than min_usable usable proxies remain, no sooner than
//     TopUpGap after the pass before;
//   - revalidate_s after the pass before at the latest;
//
// and only when there is somebody to probe: a site that has judged every live
// proxy gets no requests from a pass, however far below its floor it is.
// Below the floor a proxy retired after its first failed round counts as
// somebody once FailedRetryBelowFloor has passed: on 2026-12-27 three of four
// first probes to Ryanair failed, mostly timeouts of slow free proxies, and
// with the site short of proxies a second look is worth one more request.
// What a pass finds to probe comes from the liveness checks; a pool that turns
// its candidates over (lifecycle.go) brings new live proxies every few minutes.
//
// The probes of all sites share ProbeConcurrency slots, so that the sockets
// the process opens stay bounded whatever the number of sites.

// passLoop starts the passes that are due, and returns when ctx ends and the
// passes in flight have come back.
func (p *Pool) passLoop(ctx context.Context) {
	defer p.passes.Wait()
	for ctx.Err() == nil {
		p.startPasses(ctx)
		select {
		case <-ctx.Done():
		case <-p.wakePass:
		case <-time.After(p.cfg.Tick):
		}
	}
}

type passJob struct {
	ctx  context.Context
	s    *site
	gen  uint64
	cfg  SiteConfig
	work []*candidate
}

func (p *Pool) startPasses(ctx context.Context) {
	now := time.Now()
	var jobs []passJob
	p.mu.Lock()
	// During a blackout a probe would fail for this side's reasons and mark
	// good proxies failed.
	if !p.blackoutLocked(now) {
		for _, s := range p.sites {
			work := p.passDueLocked(s, now)
			if len(work) == 0 {
				continue
			}
			pctx, cancel := context.WithCancel(ctx)
			s.validating, s.stopPass = true, cancel
			s.passDone, s.passTotal = 0, len(work)
			jobs = append(jobs, passJob{ctx: pctx, s: s, gen: s.gen, cfg: s.cfg, work: work})
		}
	}
	p.mu.Unlock()
	for _, j := range jobs {
		p.passes.Go(func() { p.runPass(j) })
	}
}

// passDueLocked returns whom to probe when a pass of the site is due now, and
// nil otherwise.
func (p *Pool) passDueLocked(s *site, now time.Time) []*candidate {
	if s.validating {
		return nil
	}
	switch {
	case s.passEnd.IsZero():
	case p.usableLocked(s) < s.cfg.MinUsable && now.Sub(s.passEnd) >= p.cfg.TopUpGap:
	case now.Sub(s.passEnd) >= time.Duration(s.cfg.RevalidateS)*time.Second:
	default:
		return nil
	}
	return p.unjudgedLocked(s, now)
}

// unjudgedLocked lists the live proxies a pass of the site would probe now:
// those it never judged, and the retired ones whose rest is over. Only the
// speaker of an exit address is asked: its doubles are the same address to
// the site.
func (p *Pool) unjudgedLocked(s *site, now time.Time) []*candidate {
	var work []*candidate
	fresh := map[*candidate]bool{}
	below := !s.builtin && p.usableLocked(s) < s.cfg.MinUsable
	for _, c := range p.exits {
		v := s.verdicts[c.key]
		switch {
		case v == nil || v.state == stUnjudged:
			fresh[c] = true
		case v.state == stAccepted:
			continue
		case below && v.state == stFailed && v.rounds == 1 && !now.Before(v.judgedAt.Add(p.cfg.FailedRetryBelowFloor)):
			// A second look below the floor; a second failure doubles the rest.
		case now.Before(v.retryAt):
			continue
		}
		work = append(work, c)
	}
	// New ones first, the quick ones first among them: if the pass is cut
	// short, the best part of the pool was looked at.
	slices.SortFunc(work, func(a, b *candidate) int {
		if fresh[a] != fresh[b] {
			if fresh[a] {
				return -1
			}
			return 1
		}
		if a.latency != b.latency {
			if a.latency < b.latency {
				return -1
			}
			return 1
		}
		return strings.Compare(a.key, b.key)
	})
	return work
}

// runPass probes the work of one pass and records the outcome.
func (p *Pool) runPass(j passJob) {
	s := j.s
	res := PassResult{StartedAt: time.Now()}
	req := j.cfg.request()
	each(j.ctx, j.work, p.cfg.ValidateConcurrency, func(c *candidate) {
		select {
		case p.probeSlots <- struct{}{}:
		case <-j.ctx.Done():
			return
		}
		defer func() { <-p.probeSlots }()
		start := time.Now()
		var o Outcome
		var why string
		status := 0
		err := p.cfg.Sender.Do(j.ctx, c.proxy(), req, func(resp *http.Response) error {
			status = resp.StatusCode
			o, why = j.cfg.judge(resp)
			return nil
		})
		took := time.Since(start)
		if j.ctx.Err() != nil {
			return // the pass was stopped: nothing was learnt about this one
		}
		if err != nil {
			if ownTrouble(err) {
				return // this side ran out of sockets: no word on the proxy
			}
			o, why = Failed, "no answer"
		}
		if log.DebugEnabled() {
			log.Debug(j.ctx, "probe", zap.String("site", s.name), zap.String("proxy", c.key), zap.String("outcome", o.String()),
				zap.String("why", why), zap.Int("status", status), zap.Int64("ms", took.Milliseconds()), zap.Error(err))
		}
		now := time.Now()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.sites[s.name] != s || s.gen != j.gen || p.cands[c.key] != c {
			return // the site was removed or got new rules, or the proxy was forgotten
		}
		if o == Failed && p.blackoutLocked(now) {
			return
		}
		s.passDone++
		s.probes[o]++
		res.Probed++
		switch o {
		case OK:
			res.Accepted++
		case Refused:
			res.Refused++
		default:
			res.Failed++
		}
		p.settleLocked(s, c, o, took, status, now, fromProbe)
	})

	now := time.Now()
	stopped := j.ctx.Err() != nil
	p.mu.Lock()
	if s.stopPass != nil {
		s.stopPass() // release the context of a pass that ran to its end
	}
	s.validating, s.stopPass = false, nil
	res.FinishedAt, res.Usable = now, p.usableLocked(s)
	if !stopped && s.gen == j.gen {
		s.passEnd, s.lastPass = now, res
	}
	s.signalLocked()
	p.mu.Unlock()
	if stopped {
		return
	}
	log.Info(j.ctx, "validation pass", zap.String("site", s.name), zap.Int("probed", res.Probed),
		zap.Int("accepted", res.Accepted), zap.Int("refused", res.Refused), zap.Int("failed", res.Failed),
		zap.Int("usable", res.Usable), zap.Int64("ms", now.Sub(res.StartedAt).Milliseconds()))
}

// each runs fn for every item, at most workers at a time, and returns when
// all that were started have ended. Once ctx ends, no further item is started.
func each[T any](ctx context.Context, items []T, workers int, fn func(T)) {
	workers = min(workers, len(items))
	if workers <= 0 {
		return
	}
	next := make(chan T)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for item := range next {
				fn(item)
			}
		})
	}
feed:
	for _, item := range items {
		select {
		case next <- item:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
}
