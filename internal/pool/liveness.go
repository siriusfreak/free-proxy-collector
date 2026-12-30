package pool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// The liveness check asks a small public page through a candidate and learns
// whether it is a proxy at all and what address it goes out from. About one
// in twenty addresses of the public lists is, at a given moment.
//
// Who is looked at when:
//   - a live proxy every LiveInterval;
//   - a proxy that worked and missed a check after Comeback, then four times
//     later with every further miss, until that reaches DeadInterval;
//   - one that never answered once more after SecondLook, then every
//     DeadInterval, twice as long with every further miss, up to DeadMax;
//   - a new one, and one a caller reported a failure of, at once.

// livenessLoop keeps LivenessConcurrency checks in flight for as long as
// candidates are due, and returns when ctx ends and the checks have come back.
func (p *Pool) livenessLoop(ctx context.Context) {
	sem := make(chan struct{}, p.cfg.LivenessConcurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	// Slots are taken before candidates: a candidate is marked as being
	// checked only once a check can start for it. Taking a whole batch ahead
	// would show twice the real number in the stats, and would line up the
	// queued batch before a live proxy that falls due or a reported failure.
	gather := max(1, cap(sem)/4)
	for ctx.Err() == nil {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		free := 1
		// A few more slots, so that the due list (a sort of every
		// candidate) is not built again for every check that ends.
		window := time.NewTimer(500 * time.Millisecond)
	more:
		for free < cap(sem) {
			if free >= gather {
				select {
				case sem <- struct{}{}:
					free++
					continue
				default:
					break more
				}
			}
			select {
			case sem <- struct{}{}:
				free++
			case <-p.wakeLive:
				// Something is due at once: go with what is free.
				break more
			case <-window.C:
				break more
			case <-ctx.Done():
				break more
			}
		}
		window.Stop()
		batch := p.takeDue(time.Now(), free)
		for range free - len(batch) {
			<-sem
		}
		for _, c := range batch {
			wg.Go(func() {
				defer func() { <-sem }()
				p.checkOne(ctx, c)
			})
		}
		if len(batch) > 0 {
			continue
		}
		select {
		case <-ctx.Done():
		case <-p.wakeLive:
		case <-time.After(p.cfg.Tick):
		}
	}
}

// takeDue hands out up to n candidates whose check is due and marks them as
// being checked. What carries requests right now goes first, then what did
// until lately, then the new, then the dead: a long first look at the lists
// must not leave the working proxies unwatched.
func (p *Pool) takeDue(now time.Time, n int) []*candidate {
	p.mu.Lock()
	defer p.mu.Unlock()
	var due []*candidate
	for _, c := range p.cands {
		if c.checking {
			continue
		}
		if c.recheck || c.checkedAt.IsZero() || !now.Before(c.nextAt) {
			due = append(due, c)
		}
	}
	order := func(c *candidate) int {
		switch {
		case c.alive:
			return 0
		case !c.aliveAt.IsZero():
			return 1
		case c.checkedAt.IsZero():
			return 2
		}
		return 3
	}
	slices.SortFunc(due, func(a, b *candidate) int {
		if oa, ob := order(a), order(b); oa != ob {
			return oa - ob
		}
		if a.recheck != b.recheck {
			if a.recheck {
				return -1
			}
			return 1
		}
		if c := a.nextAt.Compare(b.nextAt); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	if len(due) > n {
		due = due[:n]
	}
	for _, c := range due {
		c.checking = true
	}
	p.inFlight += len(due)
	return due
}

// untake gives back candidates that were taken and never checked.
func (p *Pool) untake(batch []*candidate) {
	p.mu.Lock()
	for _, c := range batch {
		c.checking = false
	}
	p.inFlight -= len(batch)
	p.mu.Unlock()
}

// checkOne looks at one candidate and records what it found.
func (p *Pool) checkOne(ctx context.Context, c *candidate) {
	exit, took, err := p.lookAlive(ctx, c.proxy())
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	c.checking = false
	p.inFlight--
	if ctx.Err() != nil || p.cands[c.key] != c {
		return // stopped, or forgotten under way: nothing was learnt
	}
	if err != nil && ownTrouble(err) {
		// Out of sockets or memory on this side: that says nothing about the
		// candidate. Look again soon.
		c.recheck = false
		c.nextAt = now.Add(p.cfg.Comeback)
		p.warnOwnTroubleLocked(now, err)
		return
	}
	if err != nil && log.DebugEnabled() {
		log.Debug(ctx, "liveness: no answer", zap.String("proxy", c.key), zap.Error(err))
	}
	p.livedLocked(c, exit, took, err == nil, now)
}

// lookAlive sends the liveness request through one proxy. TLS is verified as
// for any other request, so a proxy that answers in the page's place does not
// pass.
func (p *Pool) lookAlive(ctx context.Context, via wire.Proxy) (netip.Addr, time.Duration, error) {
	var exit netip.Addr
	start := time.Now()
	err := p.cfg.Sender.Do(ctx, via, wire.Request{URL: p.cfg.LivenessURL, Timeout: p.cfg.LivenessTimeout},
		func(resp *http.Response) error {
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("liveness: HTTP %d", resp.StatusCode)
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
			if err != nil {
				return err
			}
			a, ok := exitOf(body)
			if !ok {
				return errors.New("liveness: no address in the answer")
			}
			exit = a
			return nil
		})
	return exit, time.Since(start), err
}

// exitOf finds the address in the answer of the liveness page: the body
// itself ("203.0.113.7", as api.ipify.org answers), or the first address in a
// small JSON such as {"ip":"203.0.113.7"} or {"origin":"203.0.113.7"}.
func exitOf(body []byte) (netip.Addr, bool) {
	text := strings.TrimSpace(string(body))
	if a, err := netip.ParseAddr(text); err == nil {
		return a.Unmap(), true
	}
	for _, word := range strings.FieldsFunc(text, func(r rune) bool {
		return !(r == '.' || r == ':' || ('0' <= r && r <= '9') || ('a' <= r && r <= 'f') || ('A' <= r && r <= 'F'))
	}) {
		word = strings.Trim(word, ":")
		// A bare number or a word of hex letters is not an address.
		if !strings.ContainsAny(word, ".:") {
			continue
		}
		if a, err := netip.ParseAddr(word); err == nil {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// ownTrouble reports whether a request failed for a reason of this process
// and not of the proxy.
func ownTrouble(err error) bool {
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func (p *Pool) warnOwnTroubleLocked(now time.Time, err error) {
	if now.Sub(p.ownTroubleAt) < time.Minute {
		return
	}
	p.ownTroubleAt = now
	log.Warn(context.Background(), "liveness: this process is short of sockets or memory, checks are put off; "+
		"lower FPC_LIVENESS_CONCURRENCY or raise the limit of open files", zap.Error(err))
}

// livedLocked folds the verdict of a liveness check into the candidate.
func (p *Pool) livedLocked(c *candidate, exit netip.Addr, took time.Duration, answered bool, now time.Time) {
	if c.first {
		c.first = false
		p.firstLeft--
		defer p.maybeReadyLocked(now)
	}
	c.recheck = false

	if !answered {
		// A miss of a proxy that answered until now, or until shortly before
		// the last answer of anybody, feeds the blackout watch; the long dead
		// miss their checks every day.
		if c.alive || (!c.aliveAt.IsZero() && p.lastAnswer.Sub(c.aliveAt) < 4*p.cfg.LiveInterval) {
			p.misses++
			if p.blackoutLocked(now) {
				// Proxies that used to answer miss their checks and nothing
				// at all has answered for a while: more likely this side's
				// network, or the liveness page, than all of them at once.
				// Hold on to what is known and look again soon, instead of
				// putting the whole pool away for hours.
				c.checkedAt = now
				c.nextAt = now.Add(p.cfg.Comeback)
				p.counts.checksFrozen++
				return
			}
		}
		p.counts.checksDead++
		c.checkedAt = now
		c.fails++
		if c.alive {
			c.alive = false
			p.leaveExit(c)
		}
		c.nextAt = now.Add(p.jitter(p.deadWait(c)))
		if p.any.verdicts[c.key] != nil {
			p.settleLocked(p.any, c, Failed, 0, 0, now, fromLiveness)
		}
		return
	}

	p.counts.checksAlive++
	p.lastAnswer, p.misses = now, 0
	revived := !c.alive
	gone := time.Duration(0)
	if revived && !c.aliveAt.IsZero() {
		gone = now.Sub(c.aliveAt)
	}
	moved := c.exit.IsValid() && c.exit != exit
	c.checkedAt, c.aliveAt, c.fails = now, now, 0
	c.nextAt = now.Add(p.jitter(p.cfg.LiveInterval))
	if ms := float64(took) / float64(time.Millisecond); c.latency == 0 {
		c.latency = ms
	} else {
		c.latency = 0.7*c.latency + 0.3*ms
	}
	c.alive = true
	p.joinExit(c, exit)
	if moved || gone > p.cfg.StaleAfter {
		p.voidLocked(c, moved)
	}
	p.settleLocked(p.any, c, OK, took, 0, now, fromLiveness)
	if revived {
		p.signalAllLocked()
		wake(p.wakePass)
	}
}

// voidLocked forgets what the registered sites made of c: it was gone for
// long, or it goes out from another address now, and a site judges the
// address. A refusal outlives an absence (the address is the same, and so is
// the site's opinion of it) but not a move to another address.
func (p *Pool) voidLocked(c *candidate, moved bool) {
	for _, s := range p.sites {
		v := s.verdicts[c.key]
		if v == nil || v.state == stUnjudged {
			continue
		}
		if v.state == stRefused && !moved {
			continue
		}
		v.state, v.judgedAt, v.retryAt, v.strikes, v.rounds = stUnjudged, time.Time{}, time.Time{}, 0, 0
	}
}

// deadWait is how long a candidate that missed its check waits for the next.
func (p *Pool) deadWait(c *candidate) time.Duration {
	n := max(c.fails, 1)
	if c.aliveAt.IsZero() && p.cfg.SecondLook < p.cfg.DeadInterval {
		// Never answered: one more look soon, since a free proxy misses about
		// every other check, then the dead schedule from its first step.
		if n == 1 {
			return p.cfg.SecondLook
		}
		n--
	}
	if !c.aliveAt.IsZero() {
		// It worked once: soon, then four times later with every miss. Once
		// that reaches the interval of the dead it is a dead one like any
		// other, starting at the first step of their schedule.
		wait := p.cfg.Comeback
		for i := 1; ; i++ {
			if wait >= p.cfg.DeadInterval {
				n -= i - 1
				break
			}
			if i == n {
				return wait
			}
			wait *= 4
		}
	}
	return min(p.cfg.DeadInterval<<min(n-1, 10), p.cfg.DeadMax)
}

// blackoutLocked reports whether the misses look like this side's trouble:
// several proxies that used to answer did not, and nothing at all has
// answered for a while. With a pool of hundreds a liveness check succeeds
// every few seconds, so a minute of silence is not chance.
func (p *Pool) blackoutLocked(now time.Time) bool {
	return p.misses >= p.cfg.BlackoutMisses && now.Sub(p.lastAnswer) >= p.cfg.BlackoutAfter
}
