// The lifecycle of candidates: how listed addresses come into the pool, give
// their place away under the cap and leave it.

package pool

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// The lifecycle of a candidate: how an address of the lists comes into the
// pool, gives its place away and leaves.
//
// About one address of the public lists in twenty answers at a given moment,
// and the ones that answer die within hours. A pool that only ever adds would
// keep its first sample for good: on 2026-12-27, with a cap of 4,000 of 18,612
// listed, the live proxies fell from 207 to 31 in 50 minutes and every pass
// had nobody new to probe. So:
//
//   - without a cap (or below it) every listed address is a candidate, the
//     long dead ones on their slow schedule (liveness.go);
//   - at the cap, every reading of the lists gives the places of the dead to
//     addresses never tried, and then to tried ones whose next check is due;
//     a candidate that never answered gives its place after its first miss,
//     one that worked after ForgetFails misses in a row. Who gave its place
//     away waits outside with its schedule, behind the never tried;
//   - near the cap, a candidate that missed ForgetFails checks in a row and
//     has not answered for ForgetDead is put outside by Forget as well, so
//     that the next reading finds free places;
//   - an address no source has named for ForgetAfter and that is not alive
//     is dropped, inside or outside; a live one stays for as long as it works.

// outsider is a listed address that was a candidate and gave its place away.
// It was looked at, so it waits behind the addresses never tried, and comes
// back on its old schedule.
type outsider struct {
	scheme    wire.Scheme
	addr      netip.AddrPort
	firstSeen time.Time
	listedAt  time.Time
	checkedAt time.Time
	aliveAt   time.Time
	nextAt    time.Time
	fails     int
}

// OfferResult is what became of the addresses a source named.
type OfferResult struct {
	Listed      int // addresses offered
	New         int // of them, never seen before and taken in
	Known       int // candidates already: their listing was renewed
	NotPublic   int // left out: not a public IPv4 address with a port
	Unsupported int // left out: a kind of proxy the service does not speak
	OverCap     int // left out: never tried, and no place free at MaxCandidates
	// Back are addresses that had given their place away and took one again.
	Back int
	// Waiting are tried addresses left outside: their next check is not due,
	// or no place was free.
	Waiting int
	// Replaced are dead candidates that gave their place to this source's
	// newcomers.
	Replaced int
}

// ForgetResult is what one Forget did.
type ForgetResult struct {
	// Unlisted: candidates no source named for ForgetAfter and not alive,
	// dropped.
	Unlisted int
	// Dead: candidates near the cap that missed ForgetFails checks and did
	// not answer for ForgetDead, put outside to free their place.
	Dead int
	// Outside: addresses outside that no source named for ForgetAfter,
	// dropped.
	Outside int
}

// Offer makes candidates known to the pool. Addresses that may not be dialled
// and kinds of proxies the wire does not speak are left out; at the cap the
// dead make room as the lifecycle says.
func (p *Pool) Offer(list []Candidate) OfferResult {
	return p.OfferSources([][]Candidate{list})[0]
}

// OfferSources is Offer for the lists of several sources read together, with
// a result for each. Under MaxCandidates the new ones are a sample of all the
// lists together, not the first list's: offered one by one, the first list
// would take the whole cap. An address two lists name is the first one's.
func (p *Pool) OfferSources(lists [][]Candidate) []OfferResult {
	out := make([]OfferResult, len(lists))
	now := time.Now()
	p.mu.Lock()
	type arrival struct {
		c   Candidate
		src int
		o   *outsider // nil = never tried
	}
	var untried, back []arrival
	seen := map[string]bool{}
	for i, list := range lists {
		res := &out[i]
		res.Listed = len(list)
		for _, cand := range list {
			if !cand.Scheme.Valid() {
				res.Unsupported++
				continue
			}
			// The list is a file anyone can edit, and what it names is dialled
			// from inside the operator's network: only a public address is a candidate.
			cand.Addr = netip.AddrPortFrom(cand.Addr.Addr().Unmap(), cand.Addr.Port())
			if !p.cfg.Guard.PublicAddrPort(cand.Addr) {
				res.NotPublic++
				continue
			}
			key := cand.URL()
			if seen[key] {
				res.Known++
				continue
			}
			seen[key] = true
			if c := p.cands[key]; c != nil {
				c.listedAt = now
				res.Known++
				continue
			}
			if o := p.outside[key]; o != nil {
				o.listedAt = now
				back = append(back, arrival{cand, i, o})
				continue
			}
			untried = append(untried, arrival{cand, i, nil})
		}
	}
	// Which of the never tried come in is a matter of chance, not of the
	// order of the lists: a capped pool is a sample of all of them. The tried
	// ones come back in the order their checks fall due.
	p.rnd.Shuffle(len(untried), func(i, j int) { untried[i], untried[j] = untried[j], untried[i] })
	slices.SortFunc(back, func(a, b arrival) int {
		if c := a.o.nextAt.Compare(b.o.nextAt); c != 0 {
			return c
		}
		return strings.Compare(a.c.URL(), b.c.URL())
	})

	limit := p.cfg.MaxCandidates
	room := func() bool { return limit <= 0 || len(p.cands) < limit }
	var victims []*candidate
	if limit > 0 && len(p.cands)+len(untried)+len(back) > limit {
		// Chosen before anybody comes in: a newcomer of this reading has had
		// no check yet and keeps its place until it has.
		victims = p.victimsLocked(now)
	}
	// evict frees one place for a newcomer. A never tried one may take the
	// place of any victim; a tried one only of a victim that is not due
	// itself, or the two would merely swap.
	evict := func(src int, tried bool) bool {
		if len(victims) == 0 || (tried && !victims[0].nextAt.After(now)) {
			return false
		}
		v := victims[0]
		victims = victims[1:]
		p.putOutsideLocked(v, now)
		p.counts.replaced++
		out[src].Replaced++
		return true
	}
	for _, a := range untried {
		if !room() && !evict(a.src, false) {
			out[a.src].OverCap++
			continue
		}
		p.admitLocked(a.c, nil, now)
		out[a.src].New++
	}
	for _, a := range back {
		due := !now.Before(a.o.nextAt)
		if !room() && !(due && evict(a.src, true)) {
			out[a.src].Waiting++
			continue
		}
		p.admitLocked(a.c, a.o, now)
		out[a.src].Back++
	}
	admitted := false
	for _, r := range out {
		admitted = admitted || r.New+r.Back > 0
	}
	p.mu.Unlock()
	if admitted {
		wake(p.wakeLive)
	}
	return out
}

// victimsLocked lists the candidates that may give their place away, the
// first to go first: those that never answered before those that did, and
// among them the ones whose next check is furthest away. One that is not due
// comes before one that is, so that a tried newcomer whose check is due finds
// a victim at the front whenever there is any it may replace.
func (p *Pool) victimsLocked(now time.Time) []*candidate {
	var out []*candidate
	for _, c := range p.cands {
		if p.evictableLocked(c) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b *candidate) int {
		if ad, bd := a.nextAt.After(now), b.nextAt.After(now); ad != bd {
			if ad {
				return -1
			}
			return 1
		}
		if an, bn := a.aliveAt.IsZero(), b.aliveAt.IsZero(); an != bn {
			if an {
				return -1
			}
			return 1
		}
		if c := b.nextAt.Compare(a.nextAt); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	return out
}

// evictableLocked reports whether c may give its place to a newcomer: it was
// looked at and does not answer, and nobody waits for its check. One that
// never answered has had its chance with its first miss; one that worked is
// kept through ForgetFails misses, because free proxies hiccup.
func (p *Pool) evictableLocked(c *candidate) bool {
	if c.alive || c.checking || c.recheck || c.checkedAt.IsZero() {
		return false
	}
	if c.aliveAt.IsZero() {
		return c.fails >= 1
	}
	return c.fails >= p.cfg.ForgetFails
}

// admitLocked makes a candidate of an address, with what is known of it when
// it had given its place away before.
func (p *Pool) admitLocked(cand Candidate, o *outsider, now time.Time) {
	c := &candidate{
		key:       cand.URL(),
		scheme:    cand.Scheme,
		addr:      cand.Addr,
		firstSeen: now,
		listedAt:  now,
	}
	if o != nil {
		c.firstSeen, c.checkedAt, c.aliveAt, c.nextAt, c.fails = o.firstSeen, o.checkedAt, o.aliveAt, o.nextAt, o.fails
		delete(p.outside, c.key)
		p.counts.readmitted++
	}
	if !p.ready && c.checkedAt.IsZero() {
		c.first = true
		p.firstLeft++
	}
	p.cands[c.key] = c
}

// putOutsideLocked takes c out of the pool and keeps what decides when it
// comes back.
func (p *Pool) putOutsideLocked(c *candidate, now time.Time) {
	p.outside[c.key] = &outsider{
		scheme:    c.scheme,
		addr:      c.addr,
		firstSeen: c.firstSeen,
		listedAt:  c.listedAt,
		checkedAt: c.checkedAt,
		aliveAt:   c.aliveAt,
		nextAt:    c.nextAt,
		fails:     c.fails,
	}
	p.dropLocked(c.key, c)
}

// Forget drops the candidates that no source has named for ForgetAfter and
// that are not alive, with everything the sites made of them; a proxy that
// works stays for as long as it works, listed or not. Near the cap it also
// puts outside the candidates that are dead for long (ForgetFails misses in a
// row, no answer for ForgetDead), so that the next reading of the lists finds
// free places. Addresses outside that no source names any more are dropped.
func (p *Pool) Forget() ForgetResult {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	var res ForgetResult
	// Below the cap a long dead candidate costs a check a day and keeps every
	// listed address a candidate; only near it is its place worth more.
	pressed := p.cfg.MaxCandidates > 0 && len(p.cands) >= p.cfg.MaxCandidates*9/10
	for key, c := range p.cands {
		if c.alive || c.checking {
			continue
		}
		if now.Sub(c.listedAt) >= p.cfg.ForgetAfter {
			p.dropLocked(key, c)
			res.Unlisted++
			continue
		}
		// One whose check is due, as one that just came back is, is looked
		// at first: put outside again it would never be checked.
		if !pressed || c.recheck || c.checkedAt.IsZero() || c.fails < p.cfg.ForgetFails || !c.nextAt.After(now) {
			continue
		}
		life := c.aliveAt
		if life.IsZero() {
			life = c.firstSeen
		}
		if now.Sub(life) >= p.cfg.ForgetDead {
			p.putOutsideLocked(c, now)
			res.Dead++
		}
	}
	for key, o := range p.outside {
		if now.Sub(o.listedAt) >= p.cfg.ForgetAfter {
			delete(p.outside, key)
			res.Outside++
		}
	}
	p.counts.forgotUnlisted += uint64(res.Unlisted)
	p.counts.forgotDead += uint64(res.Dead)
	return res
}
