// Tests of the candidate lifecycle over many hours of a fake clock: the
// feeder reads fake lists on its timetable, the real pool checks proxies of a
// scripted world that are born and die, and the number of live proxies must
// hold steady instead of falling as it did on 2026-12-27.

package service

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
)

// churnWorld is a public internet of free proxies in miniature. Every real
// proxy is born at some moment, answers for one to four hours and dies; the
// lists name it from its birth until six hours after its death, as the real
// lists keep stale entries. Next to them the lists name junk that never
// answered. About 8% of what is listed answers at any moment.
type churnWorld struct {
	w     *wiretest.World
	start time.Time

	mu    sync.Mutex
	real  []churnProxy
	junk  []netip.AddrPort
	reads int
	// lastRead is how many addresses the last reading of the lists named.
	lastRead int
}

type churnProxy struct {
	addr       netip.AddrPort
	born, dies time.Time
	px         *wiretest.Proxy
}

const (
	churnReal   = 3000
	churnJunk   = 3000
	churnStale  = 6 * time.Hour
	churnSpread = 24 * time.Hour // births from 6 h before the start to 18 h after it
)

func newChurnWorld(start time.Time) *churnWorld {
	cw := &churnWorld{w: wiretest.New(100 * time.Millisecond), start: start}
	cw.w.IPEcho("ip.example")
	rnd := rand.New(rand.NewPCG(7, 11))
	for i := range churnReal {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{45, 83, byte(i / 250), byte(i%250 + 1)}), 8080)
		born := start.Add(-6*time.Hour + time.Duration(rnd.Int64N(int64(churnSpread))))
		life := time.Hour + time.Duration(rnd.Int64N(int64(3*time.Hour)))
		px := cw.w.Add("http://"+ap.String(), ap.Addr().String())
		cw.real = append(cw.real, churnProxy{addr: ap, born: born, dies: born.Add(life), px: px})
	}
	for i := range churnJunk {
		cw.junk = append(cw.junk, netip.AddrPortFrom(netip.AddrFrom4([4]byte{45, 84, byte(i / 250), byte(i%250 + 1)}), 3128))
	}
	cw.tick(start)
	return cw
}

// tick makes the world's proxies answer or not as of now.
func (cw *churnWorld) tick(now time.Time) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	for _, p := range cw.real {
		p.px.SetDead(now.Before(p.born) || !now.Before(p.dies))
	}
}

// run keeps the world current until ctx ends.
func (cw *churnWorld) run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cw.tick(now)
		}
	}
}

// list is what the lists name now.
func (cw *churnWorld) list(now time.Time) []collection.Proxy {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	cw.reads++
	var out []collection.Proxy
	for _, p := range cw.real {
		if !now.Before(p.born) && now.Before(p.dies.Add(churnStale)) {
			out = append(out, collection.Proxy{IP: net.IP(p.addr.Addr().AsSlice()), Port: int(p.addr.Port()), Type: collection.ProxyTypeHTTP})
		}
	}
	for _, ap := range cw.junk {
		out = append(out, collection.Proxy{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port()), Type: collection.ProxyTypeHTTP})
	}
	return out
}

func (cw *churnWorld) listedLastRead() int {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.lastRead
}

// aliveNow is how many real proxies answer now, listed or not.
func (cw *churnWorld) aliveNow(now time.Time) int {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	n := 0
	for _, p := range cw.real {
		if !now.Before(p.born) && now.Before(p.dies) {
			n++
		}
	}
	return n
}

type churnSample struct {
	at                                time.Duration
	alive, world, candidates, outside int
	listed                            int
	forgotten, replaced, readmitted   uint64
}

// runChurn runs the service's feeder and pool over the world for hours and
// samples the numbers every half hour.
func runChurn(t *testing.T, maxCandidates int, hours int) ([]churnSample, *churnWorld) {
	start := time.Now()
	cw := newChurnWorld(start)
	s := Settings{ListsInterval: 30 * time.Minute, CaptchaInterval: DefaultCaptchaInterval}
	p, err := pool.New(pool.Config{
		Sender:        cw.w,
		LivenessURL:   "https://ip.example/",
		MaxCandidates: maxCandidates,
		ForgetAfter:   forgetAfter(s, false),
		Tick:          time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var bg sync.WaitGroup
	bg.Go(func() { p.Run(ctx) })
	bg.Go(func() { cw.run(ctx) })
	f := newFeeder(p)
	src := Source{Name: "churn", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
		l := cw.list(time.Now())
		cw.mu.Lock()
		cw.lastRead = len(l)
		cw.mu.Unlock()
		return l, nil
	}}
	bg.Go(func() { f.loop(ctx, []Source{src}, s.ListsInterval) })

	var out []churnSample
	// A minute after each reading, not at the same instant as it.
	time.Sleep(time.Minute)
	for range hours * 2 {
		time.Sleep(30 * time.Minute)
		st := p.Stats()
		out = append(out, churnSample{
			at: time.Since(start).Truncate(time.Minute), alive: st.Alive, world: cw.aliveNow(time.Now()), candidates: st.Candidates,
			outside: st.Outside, listed: cw.listedLastRead(), forgotten: st.ForgottenUnlisted + st.ForgottenDead,
			replaced: st.Replaced, readmitted: st.Readmitted,
		})
	}
	cancel()
	bg.Wait()
	return out, cw
}

func meanAlive(samples []churnSample) float64 {
	sum := 0
	for _, s := range samples {
		sum += s.alive
	}
	return float64(sum) / float64(len(samples))
}

// TestLiveProxiesHoldSteadyUnderTheCap is the run of 2026-12-27 in miniature:
// the cap holds a quarter of what is listed (1,000 of about 4,000; it was
// 4,000 of 18,612). The proxies the first reading took in are all dead within
// four hours, so a pool that only adds would end with none.
func TestLiveProxiesHoldSteadyUnderTheCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		samples, _ := runChurn(t, 1000, 16)
		for _, s := range samples {
			t.Logf("%5s alive %3d of %3d in the world, candidates %4d, outside %4d, listed %4d, replaced %5d, back %5d, forgotten %4d",
				s.at, s.alive, s.world, s.candidates, s.outside, s.listed, s.replaced, s.readmitted, s.forgotten)
			if s.candidates > 1000 {
				t.Errorf("%s: %d candidates over the cap of 1000", s.at, s.candidates)
			}
		}
		early, late := meanAlive(samples[2:10]), meanAlive(samples[len(samples)-8:])
		if early < 30 {
			t.Fatalf("only %.0f live proxies in hours 1-5: the test world is wrong", early)
		}
		// Steady, not falling: the last four hours hold at least 80% of
		// hours 1-5, and no half hour after the first hour drops below a
		// half of them.
		if late < 0.8*early {
			t.Errorf("live proxies fell from %.0f (hours 1-5) to %.0f (the last four hours)", early, late)
		}
		for _, s := range samples[2:] {
			if float64(s.alive) < 0.5*early {
				t.Errorf("%s: %d live proxies, under half of the %.0f of hours 1-5", s.at, s.alive, early)
			}
		}
		last := samples[len(samples)-1]
		if last.replaced == 0 || last.readmitted == 0 {
			t.Errorf("no turnover: %+v", last)
		}
		// The pool finds most of what answers among what the lists name.
		if share := float64(last.alive) / float64(last.world); share < 0.5 {
			t.Errorf("the pool knows %d of the %d live proxies of the world", last.alive, last.world)
		}
	})
}

// TestEveryListedAddressIsACandidateWithoutTheCap: with the default cap
// every listed address is a candidate, nothing waits outside, the dead that
// left the lists are dropped, and the live ones hold steady too.
func TestEveryListedAddressIsACandidateWithoutTheCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		samples, _ := runChurn(t, DefaultMaxCandidates, 16)
		for _, s := range samples {
			if s.outside != 0 || s.replaced != 0 {
				t.Errorf("%s: %d outside, %d replaced without a cap", s.at, s.outside, s.replaced)
			}
			// What the last reading named is inside; what the lists stopped
			// naming within the last 1.5 h (forgetAfter) may still be.
			if s.candidates < s.listed {
				t.Errorf("%s: %d candidates of %d listed", s.at, s.candidates, s.listed)
			}
			if s.candidates > s.listed+churnReal/10 {
				t.Errorf("%s: %d candidates for %d listed: the unlisted dead are not dropped", s.at, s.candidates, s.listed)
			}
		}
		early, late := meanAlive(samples[2:10]), meanAlive(samples[len(samples)-8:])
		if late < 0.8*early {
			t.Errorf("live proxies fell from %.0f to %.0f", early, late)
		}
		if last := samples[len(samples)-1]; last.forgotten == 0 {
			t.Errorf("nothing forgotten in 16 h although the lists drop their stale entries: %+v", last)
		}
	})
}

func TestForgetAfterFollowsTheLists(t *testing.T) {
	for _, c := range []struct {
		lists, captcha time.Duration
		withCaptcha    bool
		want           time.Duration
	}{
		{30 * time.Minute, 6 * time.Hour, false, 90 * time.Minute},
		{5 * time.Minute, 6 * time.Hour, false, time.Hour},
		{12 * time.Hour, 6 * time.Hour, false, 24 * time.Hour},
		{30 * time.Minute, 6 * time.Hour, true, 6*time.Hour + 30*time.Minute},
	} {
		got := forgetAfter(Settings{ListsInterval: c.lists, CaptchaInterval: c.captcha}, c.withCaptcha)
		if got != c.want {
			t.Errorf("forgetAfter(lists %s, captcha %v) = %s, want %s", c.lists, c.withCaptcha, got, c.want)
		}
	}
}

// A list with an interval of its own keeps it, the others take
// FPC_LISTS_INTERVAL, and an address waits three readings of the slowest
// list before it is forgotten.
func TestListIntervals(t *testing.T) {
	s := Settings{ListsInterval: 30 * time.Minute, Lists: []textlists.Source{
		{Name: "plain"},
		{Name: "fast", Interval: 15 * time.Minute},
		{Name: "slow", Interval: 2 * time.Hour},
	}}
	for i, want := range []time.Duration{30 * time.Minute, 15 * time.Minute, 2 * time.Hour} {
		if got := listInterval(s, s.Lists[i]); got != want {
			t.Errorf("%s: %s, want %s", s.Lists[i].Name, got, want)
		}
	}
	if got := forgetAfter(s, false); got != 6*time.Hour {
		t.Errorf("forgetAfter = %s, want three readings of the slowest list, 6h", got)
	}
	s.Lists = s.Lists[:2]
	if got := forgetAfter(s, false); got != 90*time.Minute {
		t.Errorf("forgetAfter = %s, want 90m: a faster list does not shorten it", got)
	}
	s.Lists = append(s.Lists, textlists.Source{Name: "also-fast", Interval: 15 * time.Minute})
	s.File = "/data/res.json"
	groups := sourcesByInterval(s)
	names := map[time.Duration][]string{}
	for iv, g := range groups {
		for _, src := range g {
			names[iv] = append(names[iv], src.Kind+"/"+src.Name)
		}
	}
	if len(groups) != 2 || strings.Join(names[30*time.Minute], ",") != "list/plain,file//data/res.json" ||
		strings.Join(names[15*time.Minute], ",") != "list/fast,list/also-fast" {
		t.Errorf("groups: %v", names)
	}
	d, err := LoadSettings(envOf(map[string]string{"FPC_ALLOW_NO_TOKEN": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := forgetAfter(d, false); got != 3*time.Hour {
		t.Errorf("forgetAfter of the built-in set = %s, want 3h (KangProxy is read hourly)", got)
	}
}
