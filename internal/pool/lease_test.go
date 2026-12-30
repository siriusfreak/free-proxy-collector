package pool

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
)

// warm builds a rig with n proxies the site accepts, registered and judged.
func warm(t *testing.T, n int, cfg func(*Config), site func(*SiteInput)) *rig {
	t.Helper()
	r := newRig(t, cfg)
	r.accepting()
	r.add(1, n)
	r.start()
	time.Sleep(time.Second)
	r.site("site", site)
	r.p.SourcesRead(nil, true) // the first look at everything is over
	time.Sleep(2 * time.Second)
	synctest.Wait()
	if got := r.numbers("site").Usable; got != n {
		t.Fatalf("usable = %d, want %d", got, n)
	}
	return r
}

func unavailable(t *testing.T, err error, code string) *Unavailable {
	t.Helper()
	var u *Unavailable
	if !errors.As(err, &u) {
		t.Fatalf("err = %v, want an Unavailable (%s)", err, code)
	}
	if u.Code != code {
		t.Fatalf("code = %s (%s), want %s", u.Code, u.Detail, code)
	}
	return u
}

func TestLeaseAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nat64 := netip.MustParsePrefix("64:ff9b::/96")
		r := warm(t, 1, func(c *Config) {
			c.DialAddr = func(ap netip.AddrPort) string { return netguard.DialAddr(nat64, ap) }
		}, nil)
		defer r.stop()
		l := r.mustLease("site")
		if l.ID == "" || l.Site != "site" || l.Proxy.Scheme != wire.HTTP || l.Proxy.Addr.String() != "45.83.0.1:8080" ||
			l.Proxy.URL() != "http://45.83.0.1:8080" || l.Exit.String() != "45.83.0.1" || l.LatencyMS != 100 || l.ExpiresIn != 2*time.Minute {
			t.Errorf("lease = %+v", l)
		}
		if l.Dial != "[64:ff9b::2d53:1]:8080" {
			t.Errorf("dial = %s, want the mapped address", l.Dial)
		}
		other := r.mustLease("site")
		if other.ID == l.ID || len(l.ID) < 20 {
			t.Errorf("lease ids %q and %q: want long and different", l.ID, other.ID)
		}
		if _, err := r.lease("nowhere"); !errors.Is(err, ErrUnknownSite) {
			t.Errorf("Lease of an unknown site: %v", err)
		}
		n := r.numbers("site")
		if n.LeasesLastHour != 2 || n.LeasesTotal != 2 {
			t.Errorf("numbers = %+v", n)
		}
	})
}

func TestLeasePrefersTheBestAndSpreadsTheWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.TopK = 3 })
		defer r.stop()
		r.accepting()
		proxies := r.add(1, 6)
		for i, p := range proxies {
			p.SetLatency(time.Duration(i+1) * 400 * time.Millisecond) // the first is the quickest
		}
		r.start()
		time.Sleep(5 * time.Second)
		r.site("site", func(in *SiteInput) { in.PerProxyHour = intp(10000) })
		time.Sleep(5 * time.Second)
		synctest.Wait()

		// The list is ordered by score: the quick ones first.
		best := mustBest(t, r, "site")
		if len(best) != 6 {
			t.Fatalf("%d usable", len(best))
		}
		for i, pv := range best {
			if pv.URL != proxies[i].URL {
				t.Errorf("place %d is %s, want %s", i+1, pv.URL, proxies[i].URL)
			}
			if i > 0 && pv.Score >= best[i-1].Score {
				t.Errorf("score %d (%f) is not below score %d (%f)", i+1, pv.Score, i, best[i-1].Score)
			}
		}
		// Leases go to the best three, by chance: the best gets about half, the third the least.
		got := map[string]int{}
		for i := 0; i < 600; i++ {
			l := r.mustLease("site")
			got[l.Proxy.URL()]++
			r.report(Report{Lease: l.ID, Outcome: OK, LatencyMS: l.LatencyMS})
		}
		if len(got) != 3 {
			t.Fatalf("leases went to %d proxies, want the best three: %v", len(got), got)
		}
		a, b, c := got[proxies[0].URL], got[proxies[1].URL], got[proxies[2].URL]
		if a+b+c != 600 || !(a > b+60 && b > c) || c < 60 {
			t.Errorf("shares %d, %d, %d of 600: want about 327, 164 and 109", a, b, c)
		}
	})
}

func TestLeaseHourlyCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 2, func(c *Config) { c.TopK = 1 }, func(in *SiteInput) { in.PerProxyHour = intp(3) })
		defer r.stop()
		start := time.Now()
		got := map[string]int{}
		for i := 0; i < 6; i++ {
			got[r.mustLease("site").Proxy.URL()]++
			time.Sleep(time.Minute)
		}
		if got[proxyURL(1)] != 3 || got[proxyURL(2)] != 3 {
			t.Errorf("leases = %v, want three each", got)
		}
		n := r.numbers("site")
		if n.Usable != 2 || n.Available != 0 {
			t.Errorf("numbers = %+v, want 2 usable and none available", n)
		}
		_, err := r.lease("site")
		u := unavailable(t, err, NoProxy)
		// The first use leaves the hour 60 minutes after it was made and six
		// minutes went by, but the site is below its floor (2 of 15): a pass
		// may start every TopUpGap (15 s) and answers within the probe's
		// timeout (15 s), so that is the earlier moment worth asking again.
		if capFree := start.Add(time.Hour).Sub(time.Now()); u.freeIn < capFree-time.Second || u.freeIn > capFree+time.Second {
			t.Errorf("unavailable = %+v, want the cap to free in about %s", u, capFree)
		}
		if want := DefaultProbeTimeout; u.RetryAfter < want-time.Second || u.RetryAfter > want+time.Second || u.Usable != 2 {
			t.Errorf("unavailable = %+v, want a retry in about %s: the next pass comes before the cap frees", u, want)
		}
		for _, pv := range mustBest(t, r, "site") {
			if !pv.Capped || pv.LeasesLastHour != 3 {
				t.Errorf("view = %+v, want capped", pv)
			}
		}
		// A caller that waits long enough gets the proxy when its hour has room again.
		before := time.Now()
		l, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: MaxWait})
		if err == nil {
			t.Fatalf("a lease %+v although the cap frees only in 54 minutes and the caller waits one", l)
		}
		if waited := time.Since(before); waited > time.Second {
			t.Errorf("waited %s for nothing: the cap cannot free within the wait", waited)
		}
		time.Sleep(55 * time.Minute)
		if l := r.mustLease("site"); l.Proxy.URL() == "" {
			t.Error("no lease after the hour")
		}
	})
}

func TestLeaseExclude(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 3, nil, nil)
		defer r.stop()
		for i := 0; i < 20; i++ {
			l := r.mustLease("site", "45.83.0.1:8080", "http://45.83.0.2:8080", "not-an-address", "45.99.0.1:1")
			if l.Proxy.URL() != proxyURL(3) {
				t.Fatalf("lease %s although two of three were excluded", l.Proxy.URL())
			}
		}
		_, err := r.lease("site", "45.83.0.1:8080", "45.83.0.2:8080", "45.83.0.3:8080")
		u := unavailable(t, err, NoProxy)
		if u.Usable != 3 {
			t.Errorf("unavailable = %+v", u)
		}
	})
}

func TestLeasePace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 2, nil, func(in *SiteInput) { in.PaceMS = intp(2000) })
		defer r.stop()
		start := time.Now()
		lease := func(wait time.Duration) (time.Duration, error) {
			_, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: wait})
			return time.Since(start), err
		}
		// The first goes at once, the second waits for its turn.
		if at, err := lease(0); err != nil || at != 0 {
			t.Fatalf("first lease: after %s, err %v", at, err)
		}
		if at, err := lease(5 * time.Second); err != nil || at != 2*time.Second {
			t.Fatalf("second lease: after %s, err %v; want exactly 2 s", at, err)
		}
		// One that will not wait long enough learns it at once, with the time to wait.
		at, err := lease(time.Second)
		u := unavailable(t, err, Pace)
		if at != 2*time.Second || u.RetryAfter != 2*time.Second {
			t.Errorf("after %s: %+v; want an answer at once and a retry in 2 s", at, u)
		}

		// Three callers at the same moment are served two seconds apart, in their order.
		var mu sync.Mutex
		var served []time.Duration
		var wg sync.WaitGroup
		for i := 0; i < 3; i++ {
			wg.Go(func() {
				at, err := lease(10 * time.Second)
				if err != nil {
					t.Errorf("caller %d: %v", i, err)
				}
				mu.Lock()
				served = append(served, at)
				mu.Unlock()
			})
			synctest.Wait()
		}
		wg.Wait()
		sort.Slice(served, func(i, j int) bool { return served[i] < served[j] })
		want := []time.Duration{4 * time.Second, 6 * time.Second, 8 * time.Second}
		for i := range want {
			if served[i] != want[i] {
				t.Errorf("the three were served after %v, want %v", served, want)
				break
			}
		}
		// A fourth with too little patience is told how long the queue is.
		time.Sleep(100 * time.Millisecond)
		_, err = lease(time.Second)
		if u := unavailable(t, err, Pace); u.RetryAfter != 1900*time.Millisecond {
			t.Errorf("retry after %s, want 1.9 s", u.RetryAfter)
		}
	})
}

func TestLeasePaceSlotIsGivenBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 1, nil, func(in *SiteInput) { in.PaceMS = intp(2000) })
		defer r.stop()
		start := time.Now()
		r.mustLease("site")
		// A caller queues for the next slot and hangs up before it comes.
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := r.p.Lease(ctx, LeaseRequest{Site: "site", Wait: 10 * time.Second})
			done <- err
		}()
		synctest.Wait()
		time.Sleep(time.Second)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		// Its slot is free again: the next caller is served two seconds after the first lease, not four.
		if _, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: 10 * time.Second}); err != nil {
			t.Fatal(err)
		}
		if at := time.Since(start); at != 2*time.Second {
			t.Errorf("served after %s, want 2 s", at)
		}
	})
}

func TestLeaseWaitsWhileThePoolIsLooking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.accepting()
		r.add(1, 3)
		r.start()
		time.Sleep(time.Second)
		r.w.SetLatency(3 * time.Second) // a probe takes three seconds
		r.site("site", nil)
		start := time.Now()

		// No patience: the pool is still looking.
		_, err := r.lease("site")
		if u := unavailable(t, err, Validating); u.RetryAfter <= 0 || u.Usable != 0 {
			t.Errorf("unavailable = %+v", u)
		}
		// Not enough patience.
		_, err = r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: time.Second})
		unavailable(t, err, Validating)
		if at := time.Since(start); at != time.Second {
			t.Errorf("gave up after %s, want after the second it was given", at)
		}
		// Enough: the lease comes the moment the first probe is back.
		l, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if at := time.Since(start); at < 3*time.Second || at > 3200*time.Millisecond {
			t.Errorf("served after %s, want right after the first probe at about 3.1 s", at)
		}
		if l.LatencyMS != 3000 {
			t.Errorf("latency = %d ms", l.LatencyMS)
		}
	})
}

func TestLeaseWithoutAnyProxyAnswersAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.w.Site(siteHost, func(*wiretest.Proxy, wire.Request) wiretest.Answer { return answer(403, "no") })
		r.add(1, 2)
		r.p.SourcesRead(nil, true)
		r.start()
		time.Sleep(time.Second)
		r.site("site", nil)
		time.Sleep(2 * time.Second)
		// Everybody is refused and nobody is left to judge: waiting would not help.
		start := time.Now()
		_, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: 30 * time.Second})
		u := unavailable(t, err, NoProxy)
		if time.Since(start) != 0 {
			t.Errorf("waited %s for a proxy that cannot come", time.Since(start))
		}
		if u.RetryAfter < 5*time.Second || u.RetryAfter > 5*time.Minute {
			t.Errorf("retry after %s", u.RetryAfter)
		}
	})
}

func TestBuiltinSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		// Before anything is known the pool is still looking.
		_, err := r.lease("")
		unavailable(t, err, Validating)

		proxies := r.add(1, 3)
		r.p.SourcesRead(nil, true)
		r.start()
		time.Sleep(time.Second)
		synctest.Wait()
		n := r.numbers("")
		if n.Usable != 3 || n.Unjudged != 0 || n.LastValidation != nil {
			t.Errorf("numbers of the built-in site: %+v", n)
		}
		l := r.mustLease("")
		if l.Site != "" {
			t.Errorf("site = %q", l.Site)
		}
		// Two failures in a row retire it for "any live proxy" too ...
		addr := l.Proxy.Addr.String()
		r.report(Report{Lease: l.ID, Outcome: Failed})
		if n := r.numbers(""); n.Usable != 3 {
			t.Errorf("after one failure: %+v", n)
		}
		r.report(Report{Site: "", Addr: addr, Outcome: Failed})
		if n := r.numbers(""); n.Usable != 2 || n.Failed != 1 {
			t.Errorf("after two failures: %+v", n)
		}
		// ... until it answers its next liveness check, which a reported failure brings forward.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if n := r.numbers(""); n.Usable != 3 {
			t.Errorf("after the next liveness check: %+v", n)
		}
		if got := r.w.Calls(l.Proxy.URL(), liveHost); got != 2 {
			t.Errorf("%d liveness checks, want the first and the one the failure asked for", got)
		}
		// A dead proxy leaves the built-in site with its liveness.
		proxies[0].SetDead(true)
		proxies[1].SetDead(true)
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if n := r.numbers(""); n.Usable != 1 {
			t.Errorf("after two died: %+v", n)
		}
		for i := 0; i < 5; i++ {
			if l := r.mustLease(""); l.Proxy.URL() != proxies[2].URL {
				t.Errorf("lease of a dead proxy: %s", l.Proxy.URL())
			}
		}
		// The built-in site cannot be registered, replaced or removed.
		if _, _, err := r.p.PutSite("", SiteInput{Probe: Probe{URL: siteURL}}); err == nil {
			t.Error("PutSite(\"\") must fail")
		}
		if r.p.DeleteSite("") {
			t.Error("DeleteSite(\"\") = true")
		}
	})
}
