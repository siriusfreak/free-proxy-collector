package pool

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
)

// sixProxies builds the population of the pass tests: three the site
// accepts, one it refuses, one whose tunnel never opens and one that answers
// with a page of its own.
func sixProxies(r *rig) (accepted []*wiretest.Proxy, refused, broken, junk *wiretest.Proxy) {
	r.accepting()
	all := r.add(1, 6)
	all[3].Answer(siteHost, answer(403, "Forbidden"))
	all[4].Answer(siteHost, wiretest.Answer{Err: errors.New("the tunnel did not open")})
	all[5].Answer(siteHost, answer(200, "<html>Squid: access denied by the proxy's owner</html>"))
	return all[:3], all[3], all[4], all[5]
}

func TestPassMarksEveryLiveProxy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		accepted, refused, broken, junk := sixProxies(r)
		r.offer(proxyURL(7)) // dead: never probed
		r.start()
		time.Sleep(time.Second)

		view := r.site("site", nil)
		if view.Site != "site" || view.Numbers.Usable != 0 || view.Numbers.Unjudged != 6 {
			t.Errorf("right after the registration: %+v", view.Numbers)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()

		n := r.numbers("site")
		if n.Usable != 3 || n.Available != 3 || n.Refused != 1 || n.Failed != 2 || n.Retired != 3 || n.Unjudged != 0 || n.Validating {
			t.Errorf("after the first pass: %+v", n)
		}
		last := n.LastValidation
		if last == nil || last.Probed != 6 || last.Accepted != 3 || last.Refused != 1 || last.Failed != 2 || last.Usable != 3 {
			t.Errorf("last validation = %+v", last)
		}
		if n.ProbesTotal[OK] != 3 || n.ProbesTotal[Refused] != 1 || n.ProbesTotal[Failed] != 2 {
			t.Errorf("probes = %v", n.ProbesTotal)
		}
		for _, p := range append(accepted, refused, broken, junk) {
			if got := r.w.Calls(p.URL, siteHost); got != 1 {
				t.Errorf("%s was probed %d times, want once", p.URL, got)
			}
		}
		if got := r.w.Calls(proxyURL(7), siteHost); got != 0 {
			t.Errorf("a dead candidate was probed %d times", got)
		}
		for _, p := range accepted {
			if pv, ok := r.view("site", p.URL); !ok || pv.Successes != 1 || pv.LatencyMS != 100 {
				t.Errorf("%s: view %+v, %v", p.URL, pv, ok)
			}
		}
		if _, ok := r.view("site", refused.URL); ok {
			t.Error("a refused proxy is listed as usable")
		}
	})
}

func TestPassTriesRetiredProxiesAgainAfterTheirRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Tick = time.Second })
		defer r.stop()
		start := time.Now()
		accepted, refused, broken, junk := sixProxies(r)
		r.start()
		time.Sleep(5 * time.Second)
		r.site("site", nil) // revalidate_s 1800, refused_rest_s 21600, min_usable 15: always below the floor
		time.Sleep(13 * time.Hour)
		synctest.Wait()

		const h, m = time.Hour, time.Minute
		probes := func(p *wiretest.Proxy) []time.Time { return r.w.CallTimes(p.URL, siteHost) }
		expect := func(name string, p *wiretest.Proxy, want []time.Duration) {
			t.Helper()
			got := probes(p)
			if len(got) != len(want) {
				var at []time.Duration
				for _, g := range got {
					at = append(at, g.Sub(start).Round(time.Second))
				}
				t.Errorf("%s: %d probes in 13 h at %v, want %d at about %v", name, len(got), at, len(want), want)
				return
			}
			for i, w := range want {
				if !near(start, got[i], w, time.Minute) {
					t.Errorf("%s: probe %d came after %s, want about %s", name, i+1, got[i].Sub(start).Round(time.Second), w)
				}
			}
		}
		// Accepted: the site is not asked about them again.
		for _, p := range accepted {
			expect("accepted", p, []time.Duration{0})
		}
		// Refused: only after the long rest.
		expect("refused", refused, []time.Duration{0, 6 * h, 12 * h})
		// Failed: below the floor a second look after FailedRetryBelowFloor
		// (5 minutes), then the rest of a second round in a row (an hour),
		// twice as long with every further failure, up to the rest of a
		// refused one.
		failed := []time.Duration{0, 5 * m, 65 * m, 3*h + 5*m, 7*h + 5*m}
		expect("no tunnel", broken, failed)
		expect("a page of its own", junk, failed)
		if n := r.numbers("site"); n.Usable != 3 || n.Refused != 1 || n.Failed != 2 {
			t.Errorf("numbers after 13 h: %+v", n)
		}
	})
}

func TestPassTakesBackAProxyTheSiteAcceptsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Tick = time.Second })
		defer r.stop()
		_, refused, broken, _ := sixProxies(r)
		r.start()
		time.Sleep(5 * time.Second)
		// At its floor, so that the failed one waits its whole rest.
		r.site("site", func(in *SiteInput) { in.RefusedRestS = intp(3600); in.MinUsable = intp(0) })
		time.Sleep(10 * time.Second)
		// The site lifts its block, the proxy's tunnel works again.
		refused.Answer(siteHost, answer(200, data))
		broken.Answer(siteHost, answer(200, data))
		time.Sleep(20 * time.Minute)
		if n := r.numbers("site"); n.Usable != 3 {
			t.Errorf("before any rest is over: %+v", n)
		}
		time.Sleep(15 * time.Minute) // past the rest of the failed one
		if n := r.numbers("site"); n.Usable != 4 || n.Failed != 1 || n.Refused != 1 {
			t.Errorf("after 35 minutes: %+v, want the failed one back", n)
		}
		time.Sleep(30 * time.Minute) // past the rest of the refused one
		synctest.Wait()
		if n := r.numbers("site"); n.Usable != 5 || n.Refused != 0 {
			t.Errorf("after 65 minutes: %+v, want the refused one back", n)
		}
		if pv, ok := r.view("site", refused.URL); !ok || pv.Refusals != 1 || pv.Successes != 1 {
			t.Errorf("the proxy that was refused: %+v, %v", pv, ok)
		}
	})
}

func TestPassWaitsForItsTimerWhenTheFloorIsMet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Tick = time.Second })
		defer r.stop()
		r.accepting()
		r.add(1, 3)
		r.start()
		time.Sleep(5 * time.Second)
		r.site("site", func(in *SiteInput) { in.MinUsable = intp(2); in.RevalidateS = intp(600) })
		time.Sleep(10 * time.Second)
		if n := r.numbers("site"); n.Usable != 3 {
			t.Fatalf("numbers = %+v", n)
		}
		// A new live proxy while the site has enough: it waits for the timer.
		late := r.add(4, 1)[0]
		time.Sleep(5 * time.Minute)
		if got := r.w.Calls(late.URL, siteHost); got != 0 {
			t.Errorf("the new proxy was probed %d times before the timer", got)
		}
		if n := r.numbers("site"); n.Unjudged != 1 {
			t.Errorf("numbers = %+v, want one waiting to be judged", n)
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if got := r.w.Calls(late.URL, siteHost); got != 1 {
			t.Errorf("the new proxy was probed %d times after the timer, want once", got)
		}
		if n := r.numbers("site"); n.Usable != 4 || n.Unjudged != 0 {
			t.Errorf("numbers = %+v", n)
		}
	})
}

func TestPassFillsASiteBelowItsFloorAsProxiesTurnUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.accepting()
		r.add(1, 2)
		r.start()
		time.Sleep(time.Second)
		r.site("site", nil) // floor 15
		time.Sleep(2 * time.Second)
		late := r.add(3, 2)
		// Within the gap of a site below its floor (15 s), not with the timer (30 min).
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if n := r.numbers("site"); n.Usable != 4 {
			t.Errorf("numbers = %+v, want the two new ones judged already", n)
		}
		for _, p := range late {
			if got := r.w.Calls(p.URL, siteHost); got != 1 {
				t.Errorf("%s was probed %d times", p.URL, got)
			}
		}
		// A site that has judged everybody gets no pass, however far below its floor.
		before := r.w.Calls("", siteHost)
		time.Sleep(20 * time.Minute)
		synctest.Wait()
		if got := r.w.Calls("", siteHost); got != before {
			t.Errorf("%d probes without anybody new to judge", got-before)
		}
	})
}

func TestPassRunsNoMoreThanItsConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.ValidateConcurrency = 4 })
		defer r.stop()
		r.add(1, 12)
		inFlight, peak := 0, 0
		r.w.Site(siteHost, func(*wiretest.Proxy, wire.Request) wiretest.Answer {
			return wiretest.Answer{Body: data}
		})
		r.start()
		time.Sleep(time.Second)
		// Count the probes in flight by the world's own clock: each takes a second.
		r.w.SetLatency(time.Second)
		r.site("site", nil)
		for i := 0; i < 40; i++ {
			time.Sleep(100 * time.Millisecond)
			n := r.numbers("site")
			if n.Validating && n.Pass != nil {
				inFlight = r.w.Calls("", siteHost) - n.Pass.Done
				peak = max(peak, inFlight)
			}
		}
		synctest.Wait()
		if peak != 4 {
			t.Errorf("at most %d probes were in flight, want 4", peak)
		}
		if n := r.numbers("site"); n.Usable != 12 || n.Validating || n.Pass != nil {
			t.Errorf("numbers = %+v", n)
		}
	})
}

func TestNewRulesVoidWhatWasLearnt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		_, refused, _, _ := sixProxies(r)
		r.w.Site("new.example", func(*wiretest.Proxy, wire.Request) wiretest.Answer { return wiretest.Answer{Body: data} })
		r.start()
		time.Sleep(time.Second)
		first := r.site("site", nil)
		time.Sleep(2 * time.Second)
		l := r.mustLease("site")

		// The same settings again, as a caller sends them at every start: nothing changes.
		same, created, err := r.p.PutSite("site", SiteInput{
			Probe:  Probe{Method: "get", URL: siteURL},
			Accept: Accept{Statuses: []int{200}, Contains: []string{"cities"}},
			Refuse: Refuse{Statuses: []int{429, 403}},
		})
		if err != nil || created {
			t.Fatalf("PutSite again: created %v, err %v", created, err)
		}
		if !same.CreatedAt.Equal(first.CreatedAt) || same.Numbers.Usable != 3 || same.Numbers.Refused != 1 {
			t.Errorf("after the same settings: %+v", same.Numbers)
		}
		// New limits only: nothing is judged again.
		limits := r.site("site", func(in *SiteInput) { in.PaceMS = intp(500); in.PerProxyHour = intp(3) })
		if limits.PaceMS != 500 || limits.PerProxyHour != 3 || limits.Numbers.Usable != 3 {
			t.Errorf("after new limits: %+v", limits)
		}
		time.Sleep(5 * time.Second)
		if got := r.w.Calls("", siteHost); got != 6 {
			t.Errorf("%d probes so far, want the 6 of the first pass", got)
		}

		// A new probe: every verdict is void and the site is sifted again.
		changed := r.site("site", func(in *SiteInput) { in.Probe.URL = "https://new.example/v2/data" })
		if changed.Numbers.Usable != 0 || changed.Numbers.Unjudged != 6 || changed.Numbers.LastValidation != nil {
			t.Errorf("right after the new rules: %+v", changed.Numbers)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		n := r.numbers("site")
		if n.Usable != 6 || n.Refused != 0 {
			t.Errorf("after the pass under the new rules: %+v, want all six accepted by the new host", n)
		}
		if got := r.w.Calls("", "new.example"); got != 6 {
			t.Errorf("%d probes of the new host, want 6", got)
		}
		if pv, ok := r.view("site", refused.URL); !ok || pv.Refusals != 0 {
			t.Errorf("the proxy the old rules refused: %+v, %v", pv, ok)
		}
		// The uses of the hour survive: the site did see those requests.
		if pv, ok := r.view("site", l.Proxy.URL()); !ok || pv.LeasesLastHour != 1 {
			t.Errorf("the leased proxy after the new rules: %+v, %v", pv, ok)
		}
	})
}

func TestNewRulesStopARunningPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.accepting()
		r.w.Site("new.example", func(*wiretest.Proxy, wire.Request) wiretest.Answer { return answer(403, "no") })
		r.add(1, 5)
		r.start()
		time.Sleep(time.Second)
		r.w.SetLatency(10 * time.Second)
		r.site("site", nil)
		time.Sleep(2 * time.Second) // the pass under the old rules is on its way
		r.site("site", func(in *SiteInput) { in.Probe.URL = "https://new.example/data" })
		time.Sleep(30 * time.Second)
		synctest.Wait()
		// What the old probes would have said is not taken: the new host refuses everybody.
		if n := r.numbers("site"); n.Usable != 0 || n.Refused != 5 {
			t.Errorf("numbers = %+v, want five refused under the new rules", n)
		}
	})
}

func TestDeleteSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.accepting()
		r.add(1, 3)
		r.start()
		time.Sleep(time.Second)
		r.site("site", nil)
		time.Sleep(2 * time.Second)
		l := r.mustLease("site")
		if !r.p.DeleteSite("site") {
			t.Fatal("DeleteSite = false")
		}
		if r.p.DeleteSite("site") {
			t.Error("a second DeleteSite = true")
		}
		if _, ok := r.p.Site("site"); ok {
			t.Error("the site is still there")
		}
		if _, err := r.lease("site"); !errors.Is(err, ErrUnknownSite) {
			t.Errorf("Lease of a removed site: %v", err)
		}
		if err := r.p.Report(Report{Lease: l.ID, Outcome: OK}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("Report on a lease of a removed site: %v", err)
		}
		if got := len(r.p.Sites()); got != 0 {
			t.Errorf("%d sites", got)
		}
		// Registered again it starts from nothing.
		r.site("site", nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got := r.w.Calls("", siteHost); got != 6 {
			t.Errorf("%d probes, want 3 + 3", got)
		}
	})
}

func TestSiteRegistryIsBounded(t *testing.T) {
	r := newRig(t, nil)
	for i := 0; i < MaxSites; i++ {
		r.site("s"+string(rune('a'+i%26))+string(rune('a'+i/26)), nil)
	}
	_, _, err := r.p.PutSite("one-too-many", SiteInput{Probe: Probe{URL: siteURL}})
	if !errors.Is(err, ErrTooManySites) {
		t.Errorf("err = %v, want ErrTooManySites", err)
	}
	// Replacing a known site still works.
	if _, created, err := r.p.PutSite("saa", SiteInput{Probe: Probe{URL: siteURL}}); err != nil || created {
		t.Errorf("replacing: created %v err %v", created, err)
	}
	if got := len(r.p.Sites()); got != MaxSites {
		t.Errorf("%d sites", got)
	}
	var fe *FieldError
	if _, _, err := r.p.PutSite("x", SiteInput{Probe: Probe{URL: "http://plain.example/"}}); !errors.As(err, &fe) {
		t.Errorf("err = %v, want a FieldError", err)
	}
}
