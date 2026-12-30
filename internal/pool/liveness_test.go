package pool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
)

func TestOfferTakesOnlyPublicProxies(t *testing.T) {
	deny, _ := netguard.ParsePrefixes("25.10.0.0/16")
	r := newRig(t, func(c *Config) { c.Guard = netguard.New(deny) })
	list := []Candidate{
		mustCandidate(t, "http://45.83.0.1:8080"),
		mustCandidate(t, "socks5://45.83.0.1:8080"), // the same address as another kind of proxy: a candidate of its own
		mustCandidate(t, "http://45.83.0.1:8080"),   // listed twice
		mustCandidate(t, "socks5://45.83.0.2:1080"),
		mustCandidate(t, "socks4://45.83.0.3:1080"), // a kind the service does not speak
		mustCandidate(t, "https://45.83.0.4:443"),
		mustCandidate(t, "http://192.168.0.40:8080"),                                       // the home network
		mustCandidate(t, "http://10.1.30.40:3128"),                                         //
		mustCandidate(t, "http://172.16.0.1:80"),                                           //
		mustCandidate(t, "http://127.0.0.1:8080"),                                          // this machine
		mustCandidate(t, "http://100.64.1.1:8080"),                                         // carrier-grade NAT
		mustCandidate(t, "http://169.254.169.254:80"),                                      // link-local
		mustCandidate(t, "http://224.0.0.251:5353"),                                        // multicast
		mustCandidate(t, "http://240.1.2.3:80"),                                            // reserved
		mustCandidate(t, "http://203.0.113.7:8080"),                                        // documentation
		mustCandidate(t, "http://0.0.0.0:80"),                                              //
		mustCandidate(t, "http://25.10.10.100:443"),                                        // the operator's own deny list
		mustCandidate(t, "http://[2001:db8::1]:8080"),                                      // IPv6 is never a candidate
		mustCandidate(t, "http://[64:ff9b::a00:1]:80"),                                     // least of all one inside a NAT64 prefix
		{Scheme: wire.HTTP, Addr: netip.AddrPortFrom(netip.MustParseAddr("45.83.0.9"), 0)}, // no port
		{Scheme: wire.HTTP, Addr: netip.MustParseAddrPort("[::ffff:45.83.0.5]:8080")},      // IPv4 in its mapped form
	}
	res := r.p.Offer(list)
	want := OfferResult{Listed: 21, New: 4, Known: 1, NotPublic: 14, Unsupported: 2}
	if res != want {
		t.Errorf("Offer = %+v, want %+v", res, want)
	}
	st := r.p.Stats()
	if st.Candidates != 4 || st.Unchecked != 4 {
		t.Errorf("candidates %d unchecked %d, want 4 and 4", st.Candidates, st.Unchecked)
	}
	// Offered again, everything is known.
	res = r.p.Offer(list[:2])
	if res.New != 0 || res.Known != 2 {
		t.Errorf("second Offer = %+v", res)
	}
}

func TestOfferCap(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxCandidates = 10 })
	var urls []string
	for i := 1; i <= 100; i++ {
		urls = append(urls, proxyURL(i))
	}
	res := r.offer(urls...)
	if res.New != 10 || res.OverCap != 90 {
		t.Errorf("Offer = %+v, want 10 new and 90 over the cap", res)
	}
	// The ten are a sample of the hundred, not its first ten lines.
	r.p.mu.Lock()
	beyond := 0
	for i := 11; i <= 100; i++ {
		if r.p.cands[proxyURL(i)] != nil {
			beyond++
		}
	}
	r.p.mu.Unlock()
	if beyond == 0 {
		t.Error("the capped pool holds the first ten of the list: the sample is not random")
	}
	// A full pool takes nothing more, and says so.
	res = r.offer("http://45.84.0.1:8080")
	if res.New != 0 || res.OverCap != 1 {
		t.Errorf("Offer into a full pool = %+v", res)
	}
	if got := r.p.Stats().Candidates; got != 10 {
		t.Errorf("candidates = %d", got)
	}
}

func TestLivenessFindsTheLiveOnesAndTheirExits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		r.w.Add("http://45.83.0.1:8080", "45.83.0.1")
		r.w.Add("socks5://45.83.0.2:1080", "45.83.0.2")
		r.w.Add("http://45.83.0.3:8080", "45.83.0.2") // another door to the same exit address
		r.w.Add("http://45.83.0.4:8080", "45.83.0.4").SetDead(true)
		r.w.Add("http://45.83.0.6:8080", "").Answer(liveHost, answer(200, "<html>welcome to my proxy</html>"))
		r.w.Add("http://45.83.0.7:8080", "").Answer(liveHost, answer(403, "45.83.0.7"))
		r.w.Add("http://45.83.0.8:8080", "").Answer(liveHost, answer(200, `{"ip":"45.83.0.80"}`))
		r.offer("http://45.83.0.1:8080", "socks5://45.83.0.2:1080", "http://45.83.0.3:8080", "http://45.83.0.4:8080",
			"http://45.83.0.5:8080", // nobody there
			"http://45.83.0.6:8080", "http://45.83.0.7:8080", "http://45.83.0.8:8080")

		if ready, alive := r.p.Health(); ready || alive != 0 {
			t.Fatalf("before the first look: ready %v alive %d", ready, alive)
		}
		r.start()
		time.Sleep(time.Second)
		synctest.Wait()

		st := r.p.Stats()
		if st.Candidates != 8 || st.Alive != 4 || st.Exits != 3 || st.Unchecked != 0 {
			t.Errorf("candidates %d alive %d exits %d unchecked %d, want 8, 4, 3, 0", st.Candidates, st.Alive, st.Exits, st.Unchecked)
		}
		// The two doors to one exit are one proxy: one of them is listed.
		best, err := r.p.Best("", 0)
		if err != nil || len(best) != 3 {
			t.Fatalf("Best(\"\") = %d proxies, err %v; want 3", len(best), err)
		}
		exits := map[string]string{}
		for _, pv := range best {
			exits[pv.ExitIP] = pv.URL
		}
		if exits["45.83.0.1"] != "http://45.83.0.1:8080" || exits["45.83.0.80"] != "http://45.83.0.8:8080" || exits["45.83.0.2"] == "" {
			t.Errorf("exits = %v", exits)
		}
		// Not ready before the sources say that this was all of it.
		if ready, _ := r.p.Health(); ready {
			t.Error("ready before the sources were read")
		}
		r.p.SourcesRead([]SourceStatus{{Name: "list", Kind: "list", Listed: 8, New: 8}}, true)
		if ready, alive := r.p.Health(); !ready || alive != 4 {
			t.Errorf("after the first look: ready %v alive %d", ready, alive)
		}
		st = r.p.Stats()
		if !st.Ready || st.ReadyAt == nil || st.ListsReadAt == nil || len(st.Sources) != 1 {
			t.Errorf("stats after the first look: %+v", st)
		}
	})
}

func TestReadinessWaitsForEveryCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.LivenessConcurrency = 2 })
		defer r.stop()
		r.w.SetLatency(10 * time.Second)
		r.add(1, 6)
		// Sources that could not be read do not make a pool ready.
		r.p.SourcesRead([]SourceStatus{{Name: "list", Error: "HTTP 503"}}, false)
		r.start()
		time.Sleep(15 * time.Second) // two of six looked at, two under way
		if ready, alive := r.p.Health(); ready || alive != 2 {
			t.Errorf("after 15 s: ready %v alive %d, want not ready with 2", ready, alive)
		}
		r.p.SourcesRead([]SourceStatus{{Name: "list", Listed: 6}}, true)
		if ready, _ := r.p.Health(); ready {
			t.Error("ready while four candidates were never looked at")
		}
		// A lease of "any live proxy" during the first look is served from what is there already.
		if _, err := r.lease(""); err != nil {
			t.Errorf("Lease during the first look: %v", err)
		}
		time.Sleep(20 * time.Second)
		if ready, alive := r.p.Health(); !ready || alive != 6 {
			t.Errorf("after 35 s: ready %v alive %d, want ready with 6", ready, alive)
		}
		// Candidates of a later reading are ordinary work: the pool stays ready.
		r.add(10, 2)
		if ready, _ := r.p.Health(); !ready {
			t.Error("a later reading of the lists made the pool not ready")
		}
	})
}

func answer(status int, body string) wiretest.Answer {
	return wiretest.Answer{Status: status, Body: body}
}

func TestLivenessSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A coarse tick: sixty hours pass here, and nothing needs the tenth of a second.
		r := newRig(t, func(c *Config) { c.Tick = 2 * time.Second })
		defer r.stop()
		start := time.Now()
		live := r.w.Add(proxyURL(1), exitIP(1))
		dying := r.w.Add(proxyURL(2), exitIP(2))
		r.offer(proxyURL(1), proxyURL(2), proxyURL(3)) // the third never answers
		r.start()
		time.Sleep(time.Minute)
		dying.SetDead(true) // it worked once, then it is gone
		time.Sleep(60*time.Hour - time.Minute)
		synctest.Wait()

		check := func(name, url string, want []time.Duration, slack time.Duration) {
			t.Helper()
			got := r.w.CallTimes(url, liveHost)
			if len(got) < len(want) {
				t.Errorf("%s: %d checks in 60 h, want at least %d", name, len(got), len(want))
				return
			}
			for i, w := range want {
				if !near(start, got[i], w, slack) {
					t.Errorf("%s: check %d came after %s, want about %s", name, i+1, got[i].Sub(start).Round(time.Second), w)
				}
			}
		}
		const h, m = time.Hour, time.Minute
		// A live proxy every five minutes.
		check("live", live.URL, []time.Duration{0, 5 * m, 10 * m, 15 * m, 20 * m}, 15*time.Second)
		if n := len(r.w.CallTimes(live.URL, liveHost)); n < 700 || n > 721 {
			t.Errorf("live: %d checks in 60 h, want about 720", n)
		}
		// One that never answers: a second look after a quarter of an hour (a
		// free proxy misses about every other check), then every two hours,
		// twice as long with every miss, up to a day.
		check("never alive", proxyURL(3), []time.Duration{0, 15 * m, 2*h + 15*m, 6*h + 15*m, 14*h + 15*m, 30*h + 15*m,
			54*h + 15*m}, time.Minute)
		if n := len(r.w.CallTimes(proxyURL(3), liveHost)); n != 7 {
			t.Errorf("never alive: %d checks in 60 h, want 7", n)
		}
		// One that worked: soon, then four times later with every miss, then like the dead.
		check("worked once", dying.URL, []time.Duration{0, 5 * m, 6 * m, 10 * m, 26 * m, 90 * m,
			3*h + 30*m, 7*h + 30*m, 15*h + 30*m, 31*h + 30*m, 55*h + 30*m}, time.Minute)
		if n := len(r.w.CallTimes(dying.URL, liveHost)); n != 11 {
			t.Errorf("worked once: %d checks in 60 h, want 11", n)
		}
		if st := r.p.Stats(); st.Alive != 1 || st.Exits != 1 {
			t.Errorf("alive %d exits %d, want 1 and 1", st.Alive, st.Exits)
		}
	})
}

func TestProxyThatComesBackKeepsItsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.TopUpGap = time.Second })
		defer r.stop()
		r.accepting()
		proxies := r.add(1, 3)
		r.start()
		time.Sleep(time.Second)
		r.site("site", nil)
		time.Sleep(2 * time.Second)
		if n := r.numbers("site"); n.Usable != 3 {
			t.Fatalf("usable = %d, want 3", n.Usable)
		}
		// One misses a single check and answers the next: a hiccup.
		proxies[0].SetDead(true)
		time.Sleep(5*time.Minute + 2*time.Second)
		if n := r.numbers("site"); n.Usable != 2 {
			t.Errorf("usable while one is away = %d, want 2", n.Usable)
		}
		proxies[0].SetDead(false)
		time.Sleep(time.Minute + 2*time.Second)
		if n := r.numbers("site"); n.Usable != 3 || n.Unjudged != 0 {
			t.Errorf("after the hiccup: %+v, want 3 usable and nobody to probe again", n)
		}
		if got := r.w.Calls(proxies[0].URL, siteHost); got != 1 {
			t.Errorf("the site was probed %d times through it, want once: a hiccup is no reason to ask the site again", got)
		}

		// One is gone for hours and comes back: what the site made of it is void.
		proxies[1].SetDead(true)
		time.Sleep(3 * time.Hour)
		proxies[1].SetDead(false)
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		if n := r.numbers("site"); n.Usable != 3 {
			t.Errorf("after the long absence: %+v, want 3 usable again", n)
		}
		if got := r.w.Calls(proxies[1].URL, siteHost); got != 2 {
			t.Errorf("the site was probed %d times through it, want twice: before and after the absence", got)
		}
	})
}

func TestExitThatMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.TopUpGap = time.Second })
		defer r.stop()
		r.accepting()
		p := r.add(1, 1)[0]
		r.start()
		time.Sleep(time.Second)
		r.site("site", func(in *SiteInput) { in.RefusedRestS = intp(86400) })
		time.Sleep(2 * time.Second)
		r.report(Report{Site: "site", Addr: "45.83.0.1:8080", Outcome: Refused, Status: 403})
		if n := r.numbers("site"); n.Refused != 1 || n.Usable != 0 {
			t.Fatalf("numbers = %+v", n)
		}
		// The proxy goes out from another address now: the site refused the old one.
		p.SetExit("45.83.9.9")
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if n := r.numbers("site"); n.Usable != 1 || n.Refused != 0 {
			t.Errorf("after the move: %+v, want it probed again and usable", n)
		}
		if pv, ok := r.view("site", p.URL); !ok || pv.ExitIP != "45.83.9.9" {
			t.Errorf("view = %+v, %v", pv, ok)
		}
	})
}

func TestSpeakerOfAnExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.TopUpGap = time.Second })
		defer r.stop()
		r.accepting()
		first := r.w.Add("http://45.83.0.1:8080", "45.83.0.50")
		r.offer(first.URL)
		r.start()
		time.Sleep(time.Second) // the first one speaks for the exit address
		second := r.w.Add("socks5://45.83.0.2:1080", "45.83.0.50")
		r.offer(second.URL)
		time.Sleep(time.Second)
		r.site("site", func(in *SiteInput) { in.RefusedRestS = intp(7200) })
		time.Sleep(2 * time.Second)

		if st := r.p.Stats(); st.Alive != 2 || st.Exits != 1 {
			t.Fatalf("alive %d exits %d, want 2 and 1", st.Alive, st.Exits)
		}
		if n := r.numbers("site"); n.Usable != 1 || n.Unjudged != 0 {
			t.Errorf("numbers = %+v, want one usable proxy for the one address", n)
		}
		if got := r.w.Calls(second.URL, siteHost); got != 0 {
			t.Errorf("the double was probed %d times: the site saw the same address twice", got)
		}
		// Leaving out a proxy leaves out the other door to its address as well.
		if _, err := r.lease("site", "45.83.0.1:8080"); err == nil {
			t.Error("a lease that excludes the speaker got its double")
		}

		// The site refuses the address, then the speaker dies: the double
		// takes over the address and its refusal.
		r.report(Report{Site: "site", Addr: first.URL, Outcome: Refused})
		first.SetDead(true)
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if st := r.p.Stats(); st.Alive != 1 || st.Exits != 1 {
			t.Fatalf("alive %d exits %d, want 1 and 1", st.Alive, st.Exits)
		}
		if n := r.numbers("site"); n.Refused != 1 || n.Usable != 0 || n.Unjudged != 0 {
			t.Errorf("numbers = %+v, want the heir to be refused like the address", n)
		}
		if got := r.w.Calls(second.URL, siteHost); got != 0 {
			t.Errorf("the heir was probed %d times while the address rests", got)
		}
		// For the built-in site the heir is an ordinary live proxy.
		if l, err := r.lease(""); err != nil || l.Proxy.URL() != second.URL {
			t.Errorf("Lease(\"\") = %+v, %v; want the heir", l, err)
		}
		// When the rest is over the pass asks the site again, through the heir.
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if n := r.numbers("site"); n.Usable != 1 {
			t.Errorf("after the rest: %+v, want usable", n)
		}
		if got := r.w.Calls(second.URL, siteHost); got != 1 {
			t.Errorf("the heir was probed %d times, want once", got)
		}
	})
}

func TestBlackoutDoesNotPutThePoolAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.TopUpGap = time.Second })
		defer r.stop()
		r.accepting()
		proxies := r.add(1, 12)
		r.start()
		time.Sleep(time.Second)
		r.site("site", func(in *SiteInput) { in.MinUsable = intp(0) })
		time.Sleep(2 * time.Second)
		if n := r.numbers("site"); n.Usable != 12 {
			t.Fatalf("usable = %d, want 12", n.Usable)
		}

		// This side's network goes away: nothing answers any more.
		for _, p := range proxies {
			p.SetDead(true)
		}
		time.Sleep(20 * time.Minute)
		synctest.Wait()
		st := r.p.Stats()
		if !st.Blackout || st.ChecksFrozen == 0 {
			t.Fatalf("after 20 minutes of silence: blackout %v, frozen %d", st.Blackout, st.ChecksFrozen)
		}
		// Nobody was pushed out to the schedule of the dead: each is asked every minute.
		for _, p := range proxies {
			if n := r.w.Calls(p.URL, liveHost); n < 12 {
				t.Errorf("%s was checked %d times in 20 minutes, want about once a minute", p.URL, n)
			}
		}
		// What callers report meanwhile says nothing about the proxies.
		for _, pv := range mustBest(t, r, "site") {
			r.report(Report{Site: "site", Addr: pv.Addr, Outcome: Failed})
			r.report(Report{Site: "site", Addr: pv.Addr, Outcome: Failed})
		}
		if got := r.p.Stats().DroppedReports; got == 0 {
			t.Error("failures reported during the blackout were counted against the proxies")
		}
		probesBefore := r.w.Calls("", siteHost)

		// The network is back: within two minutes the pool is whole again.
		for _, p := range proxies {
			p.SetDead(false)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		st = r.p.Stats()
		if st.Blackout || st.Alive != 12 {
			t.Errorf("two minutes after the network came back: blackout %v alive %d, want 12 alive", st.Blackout, st.Alive)
		}
		if n := r.numbers("site"); n.Usable != 12 {
			t.Errorf("usable = %d, want all 12 as before: %+v", n.Usable, n)
		}
		if got := r.w.Calls("", siteHost); got != probesBefore {
			t.Errorf("the site got %d new probes because of the blackout", got-probesBefore)
		}
	})
}

func mustBest(t *testing.T, r *rig, site string) []ProxyView {
	t.Helper()
	list, err := r.p.Best(site, 0)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestForget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Tick = 2 * time.Second })
		defer r.stop()
		r.accepting()
		r.add(1, 2)                       // alive
		r.offer(proxyURL(3), proxyURL(4)) // dead
		r.start()
		time.Sleep(5 * time.Second)
		r.site("site", nil)
		time.Sleep(23 * time.Hour)
		r.offer(proxyURL(1), proxyURL(3)) // the lists still name these two
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if got := r.p.Forget(); got.Unlisted != 1 || got.Dead != 0 {
			t.Errorf("Forget() = %+v, want 1 unlisted: the dead one no list names any more", got)
		}
		r.p.mu.Lock()
		_, dead3 := r.p.cands[proxyURL(3)]
		_, dead4 := r.p.cands[proxyURL(4)]
		_, alive2 := r.p.cands[proxyURL(2)]
		r.p.mu.Unlock()
		if !dead3 || dead4 || !alive2 {
			t.Errorf("kept: listed dead one %v, unlisted dead one %v, unlisted live one %v; want true, false, true", dead3, dead4, alive2)
		}
		if st := r.p.Stats(); st.Candidates != 3 || st.Alive != 2 {
			t.Errorf("candidates %d alive %d", st.Candidates, st.Alive)
		}
	})
}

func TestExitOf(t *testing.T) {
	for body, want := range map[string]string{
		"203.0.113.7":                         "203.0.113.7",
		" 203.0.113.7\n":                      "203.0.113.7",
		`{"ip":"203.0.113.7"}`:                "203.0.113.7",
		`{"origin": "203.0.113.7"}`:           "203.0.113.7",
		`{"query":"203.0.113.7","as":"x"}`:    "203.0.113.7",
		"2001:db8::7":                         "2001:db8::7",
		`{"ip":"2001:db8::7"}`:                "2001:db8::7",
		"::ffff:203.0.113.7":                  "203.0.113.7",
		"":                                    "",
		"<html>welcome</html>":                "",
		"Bad Gateway":                         "",
		`{"error":"rate limited","code":429}`: "",
		"203.0.113":                           "",
		"12345":                               "",
		"cafe":                                "",
	} {
		got, ok := exitOf([]byte(body))
		if (want == "") == ok || (ok && got.String() != want) {
			t.Errorf("exitOf(%q) = %v, %v; want %q", body, got, ok, want)
		}
	}
}

func TestOwnTrouble(t *testing.T) {
	if ownTrouble(errors.New("connection refused")) || ownTrouble(context.DeadlineExceeded) || ownTrouble(syscall.ECONNREFUSED) {
		t.Error("an ordinary failure is the proxy's")
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, fmt.Errorf("dial tcp: socket: %w", syscall.EMFILE), &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.ENOBUFS)}} {
		if !ownTrouble(e) {
			t.Errorf("%v is this process's own trouble, not a verdict on the proxy", e)
		}
	}
}

func TestOwnTroubleIsNoVerdict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		defer r.stop()
		p := r.add(1, 1)[0]
		r.start()
		time.Sleep(time.Second)
		// This process runs out of sockets: the check says nothing about the proxy.
		p.Answer(liveHost, wiretest.Answer{Err: fmt.Errorf("dial tcp: socket: %w", syscall.EMFILE)})
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if _, alive := r.p.Health(); alive != 1 {
			t.Errorf("alive = %d: a lack of sockets on this side was counted against the proxy", alive)
		}
	})
}

// A free proxy misses about every other check (live run of 2026-12-27): one
// that happens to miss its first look is looked at again after SecondLook and
// joins the pool then, not two hours later; one that keeps missing goes on to
// the schedule of the dead.
func TestSecondLookFindsAProxyThatMissedItsFirstCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Tick = time.Second })
		defer r.stop()
		start := time.Now()
		flaky := r.w.Add(proxyURL(1), exitIP(1))
		flaky.SetDead(true)
		r.offer(proxyURL(1), proxyURL(2)) // the second never answers
		r.start()
		time.Sleep(time.Minute)
		synctest.Wait()
		if st := r.p.Stats(); st.Alive != 0 || st.Unchecked != 0 {
			t.Fatalf("after the first look: alive %d unchecked %d, want 0 and 0", st.Alive, st.Unchecked)
		}
		flaky.SetDead(false) // it answers from now on
		time.Sleep(DefaultSecondLook)
		synctest.Wait()
		if st := r.p.Stats(); st.Alive != 1 {
			t.Errorf("%s after the second look: alive %d, want 1", time.Since(start).Round(time.Minute), st.Alive)
		}
		got := r.w.CallTimes(proxyURL(2), liveHost)
		if len(got) != 2 || !near(start, got[1], DefaultSecondLook, time.Minute) {
			t.Errorf("the one that never answers was checked at %v, want at 0 and after %s", got, DefaultSecondLook)
		}
		time.Sleep(2*time.Hour + time.Minute)
		synctest.Wait()
		if got := r.w.CallTimes(proxyURL(2), liveHost); len(got) != 3 || !near(start, got[2], DefaultSecondLook+2*time.Hour, time.Minute) {
			t.Errorf("after its second miss it waits the dead interval: checks %v", got)
		}
	})
}
