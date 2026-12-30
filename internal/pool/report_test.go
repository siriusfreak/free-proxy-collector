package pool

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestReportRetiresAfterOneRefusalOrTwoFailuresInARow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 3, func(c *Config) { c.TopK = 1 }, nil)
		defer r.stop()
		a, b, c := "45.83.0.1:8080", "45.83.0.2:8080", "45.83.0.3:8080"
		strikes := func(url string) int {
			pv, ok := r.view("site", url)
			if !ok {
				return -1 // retired
			}
			return pv.Strikes
		}

		// One failure is a strike, not a retirement.
		r.report(Report{Site: "site", Addr: a, Outcome: Failed, Status: 502})
		if got := strikes(proxyURL(1)); got != 1 {
			t.Fatalf("strikes after one failure = %d, want 1", got)
		}
		if pv, _ := r.view("site", proxyURL(1)); pv.Failures != 1 || pv.LastStatus != 502 {
			t.Errorf("view = %+v", pv)
		}
		// It is still handed out, but after its peers.
		if l := r.mustLease("site"); l.Proxy.Addr.String() == a {
			t.Error("the proxy with a strike was preferred to its peers")
		}
		// An answer with data clears the strike.
		r.report(Report{Site: "site", Addr: a, Outcome: OK, LatencyMS: 900, Status: 200})
		if got := strikes(proxyURL(1)); got != 0 {
			t.Errorf("strikes after an answer = %d, want 0", got)
		}
		if pv, _ := r.view("site", proxyURL(1)); pv.Successes != 2 || pv.LatencyMS != 340 || pv.LastSuccess == nil {
			t.Errorf("view = %+v, want 2 successes and the latency moved from 100 towards 900", pv)
		}
		// Failure, answer, failure: never two in a row.
		r.report(Report{Site: "site", Addr: a, Outcome: Failed})
		r.report(Report{Site: "site", Addr: a, Outcome: OK})
		r.report(Report{Site: "site", Addr: a, Outcome: Failed})
		if got := strikes(proxyURL(1)); got != 1 {
			t.Errorf("strikes = %d, want 1: the failures were not in a row", got)
		}
		// The second failure in a row retires it.
		r.report(Report{Site: "site", Addr: a, Outcome: Failed})
		if got := strikes(proxyURL(1)); got != -1 {
			t.Errorf("after two failures in a row the proxy is still usable (strikes %d)", got)
		}
		n := r.numbers("site")
		if n.Usable != 2 || n.Failed != 1 || n.Refused != 0 {
			t.Errorf("numbers = %+v", n)
		}

		// One refusal retires at once.
		r.report(Report{Site: "site", Addr: b, Outcome: Refused, Status: 403})
		n = r.numbers("site")
		if n.Usable != 1 || n.Refused != 1 || n.Retired != 2 {
			t.Errorf("numbers after a refusal = %+v", n)
		}
		// A caller's late answer does not lift a refusal: the site's word stands until its probe passes.
		r.report(Report{Site: "site", Addr: b, Outcome: OK})
		if n := r.numbers("site"); n.Refused != 1 || n.Usable != 1 {
			t.Errorf("an answer lifted the refusal: %+v", n)
		}
		// But an answer through a proxy that was retired for failures shows that it works.
		r.report(Report{Site: "site", Addr: a, Outcome: OK})
		if n := r.numbers("site"); n.Usable != 2 || n.Failed != 0 {
			t.Errorf("an answer did not bring the failed one back: %+v", n)
		}
		// Only the retired ones are out: the third was never touched.
		for i := 0; i < 10; i++ {
			l := r.mustLease("site", a)
			if l.Proxy.Addr.String() != c {
				t.Fatalf("lease %s", l.Proxy.URL())
			}
		}

		h := r.numbers("site")
		if h.ReportsLastHour != (ReportCounts{OK: 4, Refused: 1, Failed: 4}) {
			t.Errorf("reports of the hour = %+v", h.ReportsLastHour)
		}
		if h.PassRateLastHour == nil || *h.PassRateLastHour < 0.44 || *h.PassRateLastHour > 0.45 {
			t.Errorf("pass rate = %v, want 4 of 9", h.PassRateLastHour)
		}
		if h.ReportsTotal[OK] != 4 || h.ReportsTotal[Refused] != 1 || h.ReportsTotal[Failed] != 4 {
			t.Errorf("totals = %v", h.ReportsTotal)
		}
	})
}

func TestReportedFailureBringsALivenessCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 2, nil, nil)
		defer r.stop()
		before := r.w.Calls(proxyURL(1), liveHost)
		r.w.Add(proxyURL(1), exitIP(1)).SetDead(true) // it is gone
		r.report(Report{Site: "site", Addr: "45.83.0.1:8080", Outcome: Failed})
		time.Sleep(time.Second)
		synctest.Wait()
		// Not in five minutes: now, before the next caller gets it for another site.
		if got := r.w.Calls(proxyURL(1), liveHost); got != before+1 {
			t.Errorf("%d liveness checks after the reported failure, want one more than %d", got, before)
		}
		if _, alive := r.p.Health(); alive != 1 {
			t.Errorf("alive = %d, want 1", alive)
		}
		if n := r.numbers("site"); n.Usable != 1 {
			t.Errorf("numbers = %+v", n)
		}
	})
}

func TestReportByLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 1, nil, nil)
		defer r.stop()
		url := proxyURL(1)

		l := r.mustLease("site")
		r.report(Report{Lease: l.ID, Outcome: OK, LatencyMS: 500, Status: 200})
		if pv, _ := r.view("site", url); pv.Successes != 2 {
			t.Errorf("successes = %d, want the probe's and the caller's", pv.Successes)
		}
		// A lease is reported once.
		if err := r.p.Report(Report{Lease: l.ID, Outcome: OK}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("second report: %v", err)
		}
		if err := r.p.Report(Report{Lease: "no-such-lease", Outcome: OK}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("unknown lease: %v", err)
		}
		if err := r.p.Report(Report{Lease: l.ID}); err == nil {
			t.Error("a report without an outcome must fail")
		}

		// A lease that is never reported changes nothing, and is gone after its time.
		silent := r.mustLease("site")
		if got := r.p.Stats().OpenLeases; got != 1 {
			t.Errorf("open leases = %d", got)
		}
		time.Sleep(2*time.Minute + time.Second)
		if err := r.p.Report(Report{Lease: silent.ID, Outcome: Failed}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("report on an expired lease: %v", err)
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if got := r.p.Stats().OpenLeases; got != 0 {
			t.Errorf("open leases after the sweep = %d", got)
		}
		if pv, ok := r.view("site", url); !ok || pv.Successes != 2 || pv.Failures != 0 || pv.Strikes != 0 || pv.LeasesLastHour != 2 {
			t.Errorf("after the silent lease: %+v, %v", pv, ok)
		}

		// Without a lease the pair is named.
		if err := r.p.Report(Report{Site: "nowhere", Addr: "45.83.0.1:8080", Outcome: OK}); !errors.Is(err, ErrUnknownSite) {
			t.Errorf("unknown site: %v", err)
		}
		for _, addr := range []string{"45.99.0.1:8080", "", "not an address", "socks5://45.83.0.1:8080"} {
			if err := r.p.Report(Report{Site: "site", Addr: addr, Outcome: OK}); !errors.Is(err, ErrUnknownProxy) {
				t.Errorf("unknown proxy %q: %v", addr, err)
			}
		}
		if err := r.p.Report(Report{Site: "site", Addr: "45.83.0.1:8080", Scheme: "socks5", Outcome: OK}); !errors.Is(err, ErrUnknownProxy) {
			t.Errorf("the address as another kind of proxy: %v", err)
		}
		r.report(Report{Site: "site", Addr: url, Outcome: OK})
		r.report(Report{Site: "site", Addr: "45.83.0.1:8080", Scheme: "http", Outcome: OK})
		if pv, _ := r.view("site", url); pv.Successes != 4 {
			t.Errorf("successes = %d, want 4", pv.Successes)
		}
	})
}

func TestReportOnAProxyTheSiteHasNotJudged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 1, nil, func(in *SiteInput) { in.MinUsable = intp(0); in.RevalidateS = intp(3600) })
		defer r.stop()
		// A proxy the pool found alive after the site's pass: the site has not seen it.
		r.add(2, 1)
		time.Sleep(time.Second)
		if n := r.numbers("site"); n.Unjudged != 1 {
			t.Fatalf("numbers = %+v", n)
		}
		// A caller that took it as "any live proxy" and got the site's data proves it as well as a probe would.
		r.report(Report{Site: "site", Addr: "45.83.0.2:8080", Outcome: OK, LatencyMS: 700})
		if n := r.numbers("site"); n.Usable != 2 || n.Unjudged != 0 {
			t.Errorf("numbers = %+v", n)
		}
		if got := r.w.Calls(proxyURL(2), siteHost); got != 0 {
			t.Errorf("%d probes", got)
		}
	})
}

func TestHeldLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 2, func(c *Config) { c.TopK = 1 }, nil)
		defer r.stop()
		held := func() *Lease {
			l, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Held: true, Unpaced: true})
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		successes := func(l *Lease) int {
			pv, ok := r.view("site", l.Proxy.URL())
			if !ok {
				return -1
			}
			return pv.Successes
		}

		// The gateway's own word counts once, and the caller saying the same adds nothing.
		l := held()
		r.p.Observe(l.ID, OK, 300*time.Millisecond)
		r.p.Observe(l.ID, OK, 300*time.Millisecond)
		r.report(Report{Lease: l.ID, Outcome: OK})
		if got := successes(l); got != 2 {
			t.Errorf("successes = %d, want the probe's and one for the tunnel", got)
		}
		// A held lease outlives the time of an ordinary one.
		time.Sleep(10 * time.Minute)
		// The caller saw what the gateway cannot see inside TLS: the site refused.
		r.report(Report{Lease: l.ID, Outcome: Refused, Status: 403})
		if got := successes(l); got != -1 {
			t.Error("the caller's refusal on the gateway's lease did not retire the proxy")
		}
		r.p.Release(l.ID)
		time.Sleep(3 * time.Minute)
		if err := r.p.Report(Report{Lease: l.ID, Outcome: OK}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("report long after the release: %v", err)
		}

		// The other order: the caller reports first, the gateway's later word does not undo it.
		l2 := held()
		if l2.Proxy == l.Proxy {
			t.Fatal("the refused proxy was handed out again")
		}
		r.report(Report{Lease: l2.ID, Outcome: Refused})
		r.p.Observe(l2.ID, OK, time.Second)
		if n := r.numbers("site"); n.Usable != 0 || n.Refused != 2 {
			t.Errorf("numbers = %+v, want both refused", n)
		}
		r.p.Release(l2.ID)
		// After the release a caller can still report for a while, once.
		if err := r.p.Report(Report{Lease: l2.ID, Outcome: Refused}); err != nil {
			t.Errorf("the same word again after the release: %v", err)
		}
		if err := r.p.Report(Report{Lease: l2.ID, Outcome: Refused}); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("a lease reported after its release is spent: %v", err)
		}
		// Observing and releasing a lease nobody knows is harmless.
		r.p.Observe("nobody", Failed, 0)
		r.p.Release("nobody")
	})
}

func TestUnpacedLeaseDoesNotTakeASlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 3, nil, func(in *SiteInput) { in.PaceMS = intp(5000) })
		defer r.stop()
		start := time.Now()
		r.mustLease("site")
		// The gateway's second and third try after a proxy that did not connect.
		for i := 0; i < 2; i++ {
			if _, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Unpaced: true}); err != nil {
				t.Fatalf("unpaced lease: %v", err)
			}
		}
		if time.Since(start) != 0 {
			t.Errorf("the unpaced leases waited %s", time.Since(start))
		}
		// The site's pace still counts from the paced lease.
		if _, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: 10 * time.Second}); err != nil {
			t.Fatal(err)
		}
		if at := time.Since(start); at != 5*time.Second {
			t.Errorf("the next paced lease came after %s, want 5 s", at)
		}
	})
}

func TestOutcomeNames(t *testing.T) {
	for _, o := range []Outcome{OK, Refused, Failed} {
		back, err := ParseOutcome(o.String())
		if err != nil || back != o {
			t.Errorf("ParseOutcome(%q) = %v, %v", o.String(), back, err)
		}
	}
	for _, bad := range []string{"", "OK", "success", "unknown", "refuse"} {
		if _, err := ParseOutcome(bad); err == nil {
			t.Errorf("ParseOutcome(%q) must fail", bad)
		}
	}
	for _, s := range []standing{stUnjudged, stAccepted, stRefused, stFailed} {
		if parseStanding(s.String()) != s {
			t.Errorf("standing %q does not read back", s)
		}
	}
	if Outcome(0).String() != "unknown" || parseStanding("nonsense") != stUnjudged {
		t.Error("unknown values")
	}
}
