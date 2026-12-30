package pool

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

func TestMain(m *testing.M) {
	// The pool writes a line a minute and one per pass; the tests let days pass.
	_ = log.Setup("error", false)
	os.Exit(m.Run())
}

const (
	liveHost = "ip.example"
	siteHost = "site.example"
	siteURL  = "https://site.example/data"
	data     = `{"cities":[{"iata":"BER"}]}`
)

// rig is a pool over a scripted world. Inside a synctest bubble its clock is
// the bubble's, so a test can sleep through hours of the pool's schedule.
type rig struct {
	t      *testing.T
	w      *wiretest.World
	p      *Pool
	cancel context.CancelFunc
	done   chan struct{}
}

// newRig builds a pool with exact intervals and a world whose requests take
// 100 ms. edit may change the configuration.
func newRig(t *testing.T, edit func(*Config)) *rig {
	t.Helper()
	w := wiretest.New(100 * time.Millisecond)
	w.IPEcho(liveHost)
	cfg := Config{
		Sender:      w,
		LivenessURL: "https://" + liveHost + "/",
		NoJitter:    true,
		Tick:        100 * time.Millisecond,
	}
	if edit != nil {
		edit(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &rig{t: t, w: w, p: p}
}

// start runs the pool's loops until stop.
func (r *rig) start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() {
		defer close(r.done)
		r.p.Run(ctx)
	}()
}

func (r *rig) stop() {
	if r.cancel != nil {
		r.cancel()
		<-r.done
		r.cancel = nil
	}
}

// proxyURL names the n-th test proxy: "http://45.83.0.<n>:8080".
func proxyURL(n int) string { return fmt.Sprintf("http://45.83.0.%d:8080", n) }

func exitIP(n int) string { return fmt.Sprintf("45.83.0.%d", n) }

// add puts n live proxies into the world, numbered from first, each with an
// exit address of its own, and offers them to the pool.
func (r *rig) add(first, n int) []*wiretest.Proxy {
	r.t.Helper()
	var out []*wiretest.Proxy
	var urls []string
	for i := first; i < first+n; i++ {
		out = append(out, r.w.Add(proxyURL(i), exitIP(i)))
		urls = append(urls, proxyURL(i))
	}
	r.offer(urls...)
	return out
}

func (r *rig) offer(urls ...string) OfferResult {
	r.t.Helper()
	var list []Candidate
	for _, u := range urls {
		list = append(list, mustCandidate(r.t, u))
	}
	return r.p.Offer(list)
}

func mustCandidate(t *testing.T, raw string) Candidate {
	t.Helper()
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		t.Fatalf("%q is not a proxy URL", raw)
	}
	ap, err := netip.ParseAddrPort(rest)
	if err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	return Candidate{Scheme: wire.Scheme(scheme), Addr: ap}
}

// site registers a site whose probe asks siteURL for the data and that
// refuses with 403 and 429. edit may change it.
func (r *rig) site(name string, edit func(*SiteInput)) SiteView {
	r.t.Helper()
	in := SiteInput{
		Probe:  Probe{URL: siteURL},
		Accept: Accept{Statuses: []int{200}, Contains: []string{"cities"}},
		Refuse: Refuse{Statuses: []int{403, 429}},
	}
	if edit != nil {
		edit(&in)
	}
	view, _, err := r.p.PutSite(name, in)
	if err != nil {
		r.t.Fatalf("PutSite(%s): %v", name, err)
	}
	return view
}

// accepting makes the world's site answer with its data to everybody.
func (r *rig) accepting() {
	r.w.Site(siteHost, func(*wiretest.Proxy, wire.Request) wiretest.Answer { return wiretest.Answer{Body: data} })
}

func (r *rig) numbers(site string) SiteNumbers {
	r.t.Helper()
	for _, s := range r.p.Stats().Sites {
		if s.Site == site {
			return s.SiteNumbers
		}
	}
	r.t.Fatalf("no site %q in the stats", site)
	return SiteNumbers{}
}

// lease takes one proxy at once, without waiting.
func (r *rig) lease(site string, exclude ...string) (*Lease, error) {
	return r.p.Lease(context.Background(), LeaseRequest{Site: site, Exclude: exclude})
}

func (r *rig) mustLease(site string, exclude ...string) *Lease {
	r.t.Helper()
	l, err := r.lease(site, exclude...)
	if err != nil {
		r.t.Fatalf("Lease(%q): %v", site, err)
	}
	return l
}

func (r *rig) report(rep Report) {
	r.t.Helper()
	if err := r.p.Report(rep); err != nil {
		r.t.Fatalf("Report(%+v): %v", rep, err)
	}
}

// view finds one proxy among the usable ones of a site.
func (r *rig) view(site, url string) (ProxyView, bool) {
	r.t.Helper()
	list, err := r.p.Best(site, 0)
	if err != nil {
		r.t.Fatalf("Best(%q): %v", site, err)
	}
	for _, pv := range list {
		if pv.URL == url {
			return pv, true
		}
	}
	return ProxyView{}, false
}

// near reports whether a moment is within slack of want after since.
func near(since, at time.Time, want, slack time.Duration) bool {
	d := at.Sub(since) - want
	return d >= -slack && d <= slack
}
