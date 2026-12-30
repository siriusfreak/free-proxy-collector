// Package wiretest is a scripted stand-in for the wire: proxies and sites that
// live in memory and answer as a test tells them to. It opens no sockets and
// waits with time.Sleep only, so it runs inside a testing/synctest bubble,
// where a test can let hours of the pool's schedule pass in an instant.
package wiretest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// Answer is what a site says to one request.
type Answer struct {
	Status int         // 0 = 200
	Header http.Header //
	Body   string
	// Err makes the request fail without an answer: a tunnel that never
	// opened, a time-out.
	Err error
	// BodyErr breaks the body off after Body was read.
	BodyErr error
}

// Site answers a request that arrived through via.
type Site func(via *Proxy, r wire.Request) Answer

// World is the scripted internet.
type World struct {
	mu      sync.Mutex
	proxies map[string]*Proxy
	sites   map[string]Site
	latency time.Duration
	calls   []Call
}

// Call is one request the world saw.
type Call struct {
	Via  string // the proxy's URL
	Host string // the host of the request's URL
	At   time.Time
}

// Proxy is one scripted proxy.
type Proxy struct {
	URL string

	w       *World
	exit    string
	dead    bool
	latency time.Duration
	answers map[string]Answer // by host; wins over the world's site
}

// New returns a world without proxies or sites. Every request takes latency.
func New(latency time.Duration) *World {
	return &World{proxies: map[string]*Proxy{}, sites: map[string]Site{}, latency: latency}
}

// Add registers a live proxy under its URL ("http://45.83.0.7:8080") that
// sites see as exit.
func (w *World) Add(proxyURL, exit string) *Proxy {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := &Proxy{URL: proxyURL, w: w, exit: exit, latency: -1, answers: map[string]Answer{}}
	w.proxies[proxyURL] = p
	return p
}

// Site registers what host answers.
func (w *World) Site(host string, s Site) {
	w.mu.Lock()
	w.sites[host] = s
	w.mu.Unlock()
}

// IPEcho registers host as a page that answers with the exit address of the
// proxy the request came through: the liveness page.
func (w *World) IPEcho(host string) {
	w.Site(host, func(via *Proxy, _ wire.Request) Answer { return Answer{Body: via.Exit() + "\n"} })
}

// SetLatency changes how long every request takes from now on.
func (w *World) SetLatency(d time.Duration) {
	w.mu.Lock()
	w.latency = d
	w.mu.Unlock()
}

// Calls counts the requests seen so far; "" matches any proxy or any host.
func (w *World) Calls(via, host string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, c := range w.calls {
		if (via == "" || c.Via == via) && (host == "" || c.Host == host) {
			n++
		}
	}
	return n
}

// CallTimes lists when the requests through via to host were made.
func (w *World) CallTimes(via, host string) []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []time.Time
	for _, c := range w.calls {
		if c.Via == via && c.Host == host {
			out = append(out, c.At)
		}
	}
	return out
}

// Exit is the address sites see behind the proxy.
func (p *Proxy) Exit() string {
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	return p.exit
}

// SetExit moves the proxy to another exit address.
func (p *Proxy) SetExit(exit string) {
	p.w.mu.Lock()
	p.exit = exit
	p.w.mu.Unlock()
}

// SetDead makes the proxy carry nothing: every request through it fails.
func (p *Proxy) SetDead(dead bool) {
	p.w.mu.Lock()
	p.dead = dead
	p.w.mu.Unlock()
}

// SetLatency makes requests through this proxy take d instead of the world's
// latency.
func (p *Proxy) SetLatency(d time.Duration) {
	p.w.mu.Lock()
	p.latency = d
	p.w.mu.Unlock()
}

// Answer scripts what host says to requests through this proxy, whatever the
// world's site of that name says to others.
func (p *Proxy) Answer(host string, a Answer) {
	p.w.mu.Lock()
	p.answers[host] = a
	p.w.mu.Unlock()
}

// ErrDead is how a request through a dead or unknown proxy fails.
var ErrDead = errors.New("wiretest: the proxy does not answer")

// Do implements the pool's Sender.
func (w *World) Do(ctx context.Context, via wire.Proxy, r wire.Request, handle func(*http.Response) error) error {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" {
		return wire.ErrNotHTTPS
	}
	host := u.Hostname()

	w.mu.Lock()
	p := w.proxies[via.URL()]
	w.calls = append(w.calls, Call{Via: via.URL(), Host: host, At: time.Now()})
	latency := w.latency
	dead := p == nil || p.dead
	var scripted *Answer
	var site Site
	if p != nil {
		if p.latency >= 0 {
			latency = p.latency
		}
		if a, ok := p.answers[host]; ok {
			scripted = &a
		}
		site = w.sites[host]
	}
	w.mu.Unlock()

	if r.Timeout > 0 && latency > r.Timeout {
		latency, dead = r.Timeout, true
	}
	if latency > 0 {
		select {
		case <-time.After(latency):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if dead {
		return ErrDead
	}
	var a Answer
	switch {
	case scripted != nil:
		a = *scripted
	case site != nil:
		a = site(p, r)
	default:
		return errors.New("wiretest: " + host + " does not resolve")
	}
	if a.Err != nil {
		return a.Err
	}
	status := a.Status
	if status == 0 {
		status = http.StatusOK
	}
	header := a.Header
	if header == nil {
		header = http.Header{}
	}
	var body io.Reader = strings.NewReader(a.Body)
	if a.BodyErr != nil {
		body = io.MultiReader(body, errReader{a.BodyErr})
	}
	return handle(&http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     header,
		Body:       io.NopCloser(body),
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
