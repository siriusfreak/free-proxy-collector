// Package textlists collects proxies from plain-text ip:port lists served
// over HTTP (the GitHub-maintained proxy lists). No browser, no captcha.
package textlists

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
)

// Source is one URL of "ip:port" lines (comments with # allowed).
type Source struct {
	Name string
	URL  string
	Type collection.ProxyType
	// Interval is how often the service reads the list, matched to how often
	// its author rebuilds it; zero is the service's FPC_LISTS_INTERVAL.
	Interval time.Duration
}

func (s Source) GetName() string { return s.Name }

func (s Source) Collect(ctx context.Context) ([]collection.Proxy, error) {
	return s.CollectLimited(ctx, Limits{})
}

// Fetcher is the HTTP client lists are read with. It connects only where
// netguard allows: a list's host, and every host one of its redirects names,
// is resolved here and dialled only at a public IPv4 address (mapped through
// NAT64), never at a host of the operator's own network.
type Fetcher struct {
	client *http.Client
}

// NewFetcher returns a Fetcher with the rule of guard (nil: the built-in
// one) and the NAT64 prefix of an IPv6-only network (zero: none).
func NewFetcher(guard *netguard.Policy, nat64 netip.Prefix) *Fetcher {
	return NewFetcherWith(&netguard.Dialer{Policy: guard, NAT64: nat64, Timeout: 15 * time.Second})
}

// NewFetcherWith is a Fetcher that connects through d; the tests of other
// packages give it a resolver and a rule of their own.
func NewFetcherWith(d *netguard.Dialer) *Fetcher {
	t := &http.Transport{
		// No proxy from the environment: it would be dialled in place of
		// the list's host, and the rule would hold for it instead.
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &Fetcher{client: &http.Client{Transport: t, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return checkRedirect(d.Policy, req, via)
	}}}
}

// defaultFetcher reads the lists of Collect and CollectLimited.
var defaultFetcher = NewFetcher(nil, netip.Prefix{})

// Limits bound one reading of a list. Zero is no bound.
type Limits struct {
	MaxBytes int64 // of the body
	MaxLines int   // lines read, comments and blanks included
}

// ErrTooLarge is returned, together with what was read up to the bound, when
// a list is over its Limits.
var ErrTooLarge = errors.New("textlists: the list is over its limit")

// CollectLimited is Collect with bounds: a list is a stranger's file, and one
// that suddenly names millions of addresses must not take the memory of a
// long-running service. Over a bound it returns what it read so far and an
// error wrapping ErrTooLarge.
func (s Source) CollectLimited(ctx context.Context, lim Limits) ([]collection.Proxy, error) {
	return s.CollectWith(ctx, defaultFetcher, lim)
}

// CollectWith is CollectLimited with a Fetcher of the caller's (nil: the
// default one).
func (s Source) CollectWith(ctx context.Context, f *Fetcher, lim Limits) ([]collection.Proxy, error) {
	if f == nil {
		f = defaultFetcher
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "free-proxy-collector/1.0")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", s.URL, resp.StatusCode)
	}

	var body io.Reader = resp.Body
	if lim.MaxBytes > 0 {
		body = io.LimitReader(resp.Body, lim.MaxBytes)
	}
	counted := &countingReader{r: body}
	out := make([]collection.Proxy, 0, 1024)
	sc := bufio.NewScanner(counted)
	lines := 0
	lastAdded := false // whether the last line read named a proxy
	for sc.Scan() {
		lines++
		if lim.MaxLines > 0 && lines > lim.MaxLines {
			return out, fmt.Errorf("%w: over %d lines", ErrTooLarge, lim.MaxLines)
		}
		lastAdded = false
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// tolerate "ip:port" with protocol prefixes and trailing columns
		line = strings.TrimPrefix(strings.TrimPrefix(line, "http://"), "https://")
		line = strings.TrimPrefix(line, "socks5://")
		if i := strings.IndexAny(line, " \t,"); i >= 0 {
			line = line[:i]
		}
		host, portStr, err := net.SplitHostPort(line)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		port, err := strconv.Atoi(portStr)
		if ip == nil || err != nil || port <= 0 || port > 65535 {
			continue
		}
		out = append(out, collection.Proxy{IP: ip, Port: port, Type: s.Type})
		lastAdded = true
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	if lim.MaxBytes > 0 && counted.n >= lim.MaxBytes {
		var one [1]byte
		if n, _ := io.ReadFull(resp.Body, one[:]); n > 0 {
			// The bound cut the body, perhaps in the middle of the last
			// line: "1.2.3.4:8080" cut to "1.2.3.4:80" is another proxy.
			if lastAdded {
				out = out[:len(out)-1]
			}
			return out, fmt.Errorf("%w: over %d bytes", ErrTooLarge, lim.MaxBytes)
		}
	}
	return out, nil
}

// checkRedirect follows a redirect only to https, and only from https to
// https: a list served over TLS must not be swapped for whatever answers in
// plain text on the way. The host it names must be one netguard allows (the
// dialer checks the addresses again): a list's server must not send the
// service to a host of the operator's network.
func checkRedirect(guard *netguard.Policy, req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("textlists: too many redirects")
	}
	if req.URL.Scheme != "https" && via[0].URL.Scheme == "https" {
		return fmt.Errorf("textlists: %s redirects to %s, not https", via[0].URL.Redacted(), req.URL.Redacted())
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return fmt.Errorf("textlists: %s redirects to a %s URL", via[0].URL.Redacted(), req.URL.Scheme)
	}
	if err := guard.TargetAllowed(req.URL.Hostname()); err != nil {
		return fmt.Errorf("textlists: %s redirects to a host that is refused: %w", via[0].URL.Redacted(), err)
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// WellKnown is the default set of lists: each one is maintained, read over
// HTTPS without a key, and added live proxies the others did not have when
// it was measured (docs/SOURCES.md has the measurement, the terms and the
// lists that were left out). Every one of them is a plain "ip:port" file;
// the "https" lists name HTTP proxies that tunnel with CONNECT, which is
// what the service uses an HTTP proxy for, so they are HTTP lists here.
var WellKnown = []Source{
	// TheSpeedX/PROXY-List, no licence stated; rebuilt a few times a day.
	{Name: "github-thespeedx-http", URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", Type: collection.ProxyTypeHTTP},
	{Name: "github-thespeedx-socks5", URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", Type: collection.ProxyTypeSOCKS5},
	// monosans/proxy-list, MIT; rebuilt hourly.
	{Name: "github-monosans-http", URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", Type: collection.ProxyTypeHTTP},
	{Name: "github-monosans-socks5", URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", Type: collection.ProxyTypeSOCKS5},
	// proxifly/free-proxy-list, GPL-3.0 (the code; the lists are its output);
	// rebuilt a few times a day. Lines carry a scheme: "http://1.2.3.4:80".
	{Name: "github-proxifly-http", URL: "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", Type: collection.ProxyTypeHTTP},
	{Name: "github-proxifly-socks5", URL: "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", Type: collection.ProxyTypeSOCKS5},
	// vmheaven/VMHeaven.io-Free-Proxy-List, no licence stated ("free proxy
	// lists"); rebuilt every 15 minutes from the checks of several servers.
	{Name: "github-vmheaven-https", URL: "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/https.txt", Type: collection.ProxyTypeHTTP, Interval: 15 * time.Minute},
	{Name: "github-vmheaven-http", URL: "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/http.txt", Type: collection.ProxyTypeHTTP, Interval: 15 * time.Minute},
	// officialputuid/KangProxy, no licence stated ("free proxy lists, ready
	// to use"); rebuilt every two to three hours, with pauses of days. Some
	// lines end in CRLF, and two lines run together once in a while.
	{Name: "github-kangproxy-https", URL: "https://raw.githubusercontent.com/officialputuid/KangProxy/main/https/https.txt", Type: collection.ProxyTypeHTTP, Interval: time.Hour},
	{Name: "github-kangproxy-http", URL: "https://raw.githubusercontent.com/officialputuid/KangProxy/main/http/http.txt", Type: collection.ProxyTypeHTTP, Interval: time.Hour},
	// openproxylist.xyz, no licence; its FAQ: "no rate-limits ... as long as
	// you don't harm our webserver". Rebuilt every 10 minutes, read every
	// FPC_LISTS_INTERVAL. Not on GitHub: the set does not hang on one host.
	{Name: "openproxylist-http", URL: "https://api.openproxylist.xyz/http.txt", Type: collection.ProxyTypeHTTP},
}

// ByName returns the source with that name, if it is a known text list.
func ByName(name string) (Source, bool) {
	for _, s := range WellKnown {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}
