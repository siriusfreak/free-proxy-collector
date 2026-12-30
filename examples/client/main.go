// Command client is a small example of a caller of free-proxy-collector: it
// leases a proxy for a site, sends one request through it, and reports how it
// went. Only the standard library and golang.org/x/net/proxy (for SOCKS5).
//
//	export FPC_API_TOKEN=...
//	go run ./examples/client -api http://127.0.0.1:8080 -site shop \
//	    -url 'https://api.shop.example/v1/catalog?lang=en' -contains items
//
// The site must be registered first (examples/curl.sh), or leave -site empty
// for any live proxy.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// Lease is the answer of GET /v1/proxy (docs/API.md).
type Lease struct {
	Lease     string `json:"lease"`
	Site      string `json:"site"`
	Scheme    string `json:"scheme"` // "http" (CONNECT) or "socks5"
	Addr      string `json:"addr"`
	Dial      string `json:"dial"` // connect here: differs from Addr behind NAT64
	ExitIP    string `json:"exit_ip"`
	LatencyMS int    `json:"latency_ms"`
}

// Report is the body of POST /v1/report.
type Report struct {
	Lease     string `json:"lease"`
	Outcome   string `json:"outcome"` // ok, refused, failed
	LatencyMS int    `json:"latency_ms,omitempty"`
	Status    int    `json:"status,omitempty"`
}

// Client talks to the service.
type Client struct {
	API   string // http://127.0.0.1:8080
	Token string
	HTTP  *http.Client
}

// ErrNoProxy is a 503: nothing to hand out now; RetryAfter says when to ask again.
type ErrNoProxy struct {
	Code       string // no_proxy, pace, validating
	RetryAfter time.Duration
}

func (e *ErrNoProxy) Error() string {
	return fmt.Sprintf("no proxy now (%s), retry after %s", e.Code, e.RetryAfter)
}

// Lease takes a proxy for site, waiting up to wait for the site's pace.
// exclude names proxies already tried for this request.
func (c *Client) Lease(ctx context.Context, site string, wait time.Duration, exclude ...string) (*Lease, error) {
	q := url.Values{"site": {site}, "wait_ms": {fmt.Sprint(wait.Milliseconds())}}
	if len(exclude) > 0 {
		q.Set("exclude", strings.Join(exclude, ","))
	}
	resp, err := c.do(ctx, http.MethodGet, "/v1/proxy?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK:
		var l Lease
		if err := json.Unmarshal(body, &l); err != nil {
			return nil, err
		}
		return &l, nil
	case http.StatusServiceUnavailable:
		var e struct {
			Error        string `json:"error"`
			RetryAfterMS int    `json:"retry_after_ms"`
		}
		_ = json.Unmarshal(body, &e)
		return nil, &ErrNoProxy{Code: e.Error, RetryAfter: time.Duration(e.RetryAfterMS) * time.Millisecond}
	default:
		return nil, fmt.Errorf("lease: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
}

// Report tells the service how the request through a lease went.
func (c *Client) Report(ctx context.Context, r Report) error {
	b, _ := json.Marshal(r)
	resp, err := c.do(ctx, http.MethodPost, "/v1/report", b)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("report: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.API, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTP.Do(req)
}

// Through returns an HTTP client whose requests go through the leased proxy.
// It never follows redirects, so that a redirect to a bot page is seen.
func Through(l *Lease, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	switch l.Scheme {
	case "http":
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: l.Dial})
	case "socks5":
		d, err := proxy.SOCKS5("tcp", l.Dial, nil, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("the SOCKS5 dialer takes no context")
		}
		tr.DialContext = cd.DialContext
	default:
		return nil, fmt.Errorf("unknown scheme %q", l.Scheme)
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func main() {
	api := flag.String("api", "http://127.0.0.1:8080", "the service's API")
	site := flag.String("site", "", "a registered site; empty for any live proxy")
	target := flag.String("url", "https://api.ipify.org", "the URL to fetch through the proxy")
	contains := flag.String("contains", "", "a substring that marks the site's data in the answer")
	tries := flag.Int("tries", 3, "proxies to try")
	flag.Parse()

	c := &Client{API: *api, Token: os.Getenv("FPC_API_TOKEN"), HTTP: &http.Client{Timeout: 70 * time.Second}}
	ctx := context.Background()
	var tried []string
	for i := 0; i < *tries; i++ {
		l, err := c.Lease(ctx, *site, 5*time.Second, tried...)
		var np *ErrNoProxy
		if errors.As(err, &np) {
			fmt.Fprintln(os.Stderr, err)
			time.Sleep(np.RetryAfter)
			continue
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		tried = append(tried, l.Addr)

		outcome, status, latency, body := fetch(l, *target, *contains)
		if err := c.Report(ctx, Report{Lease: l.Lease, Outcome: outcome, Status: status, LatencyMS: latency}); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		fmt.Fprintf(os.Stderr, "%s via %s://%s (exit %s): %s, HTTP %d, %d ms\n", *target, l.Scheme, l.Addr, l.ExitIP, outcome, status, latency)
		if outcome == "ok" {
			os.Stdout.Write(body)
			return
		}
	}
	os.Exit(1)
}

// fetch sends one GET through the lease and judges the answer as the
// service's probes do: refused on 403 and 429, ok on 2xx with the data,
// failed otherwise.
func fetch(l *Lease, target, contains string) (outcome string, status, latencyMS int, body []byte) {
	hc, err := Through(l, 20*time.Second)
	if err != nil {
		return "failed", 0, 0, nil
	}
	start := time.Now()
	resp, err := hc.Get(target)
	if err != nil {
		return "failed", 0, 0, nil
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	latencyMS = int(time.Since(start).Milliseconds())
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return "refused", resp.StatusCode, latencyMS, nil
	case err != nil || resp.StatusCode/100 != 2 || !bytes.Contains(body, []byte(contains)):
		return "failed", resp.StatusCode, latencyMS, nil
	}
	return "ok", resp.StatusCode, latencyMS, body
}
