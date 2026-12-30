// Package check validates collected proxies against a real target: a proxy
// is alive when it delivers any non-5xx HTTP response within the timeout.
package check

import (
	"context"

	"net"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"go.uber.org/zap"
	xproxy "golang.org/x/net/proxy"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Result is one proxy that answered.
type Result struct {
	Proxy   collection.Proxy
	Latency time.Duration
}

// Validate probes every proxy concurrently and returns the alive ones,
// fastest first. http/https go through CONNECT (or plain HTTP forwarding),
// socks5 through x/net/proxy; socks4 is skipped. maxAlive > 0 stops the
// sweep early once that many working proxies are found.
func Validate(ctx context.Context, proxies []collection.Proxy, target string, workers int, timeout time.Duration, maxAlive ...int) []Result {
	if workers <= 0 {
		workers = 32
	}
	limit := 0
	if len(maxAlive) > 0 {
		limit = maxAlive[0]
	}
	vctx, stop := context.WithCancel(ctx)
	defer stop()
	seen := make(map[string]bool)
	unique := proxies[:0]
	for _, p := range proxies {
		key := p.URL()
		if p.IP == nil || p.Port == 0 || seen[key] || p.Scheme() == "socks4" {
			continue
		}
		seen[key] = true
		unique = append(unique, p)
	}

	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	alive := make([]Result, 0)
	done := 0
	for _, p := range unique {
		if vctx.Err() != nil { // limit reached or caller cancelled
			break
		}
		wg.Add(1)
		go func(p collection.Proxy) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			err := probe(vctx, p, target, timeout)
			mu.Lock()
			done++
			if done%200 == 0 {
				log.Info(ctx, "checking proxies", zap.Int("done", done), zap.Int("total", len(unique)), zap.Int("alive", len(alive)))
			}
			if err == nil {
				alive = append(alive, Result{Proxy: p, Latency: time.Since(start)})
				if limit > 0 && len(alive) >= limit {
					stop()
				}
			}
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	// fastest first: the importer tries them in this order
	sort.Slice(alive, func(i, j int) bool { return alive[i].Latency < alive[j].Latency })
	return alive
}

// probe does one GET through the proxy. Any answer below 500 proves the
// tunnel works — the target's own bot protection (403) is not our concern.
func probe(ctx context.Context, p collection.Proxy, target string, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	tr := &http.Transport{
		// Strict TLS on purpose: a MITM proxy that cannot present a valid
		// chain for the target is useless to the real client too.
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	switch p.Scheme() {
	case "socks5":
		d, err := xproxy.SOCKS5("tcp", p.Addr(), nil, xproxy.Direct)
		if err != nil {
			return err
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.Dial(network, addr)
		}
	default:
		u, err := url.Parse(p.URL())
		if err != nil {
			return err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	defer tr.CloseIdleConnections()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return &statusError{resp.StatusCode}
	}
	return nil
}

type statusError struct{ code int }

func (e *statusError) Error() string { return http.StatusText(e.code) }
