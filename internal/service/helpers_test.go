package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/proxytest"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

func TestMain(m *testing.M) {
	_ = log.Setup("error", false)
	os.Exit(m.Run())
}

const siteData = `{"cities":[{"iata":"BER"}]}`

// env is the whole service inside the test process: proxies, sites and the
// liveness page of a proxytest internet, the real wire, the pool, the API
// over httptest and the gateway on a loopback port.
type env struct {
	t      *testing.T
	net    *proxytest.Net
	wire   *wire.Wire
	pool   *pool.Pool
	api    *httptest.Server
	gw     *Gateway
	gwAddr string
	token  string

	proxies []*proxytest.Proxy

	mu      sync.Mutex
	refused map[string]bool // proxy URLs the site answers 403
}

type envOptions struct {
	token string
	nat64 netip.Prefix
}

// newEnv starts three proxies: an HTTP one and a SOCKS5 one that the site
// accepts, and an HTTP one that the site refuses.
func newEnv(t *testing.T, opt envOptions) *env {
	t.Helper()
	e := &env{t: t, net: proxytest.New(t), token: opt.token, refused: map[string]bool{}}
	e.net.Site(t, "ip.example", e.net.IPEcho())
	mux := http.NewServeMux()
	mux.HandleFunc("/data", func(w http.ResponseWriter, r *http.Request) {
		p := e.net.Via(r)
		e.mu.Lock()
		refused := p != nil && e.refused[p.URL]
		e.mu.Unlock()
		if refused {
			http.Error(w, "blocked", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, siteData)
	})
	e.net.Site(t, "site.example", mux)
	e.net.PlainSite(t, "plain.example", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "plain hello")
	}))

	e.proxies = []*proxytest.Proxy{
		e.net.HTTPProxy(t, "45.83.0.1:8080", "45.83.0.1"),
		e.net.SOCKS5(t, "45.83.0.2:1080", "45.83.0.2"),
		e.net.HTTPProxy(t, "45.83.0.3:8080", "45.83.0.3"),
	}
	e.refused[e.proxies[2].URL] = true
	if opt.nat64.IsValid() {
		e.net.SetNAT64(opt.nat64)
	}

	w, err := wire.New(wire.Config{RootCAs: e.net.Roots(), Dial: e.net.Dial, NAT64: opt.nat64})
	if err != nil {
		t.Fatal(err)
	}
	e.wire = w
	p, err := pool.New(pool.Config{
		Sender:      w,
		DialAddr:    w.DialAddr,
		LivenessURL: "https://ip.example/",
		Tick:        20 * time.Millisecond,
		TopUpGap:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.pool = p
	var list []pool.Candidate
	for _, px := range e.proxies {
		list = append(list, pool.Candidate{Scheme: wire.Scheme(px.Scheme), Addr: netip.MustParseAddrPort(px.Public)})
	}
	p.Offer(list)
	p.SourcesRead(nil, true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.gw = NewGateway(p, w, netguard.New(nil), ln.Addr().String())
	e.gwAddr = ln.Addr().String()
	go func() { _ = e.gw.Serve(ln) }()

	stopping, stop := context.WithCancel(context.Background())
	e.api = httptest.NewServer(NewAPI(p, opt.token, e.gw.Stats, stopping).Handler())
	t.Cleanup(func() {
		stop()
		e.api.Close()
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		e.gw.Shutdown(sctx)
		scancel()
		cancel()
		<-done
	})
	e.waitFor("the pool to be ready", func() bool {
		ready, alive := p.Health()
		return ready && alive == 3
	})
	return e
}

// waitFor polls cond for up to ten seconds.
func (e *env) waitFor(what string, cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// call sends one request to the API with the env's token and returns the
// status, the headers and the body.
func (e *env) call(method, path string, body any) (int, http.Header, []byte) {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.api.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

// decode reads a JSON answer into v.
func (e *env) decode(raw []byte, v any) {
	e.t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		e.t.Fatalf("%s: %v", raw, err)
	}
}

// shop is the site most tests register: the probe asks /data and wants the
// cities, 403 and 429 are refusals.
func shop(edit func(map[string]any)) map[string]any {
	s := map[string]any{
		"probe":  map[string]any{"url": "https://site.example/data", "headers": map[string]string{"Accept": "application/json"}},
		"accept": map[string]any{"statuses": []int{200}, "contains": []string{"cities"}},
		"refuse": map[string]any{"statuses": []int{403, 429}},
	}
	if edit != nil {
		edit(s)
	}
	return s
}

// register puts the site and waits for its first pass to end.
func (e *env) register(name string, body map[string]any) {
	e.t.Helper()
	status, _, raw := e.call(http.MethodPut, "/v1/sites/"+name, body)
	if status != http.StatusCreated && status != http.StatusOK {
		e.t.Fatalf("PUT %s: %d %s", name, status, raw)
	}
	e.waitFor("the first pass of "+name, func() bool {
		v, ok := e.pool.Site(name)
		return ok && v.Numbers.LastValidation != nil && !v.Numbers.Validating
	})
}

// client is an HTTP client that goes through the gateway as user, and
// records the lease of every CONNECT.
func (e *env) client(user string) (*http.Client, *[]string) {
	leases := &[]string{}
	var mu sync.Mutex
	proxyURL := "http://" + e.gwAddr
	if user != "" {
		proxyURL = "http://" + user + ":x@" + e.gwAddr
	}
	tr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(proxyURL) },
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			mu.Lock()
			*leases = append(*leases, resp.Header.Get("X-Fpc-Lease"))
			mu.Unlock()
			return nil
		},
		DisableKeepAlives: true,
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: e.net.Roots()}
	e.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, leases
}
