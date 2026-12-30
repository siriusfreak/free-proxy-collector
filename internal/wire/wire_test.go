package wire_test

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/proxytest"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// world is a test internet with one site and a wire that can only reach it
// through the internet's proxies.
type world struct {
	net  *proxytest.Net
	site *proxytest.Site
	wire *wire.Wire
}

func newWorld(t *testing.T, cfg wire.Config) *world {
	t.Helper()
	n := proxytest.New(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		via := "direct"
		if p := n.Via(r); p != nil {
			via = p.URL
		}
		fmt.Fprintf(w, "hello via %s proto %s ua %q ae %q", via, r.Proto, r.UserAgent(), r.Header.Get("Accept-Encoding"))
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.Header.Get("X-Probe"), body)
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://site.example/help/bots.html", http.StatusFound)
	})
	mux.HandleFunc("/gzip", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			http.Error(w, "no gzip asked", http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, strings.Repeat("cities ", 1000))
		_ = zw.Close()
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	})
	site := n.Site(t, "site.example", mux)

	cfg.RootCAs = n.Roots()
	cfg.Dial = n.Dial
	w, err := wire.New(cfg)
	if err != nil {
		t.Fatalf("wire.New: %v", err)
	}
	return &world{net: n, site: site, wire: w}
}

func via(p *proxytest.Proxy) wire.Proxy {
	return wire.Proxy{Scheme: wire.Scheme(p.Scheme), Addr: netip.MustParseAddrPort(p.Public)}
}

// get performs one GET and returns the status and the body.
func (w *world) get(t *testing.T, p wire.Proxy, r wire.Request) (int, http.Header, string, error) {
	t.Helper()
	var status int
	var header http.Header
	var body string
	err := w.wire.Do(context.Background(), p, r, func(resp *http.Response) error {
		status, header = resp.StatusCode, resp.Header
		raw, err := io.ReadAll(resp.Body)
		body = string(raw)
		return err
	})
	return status, header, body, err
}

func TestDoThroughHTTPAndSOCKS5(t *testing.T) {
	w := newWorld(t, wire.Config{})
	for _, p := range []*proxytest.Proxy{
		w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7"),
		w.net.SOCKS5(t, "45.83.0.8:1080", "45.83.0.8"),
	} {
		status, _, body, err := w.get(t, via(p), wire.Request{URL: w.site.URL + "/hello"})
		if err != nil {
			t.Fatalf("%s: %v", p.URL, err)
		}
		if status != 200 || !strings.Contains(body, "hello via "+p.URL) {
			t.Errorf("%s: status %d body %q", p.URL, status, body)
		}
		// HTTP/2 with the site, as a browser would speak.
		if !strings.Contains(body, "proto HTTP/2.0") {
			t.Errorf("%s: want HTTP/2 inside the tunnel, got %q", p.URL, body)
		}
		// A browser's User-Agent by default, and gzip negotiated by the transport itself.
		if !strings.Contains(body, "Chrome/") || !strings.Contains(body, `ae "gzip"`) {
			t.Errorf("%s: headers as the site saw them: %q", p.URL, body)
		}
		// The site's name went to the proxy as a name: the proxy resolves it.
		if got := p.Targets(); len(got) != 1 || got[0] != "site.example:443" {
			t.Errorf("%s: the proxy was asked for %v, want the name site.example:443", p.URL, got)
		}
	}
	if got := w.net.Dialled(); len(got) != 2 || got[0] != "45.83.0.7:8080" || got[1] != "45.83.0.8:1080" {
		t.Errorf("dialled %v", got)
	}
}

func TestDoSendsMethodHeadersAndBody(t *testing.T) {
	w := newWorld(t, wire.Config{UserAgent: "probe/1"})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	h := http.Header{}
	h.Set("X-Probe", "yes")
	h.Set("Accept-Encoding", "br, zstd") // must not reach the site: nobody here decodes it
	status, _, body, err := w.get(t, via(p), wire.Request{
		Method: http.MethodPost, URL: w.site.URL + "/echo", Header: h, Body: []byte(`{"a":1}`),
	})
	if err != nil || status != 200 || body != `POST yes {"a":1}` {
		t.Fatalf("status %d body %q err %v", status, body, err)
	}
	_, _, body, err = w.get(t, via(p), wire.Request{URL: w.site.URL + "/hello", Header: h})
	if err != nil || !strings.Contains(body, `ua "probe/1"`) || !strings.Contains(body, `ae "gzip"`) {
		t.Fatalf("body %q err %v", body, err)
	}
	// The caller's header map is not changed by the wire.
	if h.Get("Accept-Encoding") != "br, zstd" || h.Get("User-Agent") != "" {
		t.Errorf("the wire changed the caller's headers: %v", h)
	}
}

func TestDoDecodesGzip(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.SOCKS5(t, "45.83.0.8:1080", "45.83.0.8")
	status, _, body, err := w.get(t, via(p), wire.Request{URL: w.site.URL + "/gzip"})
	if err != nil || status != 200 || !strings.HasPrefix(body, "cities cities") {
		t.Fatalf("status %d body %.40q err %v", status, body, err)
	}
}

func TestDoDoesNotFollowRedirects(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	status, header, _, err := w.get(t, via(p), wire.Request{URL: w.site.URL + "/moved"})
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusFound || header.Get("Location") != "https://site.example/help/bots.html" {
		t.Errorf("status %d Location %q: the redirect must come back as it is", status, header.Get("Location"))
	}
	if p.Tunnels() != 1 {
		t.Errorf("%d tunnels: the redirect was followed", p.Tunnels())
	}
}

func TestDoRefusesPlainHTTP(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	for _, u := range []string{"http://site.example/hello", "ftp://site.example/", "site.example/hello", "https:///nohost", "://"} {
		_, _, _, err := w.get(t, via(p), wire.Request{URL: u})
		if err == nil {
			t.Errorf("%q must be refused", u)
		}
	}
	if len(w.net.Dialled()) != 0 {
		t.Errorf("a refused URL must not open a connection: %v", w.net.Dialled())
	}
	_, _, _, err := w.get(t, via(p), wire.Request{URL: "http://site.example/hello"})
	if !errors.Is(err, wire.ErrNotHTTPS) {
		t.Errorf("err = %v, want ErrNotHTTPS", err)
	}
}

func TestStrictTLS(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	// A site whose certificate no trusted authority signed: what a proxy
	// that intercepts TLS presents.
	w.net.UntrustedSite(t, "mitm.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "you should never read this")
	}))
	called := false
	err := w.wire.Do(context.Background(), via(p), wire.Request{URL: "https://mitm.example/"}, func(*http.Response) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("a certificate from an unknown authority must fail the request (err %v, handler called %v)", err, called)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("err = %v, want a certificate error", err)
	}
}

func TestGuardRefusesNonPublicProxies(t *testing.T) {
	w := newWorld(t, wire.Config{})
	for _, addr := range []string{
		"127.0.0.1:8080", "10.0.0.5:3128", "192.168.0.40:8080", "172.16.3.3:1080", "100.64.0.9:80",
		"169.254.169.254:80", "224.0.0.1:80", "203.0.113.7:8080", "[::1]:8080", "[2001:db8::1]:8080", "8.8.8.8:0",
	} {
		for _, scheme := range []wire.Scheme{wire.HTTP, wire.SOCKS5} {
			p := wire.Proxy{Scheme: scheme, Addr: netip.MustParseAddrPort(addr)}
			_, _, _, err := w.get(t, p, wire.Request{URL: w.site.URL + "/hello"})
			if !errors.Is(err, wire.ErrNotPublic) {
				t.Errorf("%s: err = %v, want ErrNotPublic", p.URL(), err)
			}
			if _, err := w.wire.Tunnel(context.Background(), p, "site.example:443"); !errors.Is(err, wire.ErrNotPublic) {
				t.Errorf("Tunnel through %s: err = %v, want ErrNotPublic", p.URL(), err)
			}
		}
	}
	if got := w.net.Dialled(); len(got) != 0 {
		t.Errorf("non-public addresses were dialled: %v", got)
	}
}

func TestUnknownScheme(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := wire.Proxy{Scheme: "socks4", Addr: netip.MustParseAddrPort("45.83.0.9:1080")}
	if _, err := w.wire.Tunnel(context.Background(), p, "site.example:443"); err == nil {
		t.Error("socks4 must be refused")
	}
	if wire.Scheme("socks4").Valid() || !wire.HTTP.Valid() || !wire.SOCKS5.Valid() {
		t.Error("Valid() is wrong")
	}
}

func TestNAT64(t *testing.T) {
	prefix := netip.MustParsePrefix("64:ff9b::/96")
	w := newWorld(t, wire.Config{NAT64: prefix})
	w.net.SetNAT64(prefix) // from now on an IPv4 literal has no route
	hp := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	sp := w.net.SOCKS5(t, "45.83.0.8:1080", "45.83.0.8")
	for _, p := range []*proxytest.Proxy{hp, sp} {
		status, _, body, err := w.get(t, via(p), wire.Request{URL: w.site.URL + "/hello"})
		if err != nil || status != 200 || !strings.Contains(body, p.URL) {
			t.Fatalf("%s: status %d body %q err %v", p.URL, status, body, err)
		}
	}
	want := []string{"[64:ff9b::2d53:7]:8080", "[64:ff9b::2d53:8]:1080"}
	got := w.net.Dialled()
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("dialled %v, want %v", got, want)
	}
	if got := w.wire.DialAddr(netip.MustParseAddrPort("45.83.0.7:8080")); got != want[0] {
		t.Errorf("DialAddr = %s, want %s", got, want[0])
	}
	// The guard looks at the IPv4 address, before the mapping.
	private := wire.Proxy{Scheme: wire.HTTP, Addr: netip.MustParseAddrPort("192.168.1.1:8080")}
	if _, _, _, err := w.get(t, private, wire.Request{URL: w.site.URL + "/hello"}); !errors.Is(err, wire.ErrNotPublic) {
		t.Errorf("err = %v, want ErrNotPublic", err)
	}

	if _, err := wire.New(wire.Config{NAT64: netip.MustParsePrefix("64:ff9b::/64")}); err == nil {
		t.Error("a /64 must be refused at start")
	}
	plain, _ := wire.New(wire.Config{})
	if got := plain.DialAddr(netip.MustParseAddrPort("45.83.0.7:8080")); got != "45.83.0.7:8080" {
		t.Errorf("DialAddr without a prefix = %s", got)
	}
}

func TestBrokenProxies(t *testing.T) {
	w := newWorld(t, wire.Config{Timeout: 2 * time.Second, DialTimeout: 500 * time.Millisecond})

	down := w.net.HTTPProxy(t, "45.83.0.10:8080", "45.83.0.10")
	down.SetDown(true)
	downSocks := w.net.SOCKS5(t, "45.83.0.11:1080", "45.83.0.11")
	downSocks.SetDown(true)
	junk := w.net.HTTPProxy(t, "45.83.0.12:8080", "45.83.0.12")
	junk.SetJunk(true)
	silent := w.net.HTTPProxy(t, "45.83.0.13:8080", "45.83.0.13")
	silent.SetSilent(true)
	silentSocks := w.net.SOCKS5(t, "45.83.0.14:1080", "45.83.0.14")
	silentSocks.SetSilent(true)
	hangup := w.net.Hangup(t, "http", "45.83.0.15:8080")
	hangupSocks := w.net.Hangup(t, "socks5", "45.83.0.16:1080")
	w.net.Blackhole("45.83.0.17:8080")
	blackhole := wire.Proxy{Scheme: wire.HTTP, Addr: netip.MustParseAddrPort("45.83.0.17:8080")}
	nobody := wire.Proxy{Scheme: wire.SOCKS5, Addr: netip.MustParseAddrPort("45.83.0.18:1080")}

	cases := map[string]wire.Proxy{
		"an HTTP proxy that answers 502":              via(down),
		"a SOCKS5 server that answers unreachable":    via(downSocks),
		"an HTTP proxy that sends a page of its own":  via(junk),
		"an HTTP proxy that accepts and says nothing": via(silent),
		"a SOCKS5 server that accepts and is silent":  via(silentSocks),
		"a listener that hangs up (http)":             via(hangup),
		"a listener that hangs up (socks5)":           via(hangupSocks),
		"an address that swallows the SYN":            blackhole,
		"an address where nothing listens":            nobody,
	}
	for name, p := range cases {
		start := time.Now()
		called := false
		err := w.wire.Do(context.Background(), p, wire.Request{URL: w.site.URL + "/hello"}, func(*http.Response) error {
			called = true
			return nil
		})
		if err == nil || called {
			t.Errorf("%s: want an error and no answer, got err %v, handler called %v", name, err, called)
		}
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("%s: took %s, over the request's 2 s", name, took)
		}
	}
}

func TestDoTimeoutCoversTheBody(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	start := time.Now()
	err := w.wire.Do(context.Background(), p2(p), wire.Request{URL: w.site.URL + "/slow", Timeout: 300 * time.Millisecond},
		func(resp *http.Response) error {
			_, err := io.ReadAll(resp.Body)
			return err
		})
	if err == nil {
		t.Fatal("a body that never ends must fail when the time runs out")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %s, want about 300 ms", took)
	}
}

func p2(p *proxytest.Proxy) wire.Proxy { return via(p) }

func TestDoHonoursCancellation(t *testing.T) {
	w := newWorld(t, wire.Config{})
	silent := w.net.SOCKS5(t, "45.83.0.14:1080", "45.83.0.14")
	silent.SetSilent(true)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	err := w.wire.Do(ctx, via(silent), wire.Request{URL: w.site.URL + "/hello"}, func(*http.Response) error { return nil })
	if err == nil {
		t.Fatal("want an error after the cancellation")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %s after a cancellation at 100 ms", took)
	}
}

func TestHandlerErrorComesBack(t *testing.T) {
	w := newWorld(t, wire.Config{})
	p := w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7")
	sentinel := errors.New("not the site's data")
	err := w.wire.Do(context.Background(), via(p), wire.Request{URL: w.site.URL + "/hello"}, func(*http.Response) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Errorf("err = %v, want the handler's own error", err)
	}
}

func TestTunnel(t *testing.T) {
	w := newWorld(t, wire.Config{})
	w.net.PlainSite(t, "plain.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := w.net.Via(r)
		if p == nil {
			http.Error(rw, "direct", http.StatusForbidden)
			return
		}
		fmt.Fprintf(rw, "plain via %s", p.URL)
	}))
	for _, p := range []*proxytest.Proxy{
		w.net.HTTPProxy(t, "45.83.0.7:8080", "45.83.0.7"),
		w.net.SOCKS5(t, "45.83.0.8:1080", "45.83.0.8"),
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := w.wire.Tunnel(ctx, via(p), "plain.example:80")
		cancel() // the context bounds the opening only: the tunnel must outlive it
		if err != nil {
			t.Fatalf("%s: %v", p.URL, err)
		}
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: reading through the tunnel: %v", p.URL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		if resp.StatusCode != 200 || string(body) != "plain via "+p.URL {
			t.Errorf("%s: status %d body %q", p.URL, resp.StatusCode, body)
		}
	}
	// A name the far side cannot resolve: the proxy says so, the wire fails.
	p := w.net.HTTPProxy(t, "45.83.0.9:8080", "45.83.0.9")
	if _, err := w.wire.Tunnel(context.Background(), via(p), "nowhere.example:443"); err == nil {
		t.Error("a tunnel to a name that does not resolve must fail")
	}
}

func TestProxyURL(t *testing.T) {
	p := wire.Proxy{Scheme: wire.SOCKS5, Addr: netip.MustParseAddrPort("45.83.0.8:1080")}
	if p.URL() != "socks5://45.83.0.8:1080" {
		t.Errorf("URL() = %s", p.URL())
	}
}
