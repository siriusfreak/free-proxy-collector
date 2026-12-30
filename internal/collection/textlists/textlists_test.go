package textlists

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
)

// Every built-in list is read from a few lines of the real file, saved in
// testdata/<name>.txt, with its quirks: a scheme in front (proxifly), CRLF
// and two lines run together (KangProxy).
func TestWellKnownSamples(t *testing.T) {
	want := map[string]struct {
		n     int
		first string
	}{
		"github-thespeedx-http":   {8, "78.131.59.191:8080"},
		"github-thespeedx-socks5": {8, "78.131.59.191:8080"},
		"github-monosans-http":    {8, "204.168.225.55:8888"},
		"github-monosans-socks5":  {8, "91.123.24.163:2080"},
		"github-proxifly-http":    {8, "192.203.0.166:999"},
		"github-proxifly-socks5":  {8, "208.102.51.6:58208"},
		"github-vmheaven-https":   {8, "1.0.171.213:8080"},
		"github-vmheaven-http":    {8, "1.0.171.213:8080"},
		// Line 7 of 9 is "38.211.24.58:80803.106.248.225:28193": skipped.
		"github-kangproxy-https": {8, "188.165.199.207:80"},
		// Line 6 of 7 is "41.220.135.11:808049.150.19.241:8080": skipped.
		"github-kangproxy-http": {6, "91.193.240.157:9877"},
		"openproxylist-http":    {8, "1.0.171.213:8080"},
	}
	if len(want) != len(WellKnown) {
		t.Errorf("%d samples for %d built-in lists: every list needs its sample", len(want), len(WellKnown))
	}
	for _, src := range WellKnown {
		t.Run(src.Name, func(t *testing.T) {
			w, ok := want[src.Name]
			if !ok {
				t.Fatalf("no sample for %s", src.Name)
			}
			body, err := os.ReadFile("testdata/" + src.Name + ".txt")
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
			defer srv.Close()
			s := src
			s.URL = viaName(t, srv.URL)
			got, err := s.CollectWith(context.Background(), testFetcher(nil, nil), Limits{MaxBytes: 16 << 20, MaxLines: 1_000_000})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != w.n {
				t.Fatalf("%d proxies, want %d: %+v", len(got), w.n, got)
			}
			if a := net.JoinHostPort(got[0].IP.String(), strconv.Itoa(got[0].Port)); a != w.first {
				t.Errorf("first %s, want %s", a, w.first)
			}
			for _, p := range got {
				if p.Type != src.Type || p.IP.To4() == nil || p.Port <= 0 || p.Port > 65535 {
					t.Errorf("%+v: want an IPv4 %v proxy", p, src.Type)
				}
			}
		})
	}
}

// The built-in set: HTTPS only, every name and URL once, SOCKS4 nowhere (the
// service does not use it), and intervals between a few minutes and a day.
func TestWellKnownSet(t *testing.T) {
	names, urls := map[string]bool{}, map[string]bool{}
	for _, s := range WellKnown {
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			t.Errorf("%s: %q is not an https URL", s.Name, s.URL)
		}
		if names[s.Name] || urls[s.URL] {
			t.Errorf("%s: named twice", s.Name)
		}
		names[s.Name], urls[s.URL] = true, true
		if s.Type != collection.ProxyTypeHTTP && s.Type != collection.ProxyTypeSOCKS5 {
			t.Errorf("%s: type %v", s.Name, s.Type)
		}
		if s.Interval != 0 && (s.Interval < 5*time.Minute || s.Interval > 24*time.Hour) {
			t.Errorf("%s: interval %s", s.Name, s.Interval)
		}
		if got, ok := ByName(s.Name); !ok || got != s {
			t.Errorf("ByName(%s) = %+v, %v", s.Name, got, ok)
		}
	}
}

// testFetcher is a Fetcher with the real rule, except that the names of
// testNames resolve to the test servers on loopback, which it may dial. Every
// address dialled goes to dialled. tlsFrom, when not nil, is the test server
// whose certificate is trusted.
func testFetcher(tlsFrom *httptest.Server, dialled *[]string) *Fetcher {
	var mu sync.Mutex
	d := &netguard.Dialer{
		Allow: func(a netip.Addr) bool { return a.IsLoopback() || netguard.New(nil).Public(a) },
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := testNames[host]; ok {
				return []netip.Addr{netip.MustParseAddr(a)}, nil
			}
			return nil, errors.New("no such host")
		},
		Connect: func(ctx context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			if dialled != nil {
				*dialled = append(*dialled, addr)
			}
			mu.Unlock()
			ap := netip.MustParseAddrPort(addr)
			if !ap.Addr().IsLoopback() {
				return nil, errors.New("only loopback in a test")
			}
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", addr)
		},
	}
	f := NewFetcherWith(d)
	if tlsFrom != nil {
		f.client.Transport.(*http.Transport).TLSClientConfig = tlsFrom.Client().Transport.(*http.Transport).TLSClientConfig
	}
	return f
}

// testNames: example.com is the name the certificate of httptest is for;
// inside.example is a name of the operator's network.
var testNames = map[string]string{
	"example.com":    "127.0.0.1",
	"inside.example": "10.0.0.5",
}

// viaName is the URL of a test server on 127.0.0.1 by the name example.com.
func viaName(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort("example.com", u.Port())
	return u.String()
}

// A list over https is not followed to plain http.
func TestRedirectToPlainHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("45.83.0.1:8080\n"))
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			_, _ = w.Write([]byte("45.83.0.2:8080\n"))
			return
		}
		if r.URL.Path == "/https" {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		http.Redirect(w, r, viaName(t, plain.URL)+"/list", http.StatusFound)
	}))
	defer tlsSrv.Close()
	f := testFetcher(tlsSrv, nil)
	ctx := context.Background()

	if got, err := (Source{Name: "x", URL: viaName(t, tlsSrv.URL) + "/list"}).CollectWith(ctx, f, Limits{}); err == nil || !strings.Contains(err.Error(), "not https") || len(got) != 0 {
		t.Errorf("https -> http followed: %+v, %v", got, err)
	}
	got, err := (Source{Name: "x", URL: viaName(t, tlsSrv.URL) + "/https"}).CollectWith(ctx, f, Limits{})
	if err != nil || len(got) != 1 || got[0].Port != 8080 {
		t.Errorf("https -> https: %+v, %v", got, err)
	}
	// A list given over plain http (FPC_LISTS allows it) may move about.
	got, err = (Source{Name: "x", URL: viaName(t, plain.URL)}).CollectWith(ctx, f, Limits{})
	if err != nil || len(got) != 1 {
		t.Errorf("plain: %+v, %v", got, err)
	}
}

// A list's server cannot send the service to a host of the operator's
// network: neither a redirect to a private or loopback literal, nor to a name
// that resolves to a private address, nor to an IPv6 literal is followed, and
// none of them is ever dialled.
func TestRedirectToPrivateRefused(t *testing.T) {
	var hits sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("45.83.0.3:8080\n"))
	}))
	defer srv.Close()
	port := netip.MustParseAddrPort(srv.Listener.Addr().String()).Port()
	ps := strconv.Itoa(int(port))
	for _, to := range []string{
		"http://127.0.0.1:" + ps + "/secret",
		"http://10.1.2.3:" + ps + "/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:" + ps + "/secret",
		"http://inside.example:" + ps + "/secret",
		"http://localhost:" + ps + "/secret",
		"http://postgres.db.svc.cluster.local:" + ps + "/secret",
		"http://2130706433:" + ps + "/secret",
	} {
		var dialled []string
		f := testFetcher(nil, &dialled)
		src := Source{Name: "x", URL: viaName(t, srv.URL) + "/list?to=" + url.QueryEscape(to)}
		got, err := src.CollectWith(context.Background(), f, Limits{})
		if err == nil || len(got) != 0 {
			t.Errorf("redirect to %s followed: %+v", to, got)
		}
		if _, ok := hits.Load("/secret"); ok {
			t.Fatalf("redirect to %s reached the server", to)
		}
		for _, a := range dialled {
			if !strings.HasPrefix(a, "127.0.0.1:") || len(dialled) != 1 {
				t.Errorf("redirect to %s dialled %v", to, dialled)
			}
		}
	}
	// And the default Fetcher does not read a list on loopback at all.
	if got, err := (Source{Name: "x", URL: srv.URL + "/direct"}).Collect(context.Background()); err == nil || len(got) != 0 {
		t.Errorf("a list on 127.0.0.1 was read: %+v, %v", got, err)
	}
	if _, ok := hits.Load("/direct"); ok {
		t.Error("the default Fetcher connected to 127.0.0.1")
	}
}
