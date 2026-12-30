package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

func TestSitesAPI(t *testing.T) {
	e := newEnv(t, envOptions{})

	status, _, raw := e.call(http.MethodPut, "/v1/sites/shop", shop(nil))
	if status != http.StatusCreated {
		t.Fatalf("PUT new: %d %s", status, raw)
	}
	var view map[string]any
	e.decode(raw, &view)
	for _, k := range []string{"site", "probe", "accept", "refuse", "pace_ms", "per_proxy_hour", "min_usable", "revalidate_s", "refused_rest_s", "created_at", "updated_at", "numbers"} {
		if _, ok := view[k]; !ok {
			t.Errorf("the site lacks %q: %s", k, raw)
		}
	}
	if view["per_proxy_hour"] != float64(20) || view["min_usable"] != float64(15) || view["revalidate_s"] != float64(1800) {
		t.Errorf("defaults: %s", raw)
	}

	// The answer can be sent back as it is.
	status, _, raw = e.call(http.MethodPut, "/v1/sites/shop", string(raw))
	if status != http.StatusOK {
		t.Fatalf("PUT the answer back: %d %s", status, raw)
	}

	// A typo is an error, not a default.
	status, _, raw = e.call(http.MethodPut, "/v1/sites/shop", shop(func(m map[string]any) { m["per_proxy_hours"] = 5 }))
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "per_proxy_hours") {
		t.Errorf("unknown field: %d %s", status, raw)
	}
	status, _, raw = e.call(http.MethodPut, "/v1/sites/shop", shop(func(m map[string]any) {
		m["probe"] = map[string]any{"url": "http://site.example/data"}
	}))
	var bad struct{ Error, Field string }
	e.decode(raw, &bad)
	if status != http.StatusBadRequest || bad.Error != "bad_request" || bad.Field != "probe.url" {
		t.Errorf("plain http probe: %d %s", status, raw)
	}
	if status, _, raw = e.call(http.MethodPut, "/v1/sites/Bad%20Name", shop(nil)); status != http.StatusBadRequest {
		t.Errorf("bad name: %d %s", status, raw)
	}
	if status, _, raw = e.call(http.MethodPut, "/v1/sites/shop", "{"); status != http.StatusBadRequest {
		t.Errorf("broken JSON: %d %s", status, raw)
	}
	if status, _, _ = e.call(http.MethodPut, "/v1/sites/shop", strings.Repeat(" ", maxSiteBody+1)); status != http.StatusRequestEntityTooLarge {
		t.Errorf("huge body: %d", status)
	}

	e.waitFor("the first pass", func() bool {
		v, _ := e.pool.Site("shop")
		return v.Numbers.LastValidation != nil && !v.Numbers.Validating
	})
	status, _, raw = e.call(http.MethodGet, "/v1/sites", nil)
	var list struct {
		Sites []pool.SiteView `json:"sites"`
	}
	e.decode(raw, &list)
	if status != http.StatusOK || len(list.Sites) != 1 || list.Sites[0].Site != "shop" {
		t.Fatalf("GET sites: %d %s", status, raw)
	}
	n := list.Sites[0].Numbers
	if n.Usable != 2 || n.Refused != 1 || n.Retired != 1 || n.LastValidation == nil || n.LastValidation.Probed != 3 {
		t.Errorf("numbers after the pass: %+v", n)
	}

	if status, _, _ = e.call(http.MethodGet, "/v1/sites/shop", nil); status != http.StatusOK {
		t.Errorf("GET one: %d", status)
	}
	if status, _, raw = e.call(http.MethodGet, "/v1/sites/nope", nil); status != http.StatusNotFound || !strings.Contains(string(raw), "unknown_site") {
		t.Errorf("GET unknown: %d %s", status, raw)
	}
	if status, _, _ = e.call(http.MethodPost, "/v1/sites/shop", nil); status != http.StatusMethodNotAllowed {
		t.Errorf("POST a site: %d", status)
	}
	if status, _, _ = e.call(http.MethodDelete, "/v1/sites/shop", nil); status != http.StatusNoContent {
		t.Errorf("DELETE: %d", status)
	}
	if status, _, _ = e.call(http.MethodDelete, "/v1/sites/shop", nil); status != http.StatusNotFound {
		t.Errorf("DELETE again: %d", status)
	}
}

func TestLeaseReportAndLists(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.register("shop", shop(nil))

	status, _, raw := e.call(http.MethodGet, "/v1/proxy?site=shop&wait_ms=1000", nil)
	if status != http.StatusOK {
		t.Fatalf("lease: %d %s", status, raw)
	}
	var l LeaseJSON
	e.decode(raw, &l)
	var fields map[string]any
	e.decode(raw, &fields)
	for _, k := range []string{"lease", "site", "scheme", "addr", "url", "dial", "exit_ip", "latency_ms", "expires_in_s"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("the lease lacks %q: %s", k, raw)
		}
	}
	if l.Site != "shop" || l.Lease == "" || l.Dial != l.Addr || l.URL != l.Scheme+"://"+l.Addr || l.ExpiresS != 120 {
		t.Errorf("lease: %+v", l)
	}
	if l.Addr == e.proxies[2].Public {
		t.Errorf("the refused proxy was handed out")
	}
	ap := netip.MustParseAddrPort(l.Addr)
	if l.ExitIP != ap.Addr().String() {
		t.Errorf("exit %s of %s", l.ExitIP, l.Addr)
	}

	// The lease is a real proxy: the site's data comes through it.
	var body string
	err := e.wire.Do(context.Background(), wire.Proxy{Scheme: wire.Scheme(l.Scheme), Addr: ap},
		wire.Request{URL: "https://site.example/data"}, func(resp *http.Response) error {
			raw, err := io.ReadAll(resp.Body)
			body = string(raw)
			return err
		})
	if err != nil || body != siteData {
		t.Fatalf("through the lease: %v %q", err, body)
	}

	// Excluding it gives the other one.
	status, _, raw = e.call(http.MethodGet, "/v1/proxy?site=shop&wait_ms=0&exclude="+l.URL, nil)
	var other LeaseJSON
	e.decode(raw, &other)
	if status != http.StatusOK || other.Addr == l.Addr {
		t.Errorf("exclude: %d %s", status, raw)
	}

	// A refusal retires it at once; the lease is reported once.
	if status, _, raw = e.call(http.MethodPost, "/v1/report", map[string]any{"lease": l.Lease, "outcome": "refused", "status": 403, "latency_ms": 900}); status != http.StatusNoContent {
		t.Fatalf("report: %d %s", status, raw)
	}
	if status, _, raw = e.call(http.MethodPost, "/v1/report", map[string]any{"lease": l.Lease, "outcome": "ok"}); status != http.StatusNotFound || !strings.Contains(string(raw), "unknown_lease") {
		t.Errorf("second report: %d %s", status, raw)
	}
	if v, _ := e.pool.Site("shop"); v.Numbers.Usable != 1 || v.Numbers.ReportsLastHour.Refused != 1 {
		t.Errorf("after the refusal: %+v", v.Numbers)
	}

	// Without a lease, by site and address.
	if status, _, raw = e.call(http.MethodPost, "/v1/report", map[string]any{"site": "shop", "addr": other.Addr, "outcome": "ok", "latency_ms": 500}); status != http.StatusNoContent {
		t.Errorf("report by addr: %d %s", status, raw)
	}
	for _, bad := range []struct {
		body any
		code int
		err  string
	}{
		{map[string]any{"lease": "x"}, 400, "bad_request"},
		{map[string]any{"lease": "x", "outcome": "great"}, 400, "bad_request"},
		{map[string]any{"outcome": "ok"}, 400, "bad_request"},
		{map[string]any{"site": "nope", "addr": other.Addr, "outcome": "ok"}, 404, "unknown_site"},
		{map[string]any{"site": "shop", "addr": "8.8.8.8:53", "outcome": "ok"}, 404, "unknown_proxy"},
		{map[string]any{"lease": "x", "outcome": "ok", "status": 42}, 400, "bad_request"},
	} {
		status, _, raw := e.call(http.MethodPost, "/v1/report", bad.body)
		if status != bad.code || !strings.Contains(string(raw), bad.err) {
			t.Errorf("report %v: %d %s", bad.body, status, raw)
		}
	}

	// Lists.
	status, _, raw = e.call(http.MethodGet, "/v1/proxies?site=shop", nil)
	var js struct {
		Site    string           `json:"site"`
		Count   int              `json:"count"`
		Proxies []pool.ProxyView `json:"proxies"`
	}
	e.decode(raw, &js)
	if status != http.StatusOK || js.Site != "shop" || js.Count != 1 || len(js.Proxies) != 1 || js.Proxies[0].Addr != other.Addr || js.Proxies[0].Successes < 2 {
		t.Errorf("json: %d %s", status, raw)
	}
	status, hdr, raw := e.call(http.MethodGet, "/v1/proxies?site=shop&format=res", nil)
	ip := netip.MustParseAddrPort(other.Addr)
	want := `[{"ip":"` + ip.Addr().String() + `","port":` + strconv.Itoa(int(ip.Port())) + `,"type":"` + other.Scheme + `","url":"` + other.URL +
		`","anonymousLevel":"transparent","country":""}]`
	if status != http.StatusOK || strings.TrimSpace(string(raw)) != want || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Errorf("res: %d %s\nwant %s", status, raw, want)
	}
	status, hdr, raw = e.call(http.MethodGet, "/v1/proxies?site=&format=txt&limit=0", nil)
	lines := strings.Fields(string(raw))
	if status != http.StatusOK || len(lines) != 3 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") {
		t.Errorf("txt of every live proxy: %d %q", status, raw)
	}
	if status, _, _ = e.call(http.MethodGet, "/v1/proxies?site=shop&format=xml", nil); status != http.StatusBadRequest {
		t.Errorf("format xml: %d", status)
	}
	if status, _, _ = e.call(http.MethodGet, "/v1/proxies?site=nope", nil); status != http.StatusNotFound {
		t.Errorf("unknown site: %d", status)
	}
	if status, _, _ = e.call(http.MethodGet, "/v1/proxies?limit=-1", nil); status != http.StatusBadRequest {
		t.Errorf("limit -1: %d", status)
	}

	// Stats and metrics.
	status, _, raw = e.call(http.MethodGet, "/v1/stats", nil)
	var st StatsJSON
	e.decode(raw, &st)
	if status != http.StatusOK || !st.Ready || st.Candidates != 3 || st.Alive != 3 || st.Exits != 3 || len(st.Sites) != 2 ||
		st.Sites[0].Site != "" || st.Sites[1].Site != "shop" || st.Sites[1].LeasesLastHour != 2 || st.Gateway == nil {
		t.Errorf("stats: %d %s", status, raw)
	}
	if st.Sites[1].PassRateLastHour == nil || *st.Sites[1].PassRateLastHour != 0.5 {
		t.Errorf("pass rate: %s", raw)
	}
	status, hdr, raw = e.call(http.MethodGet, "/metrics", nil)
	m := string(raw)
	for _, line := range []string{
		"fpc_ready 1", "fpc_candidates 3", "fpc_alive 3", "fpc_exits 3",
		`fpc_site_usable{site="shop"} 1`, `fpc_site_usable{site="_any"} 3`,
		`fpc_site_retired{site="shop",reason="refused"} 2`,
		`fpc_site_reports_total{site="shop",outcome="refused"} 1`,
		`fpc_site_reports_total{site="shop",outcome="ok"} 1`,
		`fpc_site_probes_total{site="shop",outcome="ok"} 2`,
		`fpc_site_leases_total{site="shop"} 2`,
		`fpc_site_pass_rate_last_hour{site="shop"} 0.5`,
		"# TYPE fpc_liveness_checks_total counter",
		"fpc_gateway_tunnels_active 0",
	} {
		if !strings.Contains(m, line+"\n") {
			t.Errorf("metrics lack %q", line)
		}
	}
	if status != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Errorf("metrics: %d %s", status, hdr.Get("Content-Type"))
	}
	status, _, raw = e.call(http.MethodGet, "/healthz", nil)
	if status != http.StatusOK || strings.TrimSpace(string(raw)) != `{"alive":3,"ready":true}` {
		t.Errorf("healthz: %d %s", status, raw)
	}
}

func TestLeaseUnavailable(t *testing.T) {
	e := newEnv(t, envOptions{})
	// Every proxy refused: nothing to hand out.
	e.mu.Lock()
	for _, p := range e.proxies {
		e.refused[p.URL] = true
	}
	e.mu.Unlock()
	e.register("shut", shop(nil))
	status, hdr, raw := e.call(http.MethodGet, "/v1/proxy?site=shut&wait_ms=0", nil)
	var un struct {
		Error        string `json:"error"`
		Usable       int    `json:"usable"`
		RetryAfterMS int64  `json:"retry_after_ms"`
	}
	e.decode(raw, &un)
	if status != http.StatusServiceUnavailable || un.Error != "no_proxy" || un.Usable != 0 || hdr.Get("Retry-After") == "" {
		t.Errorf("no proxy: %d %v %s", status, hdr, raw)
	}

	// A pace of a minute: the second caller in a row cannot be served at once.
	e.mu.Lock()
	clear(e.refused)
	e.mu.Unlock()
	e.register("slow", shop(func(m map[string]any) { m["pace_ms"] = 60000 }))
	if status, _, raw = e.call(http.MethodGet, "/v1/proxy?site=slow&wait_ms=0", nil); status != http.StatusOK {
		t.Fatalf("first lease: %d %s", status, raw)
	}
	status, hdr, raw = e.call(http.MethodGet, "/v1/proxy?site=slow&wait_ms=100", nil)
	e.decode(raw, &un)
	if status != http.StatusServiceUnavailable || un.Error != "pace" || hdr.Get("Retry-After") == "" {
		t.Errorf("pace: %d %s", status, raw)
	}
	if ra, _ := strconv.Atoi(hdr.Get("Retry-After")); ra < 59 || ra > 60 {
		t.Errorf("Retry-After %q, want about 60", hdr.Get("Retry-After"))
	}

	if status, _, raw = e.call(http.MethodGet, "/v1/proxy?site=nope", nil); status != http.StatusNotFound || !strings.Contains(string(raw), "unknown_site") {
		t.Errorf("unknown site: %d %s", status, raw)
	}
	for _, q := range []string{"wait_ms=-1", "wait_ms=60001", "wait_ms=soon"} {
		if status, _, _ = e.call(http.MethodGet, "/v1/proxy?"+q, nil); status != http.StatusBadRequest {
			t.Errorf("%s: %d", q, status)
		}
	}
}

func TestLeaseAnswersAtOnceWhenTheServiceStops(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.register("slow", shop(func(m map[string]any) { m["pace_ms"] = 600000 }))
	if status, _, _ := e.call(http.MethodGet, "/v1/proxy?site=slow&wait_ms=0", nil); status != http.StatusOK {
		t.Fatal(status)
	}
	stopping, stop := context.WithCancel(context.Background())
	api := NewAPI(e.pool, "", nil, stopping)
	h := api.Handler()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/v1/proxy?site=slow&wait_ms=60000", nil)
		h.ServeHTTP(rec, req)
		done <- rec
	}()
	// The pace is ten minutes, more than the wait: the answer is "pace" at
	// once. A site with a shorter pace makes the caller wait; stopping ends
	// that wait.
	rec := <-done
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("pace beyond the wait: %d", rec.Code)
	}
	e.register("wait", shop(func(m map[string]any) { m["pace_ms"] = 50000 }))
	if status, _, _ := e.call(http.MethodGet, "/v1/proxy?site=wait&wait_ms=0", nil); status != http.StatusOK {
		t.Fatal(status)
	}
	go func() {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/v1/proxy?site=wait&wait_ms=60000", nil)
		h.ServeHTTP(rec, req)
		done <- rec
	}()
	stop()
	rec = <-done
	var body struct{ Error string }
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusServiceUnavailable || body.Error != "shutting_down" {
		t.Errorf("stopping: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuthentication(t *testing.T) {
	e := newEnv(t, envOptions{token: "t0ken"})
	do := func(path, auth string) int {
		req, _ := http.NewRequest(http.MethodGet, e.api.URL+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		path, auth string
		want       int
	}{
		{"/v1/stats", "", 401},
		{"/v1/stats", "Bearer wrong", 401},
		{"/v1/stats", "Basic t0ken", 401},
		{"/v1/stats", "Bearer t0ken", 200},
		{"/v1/stats", "bearer t0ken", 200},
		{"/v1/sites", "", 401},
		{"/v1/proxy", "", 401},
		{"/v1/proxies", "", 401},
		{"/v1/nothing", "", 401},
		{"/v1/nothing", "Bearer t0ken", 404},
		{"/healthz", "", 200},
		{"/metrics", "", 200},
	} {
		if got := do(c.path, c.auth); got != c.want {
			t.Errorf("%s with %q: %d, want %d", c.path, c.auth, got, c.want)
		}
	}
}

func TestNAT64DialAddress(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:64::/96")
	e := newEnv(t, envOptions{nat64: prefix})
	status, _, raw := e.call(http.MethodGet, "/v1/proxy?wait_ms=1000", nil)
	var l LeaseJSON
	e.decode(raw, &l)
	if status != http.StatusOK {
		t.Fatalf("%d %s", status, raw)
	}
	dial := netip.MustParseAddrPort(l.Dial)
	addr := netip.MustParseAddrPort(l.Addr)
	if !prefix.Contains(dial.Addr()) || dial.Port() != addr.Port() {
		t.Errorf("dial %s for %s", l.Dial, l.Addr)
	}
	raw16 := dial.Addr().As16()
	if netip.AddrFrom4([4]byte(raw16[12:])) != addr.Addr() {
		t.Errorf("dial %s does not carry %s", l.Dial, l.Addr)
	}
	// The service itself reached the proxies only through the prefix: the
	// test network refuses IPv4 literals once NAT64 is set.
	for _, d := range e.net.Dialled() {
		if !prefix.Contains(netip.MustParseAddrPort(d).Addr()) {
			t.Errorf("dialled %s outside the prefix", d)
		}
	}
}
