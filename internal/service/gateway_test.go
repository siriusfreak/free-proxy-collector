package service

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGatewayCarriesARequest(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.register("shop", shop(nil))
	c, leases := e.client("site-shop")
	resp, err := c.Get("https://site.example/data")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != siteData {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if len(*leases) != 1 || (*leases)[0] == "" {
		t.Fatalf("X-Fpc-Lease: %v", *leases)
	}
	e.waitFor("the tunnel to be counted", func() bool {
		st := e.gw.Stats()
		return st.Tunnels["ok"] == 1 && st.Active == 0
	})
	v, _ := e.pool.Site("shop")
	if v.Numbers.ReportsLastHour.OK != 1 || v.Numbers.LeasesLastHour != 1 {
		t.Errorf("the tunnel was not scored as a success: %+v", v.Numbers)
	}
	// The caller saw a refusal inside TLS and says so with the lease: it
	// replaces what the gateway counted.
	status, _, raw := e.call(http.MethodPost, "/v1/report", map[string]any{"lease": (*leases)[0], "outcome": "refused", "status": 403})
	if status != http.StatusNoContent {
		t.Fatalf("report on the gateway's lease: %d %s", status, raw)
	}
	v, _ = e.pool.Site("shop")
	if v.Numbers.Usable != 1 || v.Numbers.ReportsLastHour.Refused != 1 {
		t.Errorf("after the refusal: %+v", v.Numbers)
	}

	// Without a user name: any live proxy, the refused one included.
	c, _ = e.client("")
	for range 3 {
		resp, err := c.Get("https://site.example/data")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// Port 80 is tunnelled too, as a CONNECT: plain forwarding is not offered.
	conn, err := net.Dial("tcp", e.gwAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT plain.example:80 HTTP/1.1\r\nHost: plain.example:80\r\n\r\n")
	br := bufio.NewReader(conn)
	cresp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cresp.StatusCode != 200 || cresp.Header.Get("X-Fpc-Lease") == "" {
		t.Fatalf("CONNECT to port 80: %v %+v", err, cresp)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n")
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain hello" {
		t.Errorf("port 80: %q", body)
	}
}

func TestGatewayTriesOtherUpstreams(t *testing.T) {
	e := newEnv(t, envOptions{})
	// Two of the three live proxies stop carrying anything; the gateway's
	// pick is random, so the try that works may be the first or the third.
	e.proxies[0].SetDown(true)
	e.proxies[1].SetDown(true)
	c, leases := e.client("")
	for i := range 5 {
		resp, err := c.Get("https://site.example/data")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 { // the third proxy is refused by the site, which is still an answer
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
	}
	if len(*leases) != 5 {
		t.Errorf("leases: %v", *leases)
	}
	if e.proxies[2].Tunnels() < 5 {
		t.Errorf("the working proxy carried %d tunnels", e.proxies[2].Tunnels())
	}
}

// rawConnect sends one CONNECT to the gateway and returns its status line.
func rawConnect(t *testing.T, addr, target, auth string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(auth)) + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func TestGatewayRefuses(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.register("shop", shop(nil))
	for _, c := range []struct {
		target, auth, want string
	}{
		{"site.example:443", "site-shop:x", "200"},
		{"site.example:22", "", "403"},
		{"site.example:8443", "", "403"},
		{"intranet.lan:443", "", "403"},
		{"10.0.0.1:443", "", "403"},
		{"127.0.0.1:443", "", "403"},
		{"[::1]:443", "", "403"},
		{"localhost:443", "", "403"},
		{"kubernetes.default.svc:443", "", "403"},
		{"site.example:443", "admin:x", "407"},
		{"site.example:443", "site-nope:x", "404"},
	} {
		got := rawConnect(t, e.gwAddr, c.target, c.auth)
		if !strings.HasPrefix(got, "HTTP/1.1 "+c.want) {
			t.Errorf("CONNECT %s as %q: %q, want %s", c.target, c.auth, got, c.want)
		}
	}
	// Plain proxying is not offered.
	req, _ := http.NewRequest(http.MethodGet, "http://"+e.gwAddr+"/", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", resp.StatusCode)
	}
	if e.gw.Stats().Tunnels["refused_by_gateway"] < 10 {
		t.Errorf("refusals: %+v", e.gw.Stats())
	}
}

func TestGatewayCountsATunnelWithoutAnswerAsFailure(t *testing.T) {
	e := newEnv(t, envOptions{})
	// A tunnel that is opened and closed without a byte from the site.
	conn, err := net.Dial("tcp", e.gwAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("%q", line)
	}
	conn.Close()
	e.waitFor("the failure to be counted", func() bool { return e.gw.Stats().Tunnels["failed"] == 1 })
}
