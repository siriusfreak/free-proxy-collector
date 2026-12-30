package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// browserGuard is the HTTP proxy the captcha collectors' Chrome must use. A
// page is a stranger's: it can link, redirect or load a sub-resource from
// any address, a home host's included. Every request of the browser comes
// here; the name is resolved here, only to IPv4 addresses the netguard rule
// takes as public, and only on the ports a web page uses. Anything else is
// refused with 403 and never dialled.
type browserGuard struct {
	guard *netguard.Policy
	nat64 netip.Prefix
	// allow and resolve are netguard's rule and the system resolver; the
	// tests put their own in.
	allow   func(netip.Addr) bool
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// connectTo opens the connection to an address the rule allowed
	// ("ip:port", NAT64-mapped).
	connectTo func(ctx context.Context, addr string) (net.Conn, error)
	ports     map[string]bool

	ln        net.Listener
	srv       *http.Server
	transport *http.Transport

	mu      sync.Mutex
	refused int
}

const guardDialTimeout = 15 * time.Second

func newBrowserGuard(guard *netguard.Policy, nat64 netip.Prefix) *browserGuard {
	g := &browserGuard{
		guard: guard, nat64: nat64,
		allow: guard.Public,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		},
		connectTo: func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: guardDialTimeout}
			return d.DialContext(ctx, "tcp", addr)
		},
		ports: map[string]bool{"80": true, "443": true},
	}
	g.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           func(ctx context.Context, _, addr string) (net.Conn, error) { return g.dial(ctx, addr) },
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return g
}

// start listens on a loopback port and returns the proxy URL for Chrome.
func (g *browserGuard) start() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	g.ln = ln
	g.srv = &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = g.srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), nil
}

func (g *browserGuard) close() {
	if g.srv != nil {
		_ = g.srv.Close()
	}
	g.transport.CloseIdleConnections()
}

func (g *browserGuard) refusedCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refused
}

// dial connects to host:port when the rule allows it (netguard.Dialer: the
// name checked, resolved here, only public IPv4 addresses dialled).
func (g *browserGuard) dial(ctx context.Context, hostport string) (net.Conn, error) {
	d := netguard.Dialer{
		Policy: g.guard, NAT64: g.nat64, Ports: g.ports, Timeout: guardDialTimeout,
		Allow: g.allow, Resolve: g.resolve, Connect: g.connectTo,
	}
	c, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil && netguard.IsRefusal(err) {
		return nil, refusal{err}
	}
	return c, err
}

// refusal is the rule saying no, as against a site that does not answer.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// refuse answers 403 for the rule's no and 502 for a failed connection:
// Chrome falls back (https to http, one address to the next) on a 502, but
// takes a 403 of its proxy as final.
func (g *browserGuard) refuse(w http.ResponseWriter, r *http.Request, why error) {
	var no refusal
	if !errors.As(why, &no) {
		log.Debug(r.Context(), "browser guard: no connection", zap.String("method", r.Method), zap.String("host", r.Host), zap.Error(why))
		http.Error(w, "no connection: "+why.Error(), http.StatusBadGateway)
		return
	}
	log.Debug(r.Context(), "browser guard: refused", zap.String("method", r.Method), zap.String("host", r.Host), zap.Error(why))
	g.mu.Lock()
	g.refused++
	g.mu.Unlock()
	http.Error(w, "refused by the guard: "+why.Error(), http.StatusForbidden)
}

// hopHeaders are not forwarded (RFC 9110 7.6.1).
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (g *browserGuard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		g.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		g.refuse(w, r, refusal{errors.New("only absolute http:// URLs and CONNECT")})
		return
	}
	hostport := r.URL.Host
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), "80")
	}
	if _, port, _ := net.SplitHostPort(hostport); !g.ports[port] {
		g.refuse(w, r, refusal{fmt.Errorf("port %s is not one a web page uses", port)})
		return
	}
	if err := g.guard.TargetAllowed(r.URL.Hostname()); err != nil {
		g.refuse(w, r, refusal{err})
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	resp, err := g.transport.RoundTrip(out)
	if err != nil {
		g.refuse(w, r, err)
		return
	}
	defer resp.Body.Close()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (g *browserGuard) connect(w http.ResponseWriter, r *http.Request) {
	up, err := g.dial(r.Context(), r.Host)
	if err != nil {
		g.refuse(w, r, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no hijacking", http.StatusInternalServerError)
		return
	}
	down, rw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	if _, err := down.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		_ = up.Close()
		_ = down.Close()
		return
	}
	// What the client sent after its CONNECT and that the server read
	// already goes first.
	if n := rw.Reader.Buffered(); n > 0 {
		buf, _ := rw.Reader.Peek(n)
		if _, err := up.Write(buf); err != nil {
			_ = up.Close()
			_ = down.Close()
			return
		}
	}
	go func() {
		_, _ = io.Copy(up, down)
		_ = up.Close()
	}()
	_, _ = io.Copy(down, up)
	_ = down.Close()
}
