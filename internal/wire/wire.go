// Package wire sends one request through one proxy, or opens one tunnel
// through it: HTTP CONNECT or SOCKS5 to the proxy, TLS with the site inside,
// verified. It knows nothing of which proxy is good or whose turn it is: the
// pool decides that and uses the wire for its own checks, the gateway uses it
// for the tunnels of its clients.
//
// Three rules hold for every connection the wire opens:
//   - it goes to a public IPv4 address only (Config.Allow), checked right
//     before the connect, whatever the caller checked earlier;
//   - the address is mapped into the NAT64 prefix when one is set, because an
//     IPv6-only pod has no route to an IPv4 literal;
//   - the site's name travels to the proxy as a name. The proxy resolves it,
//     not this process, whose DNS64 would hand an IPv4-only proxy an address
//     it cannot reach.
package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"golang.org/x/net/proxy"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
)

// Scheme is how a proxy is spoken to.
type Scheme string

const (
	// HTTP is a proxy that is asked with CONNECT. The tunnel to the site is
	// TLS either way; "http" is only the language of the first request.
	HTTP Scheme = "http"
	// SOCKS5 is a SOCKS5 server without authentication.
	SOCKS5 Scheme = "socks5"
)

// Valid reports whether s is a scheme the wire speaks.
func (s Scheme) Valid() bool { return s == HTTP || s == SOCKS5 }

// Proxy is one proxy: how to speak to it and where it listens.
type Proxy struct {
	Scheme Scheme
	Addr   netip.AddrPort
}

// URL is the proxy as programs take it: "http://203.0.113.7:8080".
func (p Proxy) URL() string { return string(p.Scheme) + "://" + p.Addr.String() }

// Defaults of the wire.
const (
	// DefaultTimeout bounds one request from the first SYN to the last byte
	// the caller reads. Free proxies are slow (a fetch through them took 2 to
	// 10 s in the measurements), and one that has not delivered in 20 s is
	// better left for the next.
	DefaultTimeout = 20 * time.Second
	// DefaultDialTimeout bounds reaching the proxy. Most dead candidates of a
	// public list do not answer the SYN at all, and waiting the whole timeout
	// for each would make a pass over the lists several times longer.
	DefaultDialTimeout = 5 * time.Second
	// DefaultUserAgent is sent when a request sets none: a desktop Chrome in
	// the reduced form Chrome itself sends.
	DefaultUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"Chrome/152.0.0.0 Safari/537.36"

	maxResponseHeader = 256 << 10
	// maxConnectAnswer bounds a proxy's answer to CONNECT: a status line and
	// a few headers.
	maxConnectAnswer = 16 << 10
)

var (
	// ErrNotHTTPS is returned for a target that is not an https:// URL:
	// nothing travels in the clear through a stranger's proxy.
	ErrNotHTTPS = errors.New("wire: only https targets are allowed")
	// ErrNotPublic is returned instead of connecting to an address that is
	// not a public IPv4 address.
	ErrNotPublic = errors.New("wire: not a public address")
)

// Config says how the wire connects. The zero value is the production set-up
// without NAT64.
type Config struct {
	// NAT64 is the /96 a proxy's IPv4 address is mapped into before it is
	// dialled. Zero = dial addresses as they are.
	NAT64 netip.Prefix
	// Guard decides which proxy addresses may be dialled. nil = the built-in
	// rule (public unicast IPv4 only).
	Guard *netguard.Policy
	// Timeout bounds one request when the request sets none. 0 = DefaultTimeout.
	Timeout time.Duration
	// DialTimeout bounds one TCP connect. 0 = DefaultDialTimeout.
	DialTimeout time.Duration
	// UserAgent is sent when the request sets none. "" = DefaultUserAgent.
	UserAgent string
	// RootCAs are the authorities a site's certificate must chain to. nil =
	// the system's. Tests trust their own servers through it; there is no
	// switch that turns verification off.
	RootCAs *x509.CertPool
	// Dial opens TCP connections in place of net.Dialer. It gets the address
	// after the guard and the NAT64 mapping. Tests only.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Wire sends single requests and opens single tunnels. It is safe for
// concurrent use.
type Wire struct {
	nat64       netip.Prefix
	guard       *netguard.Policy
	timeout     time.Duration
	dialTimeout time.Duration
	userAgent   string
	roots       *x509.CertPool
	dialFn      func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New checks the configuration. It opens nothing.
func New(cfg Config) (*Wire, error) {
	if err := netguard.CheckNAT64(cfg.NAT64); err != nil {
		return nil, fmt.Errorf("wire: NAT64 prefix %w", err)
	}
	if cfg.Timeout < 0 || cfg.DialTimeout < 0 {
		return nil, errors.New("wire: a negative timeout")
	}
	w := &Wire{
		nat64:       cfg.NAT64,
		guard:       cfg.Guard,
		timeout:     cfg.Timeout,
		dialTimeout: cfg.DialTimeout,
		userAgent:   cfg.UserAgent,
		roots:       cfg.RootCAs,
		dialFn:      cfg.Dial,
	}
	if w.timeout == 0 {
		w.timeout = DefaultTimeout
	}
	if w.dialTimeout == 0 {
		w.dialTimeout = DefaultDialTimeout
	}
	if w.userAgent == "" {
		w.userAgent = DefaultUserAgent
	}
	if w.dialFn == nil {
		w.dialFn = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext
	}
	return w, nil
}

// DialAddr is the "host:port" the wire connects to for the proxy at ap: the
// address itself, or its NAT64 form. A caller in the same network connects
// there too.
func (w *Wire) DialAddr(ap netip.AddrPort) string { return netguard.DialAddr(w.nat64, ap) }

// Request is one call to a site.
type Request struct {
	Method string // "" = GET
	URL    string // https only
	Header http.Header
	Body   []byte
	// Timeout bounds the whole exchange, the reading of the body by the
	// handler included. 0 = the wire's default.
	Timeout time.Duration
}

// Do performs r once through via and gives the answer to handle, which may
// read the body until the request's time runs out. Redirects are not followed:
// a 3xx comes to handle as it is, because where a site sends an address it
// does not like is part of its answer.
//
// The error is a transport error (the proxy did not connect, TLS did not
// verify, the time ran out) or whatever handle returned.
func (w *Wire) Do(ctx context.Context, via Proxy, r Request, handle func(*http.Response) error) error {
	u, err := url.Parse(r.URL)
	if err != nil {
		return errors.New("wire: the request's URL does not parse")
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: %s://%s", ErrNotHTTPS, u.Scheme, u.Host)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = w.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if end, ok := ctx.Deadline(); ok {
		ctx = context.WithValue(ctx, deadlineKey{}, end)
	}

	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		return fmt.Errorf("wire: %s %s: the request cannot be built", method, u.Host)
	}
	if r.Header != nil {
		req.Header = r.Header.Clone()
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", w.userAgent)
	}
	// The transport asks for gzip and decodes it only when the request names
	// no encoding itself. A caller that copied a browser's "gzip, deflate,
	// br, zstd" would get a body nobody here can read.
	req.Header.Del("Accept-Encoding")

	tr := w.transport(via)
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("wire: %s %s via %s: %w", method, u.Host, via.URL(), plain(err))
	}
	defer resp.Body.Close()
	return handle(resp)
}

// plain cuts the request URL out of a transport error: *url.Error quotes it in
// full, and the query of a probe is the caller's business, not the log's. What
// it returns still unwraps to the cause.
func plain(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// transport carries one request through via. Proxy stays nil: the
// environment's HTTP_PROXY is never read, and the tunnel is opened by the
// wire's own dial functions, which keep to the request's time limit.
func (w *Wire) transport(via Proxy) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
			ctx, cancel := w.bounded(ctx)
			defer cancel()
			return w.Tunnel(ctx, via, target)
		},
		// A config of its own per transport: net/http adds the ALPN protocols
		// to the one it is given.
		TLSClientConfig:        &tls.Config{RootCAs: w.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    w.dialTimeout + 5*time.Second,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxResponseHeader,
	}
}

// deadlineKey carries the end of a request to the dial functions. net/http
// detaches a dial from the request's deadline (another request might use the
// connection) and keeps only the context's values, so without this a proxy
// that accepts the connection and then says nothing could hold a socket after
// the request gave up on it.
type deadlineKey struct{}

// bounded gives a dial the request's own end, or the wire's timeout when the
// context names none.
func (w *Wire) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	if end, ok := ctx.Value(deadlineKey{}).(time.Time); ok {
		return context.WithDeadline(ctx, end)
	}
	return context.WithTimeout(ctx, w.timeout)
}

// Tunnel opens a connection to target ("be.wizzair.com:443") through via and
// returns it ready for the caller's bytes. ctx bounds the opening only.
func (w *Wire) Tunnel(ctx context.Context, via Proxy, target string) (net.Conn, error) {
	if !w.guard.PublicAddrPort(via.Addr) {
		return nil, fmt.Errorf("%w: %s", ErrNotPublic, via.Addr)
	}
	switch via.Scheme {
	case HTTP:
		return w.connect(ctx, via.Addr.String(), target)
	case SOCKS5:
		// The connection to the proxy is kept: x/net's SOCKS5 connection
		// embeds it without its CloseWrite, and a tunnel needs that to pass
		// on a client's half-close.
		var raw net.Conn
		d, err := proxy.SOCKS5("tcp", via.Addr.String(), nil, forward(func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := w.dial(ctx, network, addr)
			raw = c
			return c, err
		}))
		if err != nil {
			return nil, fmt.Errorf("wire: %s: %w", via.URL(), err)
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("wire: %s: the SOCKS5 dialer takes no context", via.URL())
		}
		conn, err := cd.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("proxy SOCKS5: %w", err)
		}
		return &socksConn{Conn: conn, raw: raw}, nil
	}
	return nil, fmt.Errorf("wire: %q: the wire speaks to http (CONNECT) and socks5 proxies only", via.Scheme)
}

// dial opens the TCP connection to a proxy. It is the only place the wire
// connects from, so the guard and the mapping cannot be walked around.
func (w *Wire) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not an address with a port", ErrNotPublic, addr)
	}
	if !w.guard.PublicAddrPort(ap) {
		return nil, fmt.Errorf("%w: %s", ErrNotPublic, ap)
	}
	ctx, cancel := context.WithTimeout(ctx, w.dialTimeout)
	defer cancel()
	return w.dialFn(ctx, network, netguard.DialAddr(w.nat64, ap))
}

// connect opens a tunnel to target through an HTTP proxy with CONNECT.
func (w *Wire) connect(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	conn, err := w.dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if end, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(end)
	}
	// A cancelled context has no deadline to run into: wake the blocked read
	// or write at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	fail := func(err error) (net.Conn, error) {
		stop()
		_ = conn.Close()
		if cause := ctx.Err(); cause != nil {
			err = cause
		}
		return nil, fmt.Errorf("proxy CONNECT: %w", err)
	}

	hello := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nUser-Agent: " + w.userAgent +
		"\r\nProxy-Connection: keep-alive\r\n\r\n"
	if _, err := io.WriteString(conn, hello); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(io.LimitReader(conn, maxConnectAnswer))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("the proxy answered %s", resp.Status))
	}
	// Neither a TLS server nor an HTTP server speaks first, so bytes behind
	// the answer are the proxy's own: an error page in place of a tunnel.
	if br.Buffered() > 0 {
		return fail(errors.New("the proxy sent data of its own into the tunnel"))
	}
	if !stop() {
		// The context ended while the answer was read, and its hook already
		// poisoned the deadline.
		return fail(context.Cause(ctx))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// socksConn is a tunnel through a SOCKS5 proxy that can half-close: after
// the handshake the bytes are the raw connection's.
type socksConn struct {
	net.Conn
	raw net.Conn
}

func (c *socksConn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("wire: the connection to the proxy cannot half-close")
}

// forward lets the SOCKS5 dialer of x/net reach its proxy through the wire's
// own dial.
type forward func(ctx context.Context, network, addr string) (net.Conn, error)

func (f forward) Dial(network, addr string) (net.Conn, error) {
	return f(context.Background(), network, addr)
}

func (f forward) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
