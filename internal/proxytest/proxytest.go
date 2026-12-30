// Package proxytest is a small internet inside the test process: HTTPS sites
// under names of their own, HTTP CONNECT proxies and SOCKS5 servers under
// public-looking addresses, and a register that tells a site's handler which
// proxy carried a request. The tests of the wire, of the gateway and of the
// whole service use it instead of the network.
//
// Nothing here listens outside the loopback interface, and nothing resolves a
// name or dials an address that was not registered: a client under test gets
// Net.Dial as its only way out, so a connection that would leave the process
// in production fails here instead.
package proxytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Net is one such internet. Take it from New.
type Net struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool

	mu      sync.Mutex
	nat64   netip.Prefix
	names   map[string]string // a target as a client names it ("example.com:443") → the site's local address
	proxies map[string]*Proxy // the public address of a proxy ("45.83.0.7:8080") → the proxy
	holes   map[string]bool   // public addresses that swallow a connection attempt until its time runs out
	carried map[string]*Proxy // a site's view of a peer ("127.0.0.1:53124") → the proxy that opened it
	dialled []string          // every address Dial was asked for, in order
}

// New returns an empty internet with a certificate authority of its own.
func New(t testing.TB) *Net {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("proxytest: CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "proxytest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("proxytest: CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("proxytest: CA certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &Net{
		caCert:  cert,
		caKey:   key,
		roots:   roots,
		names:   map[string]string{},
		proxies: map[string]*Proxy{},
		holes:   map[string]bool{},
		carried: map[string]*Proxy{},
	}
}

// Roots is the pool that trusts this internet's sites: what a client under
// test gets in place of the system's roots. Verification is never switched
// off; a site made with UntrustedSite fails it, as a proxy that intercepts
// TLS would.
func (n *Net) Roots() *x509.CertPool { return n.roots }

// SetNAT64 turns the client's side into an IPv6-only network: from then on
// Dial refuses IPv4 literals, as a pod of such a cluster has no route to them,
// and reaches a proxy only through its address mapped into prefix.
func (n *Net) SetNAT64(prefix netip.Prefix) {
	n.mu.Lock()
	n.nat64 = prefix.Masked()
	n.mu.Unlock()
}

// Dial is the client's only way out: it connects to the proxy registered
// under addr. Give it to the code under test as its dial function.
func (n *Net) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialled = append(n.dialled, addr)
	prefix := n.nat64
	n.mu.Unlock()

	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("proxytest: dial %q: not an address with a port", addr)
	}
	ip := ap.Addr()
	if prefix.IsValid() {
		if ip.Is4() || ip.Is4In6() {
			return nil, fmt.Errorf("proxytest: dial %s: no route to an IPv4 literal from an IPv6-only network", addr)
		}
		if !prefix.Contains(ip) {
			return nil, fmt.Errorf("proxytest: dial %s: outside the NAT64 prefix %s", addr, prefix)
		}
		raw := ip.As16()
		ip = netip.AddrFrom4([4]byte(raw[12:]))
	}
	public := netip.AddrPortFrom(ip.Unmap(), ap.Port()).String()

	n.mu.Lock()
	p := n.proxies[public]
	hole := n.holes[public]
	n.mu.Unlock()
	if hole {
		<-ctx.Done()
		return nil, fmt.Errorf("proxytest: dial %s: %w", public, context.Cause(ctx))
	}
	if p == nil {
		return nil, fmt.Errorf("proxytest: dial %s: connection refused", public)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", p.local)
}

// Dialled lists every address Dial was asked for, in order: what the code
// under test tried to connect to, after its own mapping.
func (n *Net) Dialled() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialled...)
}

// Blackhole registers a public address where nothing answers: a connection
// attempt hangs until the caller gives up, like a SYN that is dropped.
func (n *Net) Blackhole(public string) {
	n.mu.Lock()
	n.holes[netip.MustParseAddrPort(public).String()] = true
	n.mu.Unlock()
}

// Via says which proxy carried a request to a site, or nil when none did.
func (n *Net) Via(r *http.Request) *Proxy {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.carried[r.RemoteAddr]
}

// IPEcho is a site that answers with the exit address of the proxy that
// carried the request, as plain text: what an "what is my address" service
// sees. A request that came through no proxy gets 403.
func (n *Net) IPEcho() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := n.Via(r)
		if p == nil {
			http.Error(w, "not through a proxy", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, p.Exit()+"\n")
	})
}

// Site is an HTTPS server of this internet.
type Site struct {
	*httptest.Server
	// Host is the name the site answers under; URL is "https://<Host>" (or
	// with the port, when it is not 443). Only the proxies of this internet
	// resolve the name.
	Host string
	URL  string
}

// Site starts an HTTPS server for host on the (virtual) port 443, with a
// certificate this internet's Roots trust. It speaks HTTP/2 and HTTP/1.1.
func (n *Net) Site(t testing.TB, host string, h http.Handler) *Site {
	t.Helper()
	return n.site(t, host, 443, h, true)
}

// UntrustedSite is Site with a certificate from an authority nobody trusts:
// what a client sees when something on the path intercepts TLS.
func (n *Net) UntrustedSite(t testing.TB, host string, h http.Handler) *Site {
	t.Helper()
	return n.site(t, host, 443, h, false)
}

func (n *Net) site(t testing.TB, host string, port int, h http.Handler, trusted bool) *Site {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	if trusted {
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{n.leaf(t, host)}}
	}
	// Without a certificate of ours httptest uses its own, which Roots do
	// not hold.
	srv.StartTLS()
	t.Cleanup(srv.Close)
	target := net.JoinHostPort(host, strconv.Itoa(port))
	n.mu.Lock()
	n.names[target] = srv.Listener.Addr().String()
	n.mu.Unlock()
	url := "https://" + host
	if port != 443 {
		url = "https://" + target
	}
	return &Site{Server: srv, Host: host, URL: url}
}

// PlainSite starts an HTTP server without TLS for host on the (virtual) port
// 80: the other port a gateway may tunnel to.
func (n *Net) PlainSite(t testing.TB, host string, h http.Handler) *Site {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	n.mu.Lock()
	n.names[net.JoinHostPort(host, "80")] = srv.Listener.Addr().String()
	n.mu.Unlock()
	return &Site{Server: srv, Host: host, URL: "http://" + host}
}

// leaf issues a certificate for host, signed by this internet's authority.
func (n *Net) leaf(t testing.TB, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("proxytest: key for %s: %v", host, err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("proxytest: serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, n.caCert, &key.PublicKey, n.caKey)
	if err != nil {
		t.Fatalf("proxytest: certificate for %s: %v", host, err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Proxy is an HTTP CONNECT proxy or a SOCKS5 server of this internet.
type Proxy struct {
	// Scheme is "http" or "socks5"; Public is the address the lists would
	// name ("45.83.0.7:8080"); URL is the two together.
	Scheme string
	Public string
	URL    string

	net   *Net
	ln    net.Listener
	local string

	exit    atomic.Pointer[string]
	down    atomic.Bool
	silent  atomic.Bool
	junk    atomic.Bool
	tunnels atomic.Int64

	mu      sync.Mutex
	targets []string
	conns   map[net.Conn]struct{}
	closed  bool
}

// HTTPProxy starts an HTTP proxy that serves CONNECT and nothing else, known
// to the lists under public and seen by sites as exit.
func (n *Net) HTTPProxy(t testing.TB, public, exit string) *Proxy {
	t.Helper()
	p := n.listen(t, "http", public, exit)
	srv := &http.Server{Handler: http.HandlerFunc(p.serveConnect), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(p.ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return p
}

// SOCKS5 starts a SOCKS5 server without authentication that serves CONNECT
// (RFC 1928).
func (n *Net) SOCKS5(t testing.TB, public, exit string) *Proxy {
	t.Helper()
	p := n.listen(t, "socks5", public, exit)
	go func() {
		for {
			c, err := p.ln.Accept()
			if err != nil {
				return
			}
			go p.serveSOCKS(c)
		}
	}()
	return p
}

// Hangup registers an address where something listens and hangs up at once:
// a candidate of a public list that is no proxy any more.
func (n *Net) Hangup(t testing.TB, scheme, public string) *Proxy {
	t.Helper()
	p := n.listen(t, scheme, public, "")
	go func() {
		for {
			c, err := p.ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return p
}

func (n *Net) listen(t testing.TB, scheme, public, exit string) *Proxy {
	t.Helper()
	ap, err := netip.ParseAddrPort(public)
	if err != nil {
		t.Fatalf("proxytest: %q is not an address with a port", public)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxytest: listen: %v", err)
	}
	p := &Proxy{
		Scheme: scheme,
		Public: ap.String(),
		URL:    scheme + "://" + ap.String(),
		net:    n,
		ln:     ln,
		local:  ln.Addr().String(),
		conns:  map[net.Conn]struct{}{},
	}
	p.exit.Store(&exit)
	n.mu.Lock()
	if _, taken := n.proxies[p.Public]; taken {
		n.mu.Unlock()
		_ = ln.Close()
		t.Fatalf("proxytest: %s is registered twice", p.Public)
	}
	n.proxies[p.Public] = p
	n.mu.Unlock()
	t.Cleanup(p.Close)
	return p
}

// Exit is the address sites see behind this proxy.
func (p *Proxy) Exit() string { return *p.exit.Load() }

// SetExit changes the address sites see: a proxy that moved to another exit.
func (p *Proxy) SetExit(exit string) { p.exit.Store(&exit) }

// SetDown makes the proxy refuse every new tunnel (HTTP 502, SOCKS5 "host
// unreachable") while it still accepts connections: a proxy that is there but
// carries nothing.
func (p *Proxy) SetDown(down bool) { p.down.Store(down) }

// SetSilent makes the proxy accept connections and never answer.
func (p *Proxy) SetSilent(silent bool) { p.silent.Store(silent) }

// SetJunk makes an HTTP proxy answer CONNECT with 200 and then send a page of
// its own into the tunnel instead of the site's bytes.
func (p *Proxy) SetJunk(junk bool) { p.junk.Store(junk) }

// Tunnels is the number of tunnels the proxy opened so far.
func (p *Proxy) Tunnels() int { return int(p.tunnels.Load()) }

// Targets lists what clients asked the proxy to connect to, in order and as
// they named it ("example.com:443"): a name here proves that the client left
// the resolving to the proxy.
func (p *Proxy) Targets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

// Close stops the proxy and cuts its tunnels. The test's cleanup calls it too.
func (p *Proxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	conns := p.conns
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	_ = p.ln.Close()
	for c := range conns {
		_ = c.Close()
	}
}

// track remembers a connection so that Close can cut it; false when the proxy
// is already closed.
func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// dial opens the far side of a tunnel. Only registered names resolve, as a DNS
// of this internet would answer.
func (p *Proxy) dial(target string) (net.Conn, error) {
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	if p.down.Load() {
		return nil, errors.New("proxytest: the proxy is down")
	}
	p.net.mu.Lock()
	local, ok := p.net.names[target]
	p.net.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("proxytest: %s does not resolve", target)
	}
	up, err := net.DialTimeout("tcp", local, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if !p.track(up) {
		_ = up.Close()
		return nil, errors.New("proxytest: the proxy is closed")
	}
	p.tunnels.Add(1)
	// From here on the site sees this connection's local address as its peer.
	p.net.mu.Lock()
	p.net.carried[up.LocalAddr().String()] = p
	p.net.mu.Unlock()
	return up, nil
}

// pipe copies both ways. A side that ends its sending is passed on as a
// half-close, as real proxies do, so that a client may send its request,
// close its writing and still read the answer; an error ends both.
func (p *Proxy) pipe(client, up net.Conn) {
	defer func() {
		p.net.mu.Lock()
		delete(p.net.carried, up.LocalAddr().String())
		p.net.mu.Unlock()
	}()
	defer p.untrack(up)
	defer p.untrack(client)
	done := make(chan struct{}, 2)
	half := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		cw, ok := dst.(interface{ CloseWrite() error })
		if err != nil || !ok || cw.CloseWrite() != nil {
			_ = client.Close()
			_ = up.Close()
		}
		done <- struct{}{}
	}
	go half(up, client)
	go half(client, up)
	<-done
	<-done
	_ = client.Close()
	_ = up.Close()
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	if p.silent.Load() {
		<-r.Context().Done()
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "this proxy serves CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot take the connection over", http.StatusInternalServerError)
		return
	}
	if p.junk.Load() {
		client, _, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n<html>blocked by the proxy's owner</html>")
		_ = client.Close()
		return
	}
	up, err := p.dial(r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		p.untrack(up)
		_ = up.Close()
		return
	}
	if !p.track(client) {
		p.untrack(up)
		_ = client.Close()
		_ = up.Close()
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		p.untrack(client)
		p.untrack(up)
		_ = client.Close()
		_ = up.Close()
		return
	}
	p.pipe(client, up)
}

// SOCKS5 constants (RFC 1928).
const (
	socksVersion     = 5
	socksNoAuth      = 0
	socksCmdConnect  = 1
	socksAddrIPv4    = 1
	socksAddrName    = 3
	socksAddrIPv6    = 4
	socksOK          = 0
	socksUnreachable = 4
	socksBadCommand  = 7
)

func (p *Proxy) serveSOCKS(c net.Conn) {
	if !p.track(c) {
		_ = c.Close()
		return
	}
	if p.silent.Load() {
		// Hold the connection without a word until the client or Close ends it.
		_, _ = io.Copy(io.Discard, c)
		p.untrack(c)
		_ = c.Close()
		return
	}
	target, err := socksHandshake(c)
	if err != nil {
		p.untrack(c)
		_ = c.Close()
		return
	}
	up, err := p.dial(target)
	if err != nil {
		_, _ = c.Write(socksReply(socksUnreachable))
		p.untrack(c)
		_ = c.Close()
		return
	}
	if _, err := c.Write(socksReply(socksOK)); err != nil {
		p.untrack(c)
		p.untrack(up)
		_ = c.Close()
		_ = up.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	p.pipe(c, up)
}

// socksHandshake reads the greeting and the request and returns the target as
// the client named it.
func socksHandshake(c net.Conn) (string, error) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return "", err
	}
	if head[0] != socksVersion {
		return "", fmt.Errorf("proxytest: SOCKS version %d", head[0])
	}
	if _, err := io.CopyN(io.Discard, c, int64(head[1])); err != nil { // the offered methods
		return "", err
	}
	if _, err := c.Write([]byte{socksVersion, socksNoAuth}); err != nil {
		return "", err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", err
	}
	if req[0] != socksVersion || req[1] != socksCmdConnect {
		_, _ = c.Write(socksReply(socksBadCommand))
		return "", fmt.Errorf("proxytest: SOCKS command %d", req[1])
	}
	var host string
	switch req[3] {
	case socksAddrIPv4, socksAddrIPv6:
		raw := make([]byte, net.IPv4len)
		if req[3] == socksAddrIPv6 {
			raw = make([]byte, net.IPv6len)
		}
		if _, err := io.ReadFull(c, raw); err != nil {
			return "", err
		}
		host = net.IP(raw).String()
	case socksAddrName:
		size := make([]byte, 1)
		if _, err := io.ReadFull(c, size); err != nil {
			return "", err
		}
		name := make([]byte, size[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", fmt.Errorf("proxytest: SOCKS address type %d", req[3])
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(c, port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}

// socksReply is a reply with the bound address left empty, which clients do
// not use for CONNECT.
func socksReply(code byte) []byte {
	return []byte{socksVersion, code, 0, socksAddrIPv4, 0, 0, 0, 0, 0, 0}
}
