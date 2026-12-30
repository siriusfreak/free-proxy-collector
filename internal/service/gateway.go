package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// The gateway is a plain HTTP proxy in front of the pool, for programs that
// can take a proxy URL but cannot call the API: every CONNECT gets a proxy
// of the site its user name names, and its outcome is scored like a report.

// Defaults of the gateway.
const (
	// gatewayWait is how long a CONNECT waits for the site's pace and for a
	// proxy: a client's own connect timeout is rarely longer than 30 s.
	gatewayWait = 15 * time.Second
	// gatewayConnect bounds reaching the target through one upstream.
	gatewayConnect = 15 * time.Second
	// gatewayTries is the first upstream and two more.
	gatewayTries = 3
	// gatewayIdle closes a tunnel nothing has gone through for this long.
	gatewayIdle = 2 * time.Minute
	// gatewayMaxTunnels bounds the CONNECTs being handled, those still
	// waiting for a proxy or connecting an upstream included: each holds a
	// goroutine and up to two sockets, one of them to a stranger's proxy.
	gatewayMaxTunnels = 512
)

// Tunneler opens a tunnel through one proxy; *wire.Wire is the real one.
type Tunneler interface {
	Tunnel(ctx context.Context, via wire.Proxy, target string) (net.Conn, error)
}

// Leaser is the part of the pool the gateway uses.
type Leaser interface {
	Lease(ctx context.Context, req pool.LeaseRequest) (*pool.Lease, error)
	Observe(leaseID string, o pool.Outcome, latency time.Duration)
	Release(leaseID string)
}

// GatewayStats are the gateway's numbers for /v1/stats and /metrics.
type GatewayStats struct {
	Listen  string            `json:"listen"`
	Active  int               `json:"active"`
	Tunnels map[string]uint64 `json:"tunnels"` // ok, failed, refused_by_gateway
}

// Gateway is the CONNECT proxy.
type Gateway struct {
	pool   Leaser
	wire   Tunneler
	guard  *netguard.Policy
	listen string

	wait    time.Duration
	connect time.Duration
	idle    time.Duration

	srv *http.Server

	active                atomic.Int64
	ok, failed, refusedGw atomic.Uint64

	// slots bounds the CONNECTs in hand, from the first line to the end of
	// the tunnel.
	slots chan struct{}

	// stopping ends when Shutdown begins: handlers that wait for a lease or
	// connect an upstream give up at once instead of opening tunnels after
	// the state was saved.
	stopping context.Context
	stop     context.CancelFunc

	mu      sync.Mutex
	closing bool // set by Shutdown; no handler is admitted afterwards
	tunnels map[*tunnel]struct{}
	// wg counts the handlers admitted before closing, so that Shutdown waits
	// for every lease to be settled.
	wg sync.WaitGroup
}

// NewGateway builds a gateway; Serve starts it.
func NewGateway(p Leaser, w Tunneler, guard *netguard.Policy, listen string) *Gateway {
	g := &Gateway{pool: p, wire: w, guard: guard, listen: listen, wait: gatewayWait, connect: gatewayConnect,
		idle: gatewayIdle, tunnels: map[*tunnel]struct{}{}, slots: make(chan struct{}, gatewayMaxTunnels)}
	g.stopping, g.stop = context.WithCancel(context.Background())
	g.srv = &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	return g
}

// Stats are the gateway's numbers as of now.
func (g *Gateway) Stats() *GatewayStats {
	return &GatewayStats{
		Listen: g.listen,
		Active: int(g.active.Load()),
		Tunnels: map[string]uint64{
			"ok":                 g.ok.Load(),
			"failed":             g.failed.Load(),
			"refused_by_gateway": g.refusedGw.Load(),
		},
	}
}

// Serve accepts connections on l until Shutdown.
func (g *Gateway) Serve(l net.Listener) error {
	err := g.srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting, lets the open tunnels run until ctx ends and then
// closes them, so that every lease is settled before the state is saved.
// CONNECTs still waiting for a proxy are answered 503 at once.
func (g *Gateway) Shutdown(ctx context.Context) {
	g.mu.Lock()
	g.closing = true
	g.mu.Unlock()
	g.stop()
	if err := g.srv.Shutdown(ctx); err != nil {
		// Connections that never sent a full request are not handlers yet.
		_ = g.srv.Close()
	}
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	g.mu.Lock()
	for t := range g.tunnels {
		t.close()
	}
	g.mu.Unlock()
	<-done
}

// admit counts a handler in, or says the gateway is closing. The count is
// taken before the connection is hijacked: the server stops tracking it
// then, and Shutdown must still wait for it.
func (g *Gateway) admit() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return false
	}
	g.wg.Add(1)
	return true
}

// refuse answers a CONNECT the gateway will not carry.
func (g *Gateway) refuse(w http.ResponseWriter, status int, msg string) {
	g.refusedGw.Add(1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

// siteOf reads the site from Proxy-Authorization: Basic with the user name
// "site-<name>"; no header is the built-in site.
func siteOf(r *http.Request) (string, error) {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		return "", nil
	}
	scheme, enc, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", errors.New("want Proxy-Authorization: Basic with the user name site-<name>")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", errors.New("Proxy-Authorization does not decode")
	}
	user, _, _ := strings.Cut(string(raw), ":")
	if user == "" {
		return "", nil
	}
	name, ok := strings.CutPrefix(user, "site-")
	if !ok || name == "" {
		return "", errors.New("the user name names the site as site-<name>")
	}
	return name, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.admit() {
		w.Header().Set("Retry-After", "5")
		g.refuse(w, http.StatusServiceUnavailable, "the gateway is stopping")
		return
	}
	defer g.wg.Done()
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		w.Header().Set("Retry-After", "5")
		g.refuse(w, http.StatusServiceUnavailable, "too many CONNECTs in hand")
		return
	}
	// The client hanging up and the gateway stopping both end the wait.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(g.stopping, cancel)()
	if r.Method != http.MethodConnect {
		w.Header().Set("Allow", http.MethodConnect)
		g.refuse(w, http.StatusMethodNotAllowed, "this gateway only tunnels: CONNECT host:443 (or :80)")
		return
	}
	target := r.Host
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		g.refuse(w, http.StatusBadRequest, "CONNECT wants host:port")
		return
	}
	if port != "443" && port != "80" {
		g.refuse(w, http.StatusForbidden, "only ports 443 and 80 are tunnelled")
		return
	}
	if err := g.guard.TargetAllowed(host); err != nil {
		g.refuse(w, http.StatusForbidden, "target refused: "+err.Error())
		return
	}
	site, err := siteOf(r)
	if err != nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="site-<name>"`)
		g.refuse(w, http.StatusProxyAuthRequired, err.Error())
		return
	}
	var tried []string
	begun := time.Now()
	for try := 0; try < gatewayTries; try++ {
		// Every try keeps the site's pace: a pace slot is the time between
		// two requests that reach the site, and the next upstream's does.
		// The tries share one wait, so that a client's connect timeout is
		// not run out by waiting three times.
		req := pool.LeaseRequest{Site: site, Wait: max(g.wait-time.Since(begun), 0), Exclude: tried, Held: true}
		l, err := g.pool.Lease(ctx, req)
		if err != nil {
			var un *pool.Unavailable
			switch {
			case g.stopping.Err() != nil:
				w.Header().Set("Retry-After", "5")
				g.refuse(w, http.StatusServiceUnavailable, "the gateway is stopping")
			case r.Context().Err() != nil:
				// The client is gone; nobody reads an answer.
			case errors.Is(err, pool.ErrUnknownSite):
				g.refuse(w, http.StatusNotFound, fmt.Sprintf("no site %q is registered", site))
			case try > 0:
				g.failed.Add(1)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = fmt.Fprintf(w, "%d upstreams did not connect and no other is free\n", try)
			case errors.As(err, &un):
				w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(un.RetryAfter.Seconds())), 1)))
				g.refuse(w, http.StatusServiceUnavailable, un.Code+": "+un.Detail)
			default:
				g.refuse(w, http.StatusServiceUnavailable, "no proxy: "+err.Error())
			}
			return
		}
		start := time.Now()
		cctx, cancel := context.WithTimeout(ctx, g.connect)
		up, err := g.wire.Tunnel(cctx, l.Proxy, target)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				// The client gave up, or the gateway is stopping: nothing was
				// learnt about the upstream.
				g.pool.Release(l.ID)
				if g.stopping.Err() != nil && r.Context().Err() == nil {
					w.Header().Set("Retry-After", "5")
					g.refuse(w, http.StatusServiceUnavailable, "the gateway is stopping")
				}
				return
			}
			g.pool.Observe(l.ID, pool.Failed, 0)
			g.pool.Release(l.ID)
			tried = append(tried, l.Proxy.URL())
			if log.DebugEnabled() {
				log.Debug(ctx, "gateway: upstream did not connect", zap.String("site", site), zap.String("proxy", l.Proxy.URL()), zap.Error(err))
			}
			continue
		}
		g.carry(w, r, l, up, time.Since(start))
		return
	}
	g.failed.Add(1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = fmt.Fprintf(w, "%d upstreams did not connect\n", gatewayTries)
}

// carry answers the CONNECT and pipes bytes until both sides are done.
func (g *Gateway) carry(w http.ResponseWriter, r *http.Request, l *pool.Lease, up net.Conn, took time.Duration) {
	settle := func(o pool.Outcome) {
		g.pool.Observe(l.ID, o, took)
		g.pool.Release(l.ID)
		if o == pool.OK {
			g.ok.Add(1)
		} else {
			g.failed.Add(1)
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		g.pool.Release(l.ID)
		http.Error(w, "the connection cannot be taken over", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		g.pool.Release(l.ID)
		return
	}
	// The server's header timeout may still be set on the connection: a
	// tunnel lives by its own idle rule.
	_ = client.SetDeadline(time.Time{})
	t := &tunnel{client: client, up: up}
	// Registered before the answer, under the same lock as closing: a
	// tunnel either is in the set Shutdown closes, or is never opened.
	g.mu.Lock()
	if g.closing {
		g.mu.Unlock()
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		t.close()
		g.pool.Release(l.ID)
		g.refusedGw.Add(1)
		return
	}
	g.tunnels[t] = struct{}{}
	g.mu.Unlock()
	g.active.Add(1)
	defer func() {
		g.active.Add(-1)
		g.mu.Lock()
		delete(g.tunnels, t)
		g.mu.Unlock()
	}()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\nX-Fpc-Lease: "+l.ID+"\r\n\r\n"); err != nil {
		t.close()
		g.pool.Release(l.ID)
		return
	}
	// What the client sent behind its CONNECT (a TLS hello, with clients
	// that do not wait for the answer) is already in the server's buffer.
	if n := buf.Reader.Buffered(); n > 0 {
		head, _ := buf.Reader.Peek(n)
		if _, err := up.Write(head); err != nil {
			t.close()
			settle(pool.Failed)
			return
		}
		t.upBytes.Add(int64(n))
	}

	t.run(g.idle)
	// Bytes both ways mean the far proxy really carried the client to the
	// site. Whether the site liked the address is invisible inside TLS.
	if t.upBytes.Load() > 0 && t.downBytes.Load() > 0 {
		settle(pool.OK)
	} else {
		settle(pool.Failed)
	}
	if log.DebugEnabled() {
		log.Debug(r.Context(), "gateway: tunnel closed", zap.String("site", l.Site), zap.String("proxy", l.Proxy.URL()),
			zap.Int64("up", t.upBytes.Load()), zap.Int64("down", t.downBytes.Load()))
	}
}

// tunnel is one CONNECT being carried.
type tunnel struct {
	client, up         net.Conn
	upBytes, downBytes atomic.Int64
	last               atomic.Int64 // unix nanoseconds of the last byte either way
	closeOnce          sync.Once
}

func (t *tunnel) close() {
	t.closeOnce.Do(func() {
		_ = t.client.Close()
		_ = t.up.Close()
	})
}

// run copies both ways. A side that ends its sending is passed on as a
// half-close, so that a request-then-answer protocol finishes cleanly; an
// error, or nothing either way for idle, ends both.
func (t *tunnel) run(idle time.Duration) {
	t.last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Go(func() { t.copy(t.up, t.client, &t.upBytes) })
	wg.Go(func() { t.copy(t.client, t.up, &t.downBytes) })
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	tick := time.NewTicker(min(idle/4, 10*time.Second))
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.close()
			return
		case <-tick.C:
			if time.Since(time.Unix(0, t.last.Load())) > idle {
				t.close()
			}
		}
	}
}

func (t *tunnel) copy(dst, src net.Conn, count *atomic.Int64) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			t.last.Store(time.Now().UnixNano())
			if _, werr := dst.Write(buf[:n]); werr != nil {
				t.close()
				return
			}
			count.Add(int64(n))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// A half-close is passed on; a connection that cannot carry
				// one ends both ways.
				if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
					return
				}
			}
			t.close()
			return
		}
	}
}
