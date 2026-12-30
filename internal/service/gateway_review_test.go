package service

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// fakeLeaser hands out one fixed proxy, or blocks every Lease until its
// context ends when block is set.
type fakeLeaser struct {
	proxy wire.Proxy
	block bool

	mu       sync.Mutex
	waiting  int
	observed []pool.Outcome
	released int
}

func (f *fakeLeaser) Lease(ctx context.Context, _ pool.LeaseRequest) (*pool.Lease, error) {
	if f.block {
		f.mu.Lock()
		f.waiting++
		f.mu.Unlock()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &pool.Lease{ID: "L1", Proxy: f.proxy, Dial: f.proxy.Addr.String()}, nil
}

func (f *fakeLeaser) Observe(_ string, o pool.Outcome, _ time.Duration) {
	f.mu.Lock()
	f.observed = append(f.observed, o)
	f.mu.Unlock()
}

func (f *fakeLeaser) Release(string) {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
}

func (f *fakeLeaser) count() (waiting int, observed []pool.Outcome) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waiting, append([]pool.Outcome(nil), f.observed...)
}

func startGateway(t *testing.T, e *env, l Leaser, edit func(*Gateway)) (*Gateway, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := NewGateway(l, e.wire, netguard.New(nil), ln.Addr().String())
	if edit != nil {
		edit(g)
	}
	go func() { _ = g.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		g.Shutdown(ctx)
	})
	return g, ln.Addr().String()
}

// connect opens a CONNECT through the gateway at addr and returns the
// connection, its reader and the answer.
func connect(t *testing.T, addr, target string) (net.Conn, *bufio.Reader, *http.Response, error) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	return conn, br, resp, err
}

// C6: a client that half-closes after its request still gets the answer
// through a SOCKS5 upstream, and the tunnel counts as a success.
func TestGatewayHalfCloseThroughSOCKS5(t *testing.T) {
	e := newEnv(t, envOptions{})
	socks := e.proxies[1]
	f := &fakeLeaser{proxy: wire.Proxy{Scheme: wire.SOCKS5, Addr: netip.MustParseAddrPort(socks.Public)}}
	_, addr := startGateway(t, e, f, nil)
	conn, br, resp, err := connect(t, addr, "plain.example:80")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %+v", err, resp)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: plain.example\r\n\r\n")
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	answer, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no answer after the half-close: %v", err)
	}
	body, _ := io.ReadAll(answer.Body)
	if string(body) != "plain hello" {
		t.Errorf("body %q", body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, obs := f.count(); len(obs) == 1 {
			if obs[0] != pool.OK {
				t.Errorf("the tunnel was scored %v, want ok", obs[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the tunnel was never scored")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// C4, S2: Shutdown ends the CONNECTs waiting for a lease at once, and no
// tunnel opens after it.
func TestGatewayShutdownEndsWaitingConnects(t *testing.T) {
	e := newEnv(t, envOptions{})
	f := &fakeLeaser{block: true}
	g, addr := startGateway(t, e, f, nil)
	type got struct {
		resp *http.Response
		err  error
	}
	answer := make(chan got, 1)
	go func() {
		_, _, resp, err := connect(t, addr, "site.example:443")
		answer <- got{resp, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if w, _ := f.count(); w == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the CONNECT never asked for a lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	g.Shutdown(ctx)
	if took := time.Since(start); took > time.Second {
		t.Errorf("Shutdown took %s with a CONNECT waiting for a lease", took)
	}
	a := <-answer
	if a.err != nil || a.resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the waiting CONNECT got %v %+v, want 503", a.err, a.resp)
	}
	// A handler that comes in after Shutdown began is not admitted.
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, "http://site.example:443", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("after Shutdown: %d", rec.Code)
	}
	if g.Stats().Active != 0 {
		t.Errorf("active tunnels after Shutdown: %d", g.Stats().Active)
	}
}

// S4: CONNECTs still waiting for a proxy count toward the bound.
func TestGatewayBoundsPendingConnects(t *testing.T) {
	e := newEnv(t, envOptions{})
	f := &fakeLeaser{block: true}
	_, addr := startGateway(t, e, f, func(g *Gateway) { g.slots = make(chan struct{}, 2) })
	for range 2 {
		go func() { _, _, _, _ = connect(t, addr, "site.example:443") }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if w, _ := f.count(); w == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the two CONNECTs never asked for a lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _, resp, err := connect(t, addr, "site.example:443")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("a third CONNECT: %v %+v, want 503 with Retry-After", err, resp)
	}
	if w, _ := f.count(); w != 2 {
		t.Errorf("the third CONNECT asked for a lease too")
	}
}
