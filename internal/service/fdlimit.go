// The descriptor budget of the service: what it may hold open at once, checked
// against the limit of open files, and a listener that keeps the API within it.

package service

import (
	"context"
	"net"
	"sync"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// The process must never run out of descriptors: a check that fails with
// EMFILE says nothing about the proxy, and a full table also stops the API
// from accepting its callers. Everything that opens sockets is bounded:
//
//   - liveness checks: FPC_LIVENESS_CONCURRENCY, one socket each;
//   - probes: pool.DefaultProbeConcurrency over all sites together;
//   - the gateway: gatewayMaxTunnels tunnels, two sockets each;
//   - the API: apiMaxConns connections (limitListener).
//
// Go raises the soft limit of open files to the hard one at start (since
// 1.19, on Linux and macOS). Run checks that the sum fits under what is left
// and lowers the liveness checks, the largest part that can wait, when not.
//
// The "[Errno 24] Too many open files" answers seen on 2026-12-27 are the
// words of Python proxies about their own tables, passed on in a 502; they
// count against those proxies, as any other failure.

const (
	// apiMaxConns bounds the API's open connections. A caller waits for a
	// lease up to a minute on its connection; a busy client keeps a few dozen.
	apiMaxConns = 1024
	// fdReserve is left for the state file, the lists, DNS, logs and the
	// runtime.
	fdReserve = 128
	// minLivenessConc is the least the liveness checks are lowered to.
	minLivenessConc = 10
)

// fdBudget is how many descriptors the service may hold at once with these
// numbers of checks and probes.
func fdBudget(livenessConc, probeConc int, gateway bool) int {
	n := livenessConc + probeConc + apiMaxConns + fdReserve
	if gateway {
		n += 2 * gatewayMaxTunnels
	}
	return n
}

// fitLiveness returns the liveness concurrency that fits under limit, at
// least minLivenessConc, and whether it had to be lowered.
func fitLiveness(limit uint64, livenessConc, probeConc int, gateway bool) (int, bool) {
	need := fdBudget(livenessConc, probeConc, gateway)
	if uint64(need) <= limit {
		return livenessConc, false
	}
	over := need - int(min(limit, uint64(need)))
	return max(livenessConc-over, minLivenessConc), true
}

// checkFileLimit logs the budget against the limit and returns the liveness
// concurrency to run with.
func checkFileLimit(ctx context.Context, livenessConc, probeConc int, gateway bool) int {
	limit, ok := openFileLimit()
	if !ok {
		return livenessConc
	}
	conc, lowered := fitLiveness(limit, livenessConc, probeConc, gateway)
	if lowered {
		log.Warn(ctx, "the limit of open files is below what the service may hold at once; liveness checks are lowered "+
			"(raise the limit, e.g. ulimit -n, to run them all)",
			zap.Uint64("limit", limit), zap.Int("budget", fdBudget(livenessConc, probeConc, gateway)),
			zap.Int("liveness_concurrency", conc), zap.Int("asked", livenessConc))
		if uint64(fdBudget(conc, probeConc, gateway)) > limit {
			log.Warn(ctx, "even so the budget is over the limit: expect EMFILE under full load",
				zap.Uint64("limit", limit), zap.Int("budget", fdBudget(conc, probeConc, gateway)))
		}
	} else {
		log.Info(ctx, "open files", zap.Uint64("limit", limit), zap.Int("budget", fdBudget(conc, probeConc, gateway)))
	}
	return conc
}

// limitListener accepts at most n connections at a time: past that, the
// kernel's backlog holds the callers instead of the process opening sockets
// it has no room for.
type limitListener struct {
	net.Listener
	slots chan struct{}
}

func newLimitListener(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, slots: make(chan struct{}, n)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.slots }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
