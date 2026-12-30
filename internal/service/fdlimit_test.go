// Tests of the descriptor budget and of the API's connection limit.

package service

import (
	"net"
	"testing"
	"time"
)

func TestFitLiveness(t *testing.T) {
	full := fdBudget(150, 120, true)
	if conc, lowered := fitLiveness(uint64(full), 150, 120, true); conc != 150 || lowered {
		t.Errorf("at the budget: %d, %v", conc, lowered)
	}
	if conc, lowered := fitLiveness(1<<20, 150, 120, true); conc != 150 || lowered {
		t.Errorf("a container's limit: %d, %v", conc, lowered)
	}
	if conc, lowered := fitLiveness(uint64(full-100), 150, 120, true); conc != 50 || !lowered {
		t.Errorf("100 short: %d, %v; want 50", conc, lowered)
	}
	// macOS starts shells with 256: the floor stays, and the warning says so.
	if conc, lowered := fitLiveness(256, 150, 120, true); conc != minLivenessConc || !lowered {
		t.Errorf("256: %d, %v", conc, lowered)
	}
	if fdBudget(150, 120, false) != full-2*gatewayMaxTunnels {
		t.Error("the gateway's tunnels are counted only with a gateway")
	}
}

func TestOpenFileLimitIsRead(t *testing.T) {
	limit, ok := openFileLimit()
	if !ok || limit == 0 {
		t.Skipf("no limit of open files here: %d, %v", limit, ok)
	}
	t.Logf("soft limit of open files: %d, budget with a gateway %d", limit, fdBudget(150, 120, true))
}

func TestLimitListenerHoldsTheNextCaller(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(inner, 1)
	defer ln.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := dial()
	defer a.Close()
	first := <-accepted
	b := dial()
	defer b.Close()
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted while the first is open")
	case <-time.After(200 * time.Millisecond):
	}
	_ = first.Close()
	_ = first.Close() // a second Close frees nothing more
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the second connection was not accepted after the first closed")
	}
}
