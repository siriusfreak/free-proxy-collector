package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
)

// C2: lists that cannot be read at the start are tried again soon, not
// after the whole interval.
func TestFeederRetriesAFailedSourceSoon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &fakeOfferer{}
		f := newFeeder(o)
		var reads atomic.Int32
		flaky := Source{Name: "flaky", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
			if reads.Add(1) == 1 {
				return nil, errors.New("no route to host")
			}
			return []collection.Proxy{{IP: net.ParseIP("45.83.0.1"), Port: 8080}}, nil
		}}
		steady := Source{Name: "steady", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
			return []collection.Proxy{{IP: net.ParseIP("45.83.0.2"), Port: 8080}}, nil
		}}
		var steadyReads atomic.Int32
		steadyCounted := steady
		steadyCounted.Collect = func(ctx context.Context) ([]collection.Proxy, error) {
			steadyReads.Add(1)
			return steady.Collect(ctx)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); f.loop(ctx, []Source{flaky, steadyCounted}, 30*time.Minute) }()
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := reads.Load(); n != 2 {
			t.Errorf("the failed source was read %d times in the first minute, want 2", n)
		}
		if n := steadyReads.Load(); n != 1 {
			t.Errorf("the working source was read %d times, want once: only what failed is tried again", n)
		}
		o.mu.Lock()
		offered := len(o.offered)
		o.mu.Unlock()
		if offered != 2 {
			t.Errorf("offered %d, want both lists", offered)
		}
		// Afterwards the ordinary schedule: nothing more until the interval.
		time.Sleep(25 * time.Minute)
		synctest.Wait()
		if n := reads.Load(); n != 2 {
			t.Errorf("read %d times before the interval", n)
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if n, m := reads.Load(), steadyReads.Load(); n != 3 || m != 2 {
			t.Errorf("after the interval: flaky %d, steady %d reads; want 3 and 2", n, m)
		}
		cancel()
		<-done
	})
}

// C2: a source that fails for good backs off up to the interval.
func TestFeederBackoffGrowsToTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFeeder(&fakeOfferer{})
		var mu sync.Mutex
		var at []time.Duration
		start := time.Now()
		down := Source{Name: "down", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
			mu.Lock()
			at = append(at, time.Since(start))
			mu.Unlock()
			return nil, errors.New("down")
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); f.loop(ctx, []Source{down}, 10*time.Minute) }()
		time.Sleep(41 * time.Minute)
		cancel()
		<-done
		want := []time.Duration{0, 30 * time.Second, 90 * time.Second, 210 * time.Second, 450 * time.Second,
			930 * time.Second, 1530 * time.Second, 2130 * time.Second}
		if fmt.Sprint(at) != fmt.Sprint(want) {
			t.Errorf("reads at %v, want %v", at, want)
		}
	})
}

// C2: part of a list that came with a read error is offered all the same,
// and the source is tried again.
func TestFeederOffersAPartialList(t *testing.T) {
	o := &fakeOfferer{}
	f := newFeeder(o)
	part := Source{Name: "part", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
		return []collection.Proxy{{IP: net.ParseIP("45.83.0.1"), Port: 8080}}, errors.New("unexpected EOF")
	}}
	failed := f.round(context.Background(), []Source{part})
	if len(o.offered) != 1 || !o.ok {
		t.Errorf("offered %d, ok %v: the part that was read counts", len(o.offered), o.ok)
	}
	if len(failed) != 1 || o.statuses[0].Error == "" {
		t.Errorf("failed %v, status %+v: the source is still tried again", failed, o.statuses[0])
	}
}

// S1: a list is read up to its bounds, and what was read is kept.
func TestListLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := range 1000 {
			fmt.Fprintf(w, "45.83.%d.%d:8080\n", i/250, i%250+1)
		}
	}))
	defer srv.Close()
	src := textlists.Source{Name: "big", URL: byName(t, srv)}
	f := loopbackFetcher()
	all, err := src.CollectWith(context.Background(), f, textlists.Limits{})
	if err != nil || len(all) != 1000 {
		t.Fatalf("unbounded: %d, %v", len(all), err)
	}
	got, err := src.CollectWith(context.Background(), f, textlists.Limits{MaxLines: 100})
	if !errors.Is(err, textlists.ErrTooLarge) || len(got) != 100 {
		t.Errorf("lines: %d, %v", len(got), err)
	}
	// 1000 bytes end in the middle of line 72 ("45.83.0.72:80" of
	// "45.83.0.72:8080"): that line is not taken.
	got, err = src.CollectWith(context.Background(), f, textlists.Limits{MaxBytes: 1000})
	if !errors.Is(err, textlists.ErrTooLarge) {
		t.Fatalf("bytes: %v", err)
	}
	for _, p := range got {
		if p.Port != 8080 {
			t.Errorf("a cut line was taken: %s:%d", p.IP, p.Port)
		}
	}
	if len(got) < 60 {
		t.Errorf("only %d of the lines within the bound", len(got))
	}
}

// C3, S7: HEAD on /v1/proxy takes no lease.
func TestHeadTakesNoLease(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.register("shop", shop(func(m map[string]any) { m["per_proxy_hour"] = 1 }))
	for i := range 2 {
		if status, hdr, _ := e.call(http.MethodHead, "/v1/proxy?site=shop", nil); status != http.StatusMethodNotAllowed || hdr.Get("Allow") != http.MethodGet {
			t.Errorf("HEAD %d: %d, Allow %q", i, status, hdr.Get("Allow"))
		}
	}
	v, _ := e.pool.Site("shop")
	if v.Numbers.LeasesLastHour != 0 {
		t.Errorf("leases_last_hour = %d after HEADs", v.Numbers.LeasesLastHour)
	}
	if status, _, raw := e.call(http.MethodGet, "/v1/proxy?site=shop", nil); status != http.StatusOK {
		t.Errorf("GET after HEADs: %d %s", status, raw)
	}
	// HEAD stays fine where it changes nothing.
	if status, _, _ := e.call(http.MethodHead, "/v1/stats", nil); status != http.StatusOK {
		t.Errorf("HEAD /v1/stats: %d", status)
	}
}
