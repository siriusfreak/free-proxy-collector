package service

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
)

// loopbackFetcher reads lists from the test servers: every name under
// example.com resolves to 127.0.0.1, which it may dial (the real rule refuses
// both a loopback literal and a loopback address).
func loopbackFetcher() *textlists.Fetcher {
	return textlists.NewFetcherWith(&netguard.Dialer{
		Allow: func(a netip.Addr) bool { return a.IsLoopback() },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Connect: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
	})
}

// byName is the URL of a test server on 127.0.0.1 by a name under example.com.
func byName(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return fmt.Sprintf("http://list.example.com:%d", netip.MustParseAddrPort(srv.Listener.Addr().String()).Port())
}

// tallyOfferer takes what the feeder offers and keeps only the count, so
// that the measurement below is the feeder's own memory.
type tallyOfferer struct{ n atomic.Int64 }

func (c *tallyOfferer) OfferSources(lists [][]pool.Candidate) []pool.OfferResult {
	out := make([]pool.OfferResult, len(lists))
	for i, l := range lists {
		c.n.Add(int64(len(l)))
		out[i] = pool.OfferResult{Listed: len(l), New: len(l)}
	}
	return out
}
func (c *tallyOfferer) SourcesRead([]pool.SourceStatus, bool) {}
func (c *tallyOfferer) Forget() pool.ForgetResult             { return pool.ForgetResult{} }

// The largest group of the default sources (seven lists every
// FPC_LISTS_INTERVAL) with every list at ListLimits must stay well under the
// deployed memory limit of 512 MiB: lists are strangers' files and may all
// grow at once.
func TestRoundMemoryWithEveryListAtItsCap(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a few hundred MB")
	}
	const lists = 7
	// "a.b.c.d:port\n", public addresses, up to ListLimits (bytes or lines).
	var buf bytes.Buffer
	for i := 0; buf.Len() < int(ListLimits.MaxBytes)-32 && i < ListLimits.MaxLines; i++ {
		fmt.Fprintf(&buf, "%d.%d.%d.%d:%d\n", 45+i>>24&0x7f, i>>16&0xff, i>>8&0xff, i&0xff, 1024+i%60000)
	}
	body := buf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	port := netip.MustParseAddrPort(srv.Listener.Addr().String()).Port()
	fetcher := textlists.NewFetcherWith(&netguard.Dialer{
		Allow: func(a netip.Addr) bool { return a.IsLoopback() },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Connect: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
	})
	var sources []Source
	for i := range lists {
		l := textlists.Source{Name: fmt.Sprint("l", i), URL: fmt.Sprintf("http://list%d.example.com:%d/", i, port), Type: collection.ProxyTypeHTTP}
		sources = append(sources, Source{Name: l.Name, Kind: "list", Collect: func(ctx context.Context) ([]collection.Proxy, error) {
			return l.CollectWith(ctx, fetcher, ListLimits)
		}})
	}

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	})
	off := &tallyOfferer{}
	f := newFeeder(off)
	failed := f.round(context.Background(), sources)
	close(done)
	wg.Wait()
	if len(failed) != 0 {
		t.Fatalf("failed: %d", len(failed))
	}
	perList := off.n.Load() / lists
	grew := (peak.Load() - min(peak.Load(), base.HeapInuse)) >> 20
	t.Logf("%d lists of %d KB, %d entries each: heap peak +%d MiB", lists, len(body)>>10, perList, grew)
	if perList < int64(min(ListLimits.MaxLines, int(ListLimits.MaxBytes)/24)) {
		t.Fatalf("only %d entries per list: the lists are not at their cap", perList)
	}
	if grew > 160 {
		t.Errorf("the round took %d MiB of heap at its peak; the pod has 512 MiB in all", grew)
	}
}

// The service reads its lists through netguard: a list on a private address
// (FPC_LISTS names it, or a list redirects there) is never connected to, nor
// one in FPC_DENY.
func TestServiceListsAreGuarded(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("45.83.0.1:8080\n"))
	}))
	defer srv.Close()
	s, err := LoadSettings(envOf(map[string]string{"FPC_ALLOW_NO_TOKEN": "true", "FPC_LISTS": srv.URL + "/list", "FPC_DENY": "8.8.8.0/24"}))
	if err != nil {
		t.Fatal(err)
	}
	s.Lists = append(s.Lists, textlists.Source{Name: "denied", URL: "http://8.8.8.8:1/list"})
	for _, g := range sourcesByInterval(s) {
		for _, src := range g {
			if got, err := src.Collect(context.Background()); err == nil || len(got) != 0 {
				t.Errorf("%s: read %v", src.Name, got)
			} else if !netguard.IsRefusal(err) && !strings.Contains(err.Error(), "not a public address") {
				t.Errorf("%s: %v, want the rule's refusal", src.Name, err)
			}
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the list on 127.0.0.1 was read %d times", hits.Load())
	}
}
