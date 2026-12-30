package service

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

func TestCandidates(t *testing.T) {
	got := Candidates([]collection.Proxy{
		{IP: net.ParseIP("45.83.0.1"), Port: 8080, Type: collection.ProxyTypeHTTP},
		{IP: net.ParseIP("45.83.0.2"), Port: 3128, Type: collection.ProxyTypeHTTPS},
		{IP: net.ParseIP("45.83.0.3"), Port: 1080, Type: collection.ProxyTypeSOCKS5},
		{IP: net.ParseIP("45.83.0.4"), Port: 1080, Type: collection.ProxyTypeSOCKS4},
		{IP: nil, Port: 80},
		{IP: net.ParseIP("45.83.0.5"), Port: 0},
	})
	want := []string{"http://45.83.0.1:8080", "http://45.83.0.2:3128", "socks5://45.83.0.3:1080", "socks4://45.83.0.4:1080"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i, c := range got {
		if c.URL() != want[i] {
			t.Errorf("%d: %s, want %s", i, c.URL(), want[i])
		}
	}
}

func TestReadResFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "res.json")
	// Exactly what the one-shot command writes.
	content := `[{"ip":"107.189.11.28","port":7443,"type":"socks5","url":"socks5://107.189.11.28:7443","anonymousLevel":"transparent","country":""},` +
		`{"ip":"141.94.22.37","port":3128,"type":"http","url":"http://141.94.22.37:3128","anonymousLevel":"transparent","country":""},` +
		`{"ip":"not an ip","port":1}]`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadResFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c := Candidates(got)
	if len(c) != 2 || c[0].URL() != "socks5://107.189.11.28:7443" || c[1].URL() != "http://141.94.22.37:3128" {
		t.Errorf("%v", c)
	}
	if err := os.WriteFile(path, []byte(`{"not":"a list"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResFile(path); err == nil {
		t.Error("an object is not a res.json")
	}
}

// fakeOfferer records what the feeder offers.
type fakeOfferer struct {
	mu       sync.Mutex
	offered  []pool.Candidate
	statuses []pool.SourceStatus
	ok       bool
	forgets  int
}

func (f *fakeOfferer) OfferSources(lists [][]pool.Candidate) []pool.OfferResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []pool.OfferResult
	for _, list := range lists {
		f.offered = append(f.offered, list...)
		res := pool.OfferResult{Listed: len(list)}
		for _, c := range list {
			if c.Scheme.Valid() {
				res.New++
			} else {
				res.Unsupported++
			}
		}
		out = append(out, res)
	}
	return out
}

func (f *fakeOfferer) SourcesRead(st []pool.SourceStatus, ok bool) {
	f.mu.Lock()
	f.statuses, f.ok = st, ok
	f.mu.Unlock()
}

func (f *fakeOfferer) Forget() pool.ForgetResult { f.forgets++; return pool.ForgetResult{} }

func TestFeederRound(t *testing.T) {
	o := &fakeOfferer{}
	f := newFeeder(o)
	good := Source{Name: "good", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
		return []collection.Proxy{
			{IP: net.ParseIP("45.83.0.1"), Port: 8080},
			{IP: net.ParseIP("45.83.0.4"), Port: 1080, Type: collection.ProxyTypeSOCKS4},
		}, nil
	}}
	bad := Source{Name: "bad", Kind: "list", Collect: func(context.Context) ([]collection.Proxy, error) {
		return nil, errors.New("HTTP 503")
	}}
	f.round(context.Background(), []Source{good, bad})
	if !o.ok || o.forgets != 1 || len(o.offered) != 2 || o.offered[0].Scheme != wire.HTTP {
		t.Fatalf("%+v", o)
	}
	if len(o.statuses) != 2 {
		t.Fatalf("%+v", o.statuses)
	}
	if st := o.statuses[0]; st.Name != "good" || st.Listed != 2 || st.New != 1 || st.Dropped != 1 || st.Error != "" {
		t.Errorf("good: %+v", st)
	}
	if st := o.statuses[1]; st.Name != "bad" || st.Error != "HTTP 503" {
		t.Errorf("bad: %+v", st)
	}

	// Nothing read at all: the pool is told so.
	f.round(context.Background(), []Source{bad})
	if o.ok {
		t.Error("a round without any source read is not ok")
	}
	if len(o.statuses) != 2 {
		t.Errorf("the statuses of every source are kept: %+v", o.statuses)
	}
}
