package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Source is one place candidates come from.
type Source struct {
	Name    string
	Kind    string // "list", "file" or "captcha"
	Collect func(ctx context.Context) ([]collection.Proxy, error)
}

// Offerer is the part of the pool the feeder uses.
type Offerer interface {
	OfferSources([][]pool.Candidate) []pool.OfferResult
	SourcesRead(status []pool.SourceStatus, ok bool)
	Forget() pool.ForgetResult
}

// feeder reads the sources on their schedules and offers what they name.
type feeder struct {
	pool Offerer
	// retryMin is the first wait before a source that could not be read is
	// tried again; it doubles with every failure up to the interval.
	retryMin time.Duration

	mu     sync.Mutex
	status map[string]pool.SourceStatus // by kind/name, the last reading of each
	order  []string
}

func newFeeder(p Offerer) *feeder {
	return &feeder{pool: p, retryMin: defaultSourceRetry, status: map[string]pool.SourceStatus{}}
}

// defaultSourceRetry is the first wait after a source failed.
const defaultSourceRetry = 30 * time.Second

// loop reads the sources at once and then every interval, until ctx ends.
// The interval runs from the start of a reading, not from its end: a slow
// list must not push every later reading back. A source that could not be
// read is tried again soon, 30 s and twice as long with every further failure
// up to the interval: at the start of a fresh pod the network may not be up
// yet, and waiting the whole interval would leave the pool empty and unready
// for it.
func (f *feeder) loop(ctx context.Context, sources []Source, interval time.Duration) {
	f.loopFrom(ctx, sources, interval, f.retryMin, 0)
}

// loopFrom is loop with a first wait after a failure of its own and a delay
// before the first reading (the captcha collectors: a run costs money, and a
// restart must not start one early).
func (f *feeder) loopFrom(ctx context.Context, sources []Source, interval, retryMin, first time.Duration) {
	if len(sources) == 0 {
		return
	}
	if first > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(first):
		}
	}
	retry := min(retryMin, interval)
	pending := sources
	next := time.Now()
	for {
		start := time.Now()
		failed := f.round(ctx, pending)
		if len(pending) == len(sources) {
			// A full reading sets the timetable; the retries of the failed
			// ones in between do not move it.
			next = start.Add(interval)
		}
		wait := max(time.Until(next), 0)
		pending = sources
		if len(failed) > 0 && retry < interval {
			if retry < wait {
				wait, pending = retry, failed
			}
			retry = min(retry*2, interval)
		} else if len(failed) == 0 {
			retry = min(retryMin, interval)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// roundParallel is how many sources of one round are read at the same time.
// Each list may be up to ListLimits big, and a parsed list takes several times
// its size in memory until it is turned into candidates; reading every list
// of a group at once would hold all of them at the peak.
const roundParallel = 3

// round reads every source once, a few at a time, offers what they named and
// tells the pool how the reading went. A source's proxies are turned into
// candidates as soon as it is read, and only those are kept.
//
// It returns the sources that failed, those that returned part of a list with
// an error among them; that part is offered all the same.
func (f *feeder) round(ctx context.Context, sources []Source) (failed []Source) {
	type got struct {
		src    Source
		cands  []pool.Candidate
		listed int // what the source named, before Candidates
		err    error
		at     time.Time
	}
	results := make([]got, len(sources))
	sem := make(chan struct{}, roundParallel)
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = got{src: src, err: ctx.Err(), at: time.Now()}
				return
			}
			defer func() { <-sem }()
			proxies, err := src.Collect(ctx)
			results[i] = got{src: src, cands: Candidates(proxies), listed: len(proxies), err: err, at: time.Now()}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	ok := false
	total, fresh, back, replaced, overCap, waiting := 0, 0, 0, 0, 0, 0
	var lists [][]pool.Candidate
	var read []int // index into results of every list offered
	for i := range results {
		r := &results[i]
		if r.err != nil && r.listed == 0 {
			continue
		}
		lists = append(lists, r.cands)
		r.cands = nil // the pool's copy is what stays
		read = append(read, i)
	}
	// Forget first: the places it frees under the cap go to this reading's
	// newcomers at once, not half an hour later.
	forgot := f.pool.Forget()
	offered := f.pool.OfferSources(lists)
	byResult := map[int]pool.OfferResult{}
	for k, i := range read {
		byResult[i] = offered[k]
	}
	for i, r := range results {
		st := pool.SourceStatus{Name: r.src.Name, Kind: r.src.Kind, ReadAt: r.at}
		if r.err != nil {
			failed = append(failed, r.src)
			st.Error = r.err.Error()
		}
		if r.err != nil && r.listed == 0 {
			log.Warn(ctx, "source could not be read", zap.String("source", r.src.Name), zap.String("kind", r.src.Kind), zap.Error(r.err))
		} else {
			if r.err != nil {
				log.Warn(ctx, "source read in part", zap.String("source", r.src.Name), zap.String("kind", r.src.Kind),
					zap.Int("listed", r.listed), zap.Error(r.err))
			}
			ok = true
			res := byResult[i]
			// What the collector skipped itself (no address, port 0) is
			// dropped too.
			res.Listed = r.listed
			st.Listed, st.New = res.Listed, res.New
			st.Dropped = res.NotPublic + res.Unsupported + res.OverCap
			st.Back, st.Waiting, st.Replaced = res.Back, res.Waiting, res.Replaced
			total += res.Listed
			fresh += res.New
			back += res.Back
			replaced += res.Replaced
			overCap += res.OverCap
			waiting += res.Waiting
			log.Info(ctx, "source read", zap.String("source", r.src.Name), zap.String("kind", r.src.Kind),
				zap.Int("listed", res.Listed), zap.Int("new", res.New), zap.Int("known", res.Known), zap.Int("back", res.Back),
				zap.Int("replaced", res.Replaced), zap.Int("not_public", res.NotPublic), zap.Int("unsupported", res.Unsupported),
				zap.Int("over_cap", res.OverCap), zap.Int("waiting", res.Waiting))
		}
		f.record(st)
	}
	f.pool.SourcesRead(f.statuses(), ok)
	log.Info(ctx, "sources round", zap.Int("sources", len(sources)), zap.Bool("any_read", ok),
		zap.Int("failed", len(failed)), zap.Int("listed", total), zap.Int("new", fresh), zap.Int("back", back),
		zap.Int("replaced", replaced), zap.Int("over_cap", overCap), zap.Int("waiting", waiting),
		zap.Int("forgotten_unlisted", forgot.Unlisted), zap.Int("put_outside_dead", forgot.Dead),
		zap.Int("forgotten_outside", forgot.Outside))
	return failed
}

func (f *feeder) record(st pool.SourceStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := st.Kind + "/" + st.Name
	if _, ok := f.status[key]; !ok {
		f.order = append(f.order, key)
	}
	f.status[key] = st
}

func (f *feeder) statuses() []pool.SourceStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]pool.SourceStatus, 0, len(f.order))
	for _, k := range f.order {
		out = append(out, f.status[k])
	}
	return out
}

// Candidates turns collected proxies into what the pool takes. An "https"
// proxy of the lists is one that speaks CONNECT, which is what "http" means
// to the pool; SOCKS4 is passed on as such and counted as unsupported.
func Candidates(list []collection.Proxy) []pool.Candidate {
	out := make([]pool.Candidate, 0, len(list))
	for _, p := range list {
		a, ok := netip.AddrFromSlice(p.IP)
		if !ok || p.Port <= 0 || p.Port > 65535 {
			continue
		}
		scheme := wire.HTTP
		switch p.Type {
		case collection.ProxyTypeSOCKS5:
			scheme = wire.SOCKS5
		case collection.ProxyTypeSOCKS4:
			scheme = wire.Scheme("socks4")
		}
		out = append(out, pool.Candidate{Scheme: scheme, Addr: netip.AddrPortFrom(a.Unmap(), uint16(p.Port))})
	}
	return out
}

// maxImportBytes bounds FPC_FILE: res.json of the whole lists is about 2 MB.
const maxImportBytes = 64 << 20

// FileSource reads a JSON file in the shape of res.json. It is read again
// with every round of the lists, so a program that rewrites it feeds the
// pool.
func FileSource(path string) Source {
	return Source{Name: path, Kind: "file", Collect: func(context.Context) ([]collection.Proxy, error) {
		return ReadResFile(path)
	}}
}

// resEntry is one element of res.json as the one-shot command writes it.
type resEntry struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	Type string `json:"type"`
}

// ReadResFile reads a res.json.
func ReadResFile(path string) ([]collection.Proxy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxImportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImportBytes {
		return nil, fmt.Errorf("%s is over %d bytes", path, maxImportBytes)
	}
	var entries []resEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("%s is not a JSON array of proxies like res.json: %w", path, err)
	}
	out := make([]collection.Proxy, 0, len(entries))
	for _, e := range entries {
		a, err := netip.ParseAddr(e.IP)
		if err != nil || e.Port <= 0 || e.Port > 65535 {
			continue
		}
		out = append(out, collection.Proxy{IP: a.AsSlice(), Port: e.Port, Type: collection.ParseProxyType(e.Type)})
	}
	if len(entries) > 0 && len(out) == 0 {
		return nil, errors.New("no entry with an ip and a port")
	}
	return out, nil
}
