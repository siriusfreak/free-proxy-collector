package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// How long the parts get to finish when the service stops. Kubernetes gives
// 30 s between SIGTERM and SIGKILL; the state must be on disk before that.
const (
	apiDrain     = 10 * time.Second
	gatewayDrain = 8 * time.Second
)

// Run is the service: it returns when ctx ends (SIGTERM) and everything is
// stopped and saved, or when a listener cannot be opened.
func Run(ctx context.Context, s Settings) error {
	guard := netguard.New(s.Deny)
	w, err := wire.New(wire.Config{NAT64: s.NAT64, Guard: guard})
	if err != nil {
		return fmt.Errorf("FPC_NAT64_PREFIX: %w", err)
	}
	plan, err := planCaptcha(ctx, s)
	if err != nil {
		return fmt.Errorf("--config: %w", err)
	}
	var runner *captchaRunner
	var captcha []Source
	if len(plan.collectors) > 0 {
		if runner, err = newCaptchaRunner(plan, s, guard); err != nil {
			return err
		}
		if runner.reason == "" {
			captcha = runner.sources()
		} else {
			log.Warn(ctx, "the captcha collectors cannot run here; the service runs on the lists", zap.Strings("collectors", plan.collectors),
				zap.String("reason", runner.reason))
		}
	}
	livenessConc := checkFileLimit(ctx, s.LivenessConc, pool.DefaultProbeConcurrency, s.GatewayListen != "")
	p, err := pool.New(pool.Config{
		Sender:              w,
		Guard:               guard,
		DialAddr:            w.DialAddr,
		LivenessURL:         s.LivenessURL,
		LiveInterval:        s.LiveInterval,
		DeadInterval:        s.DeadInterval,
		ForgetAfter:         forgetAfter(s, len(captcha) > 0),
		LivenessConcurrency: livenessConc,
		ValidateConcurrency: s.ValidateConc,
		ProbeConcurrency:    pool.DefaultProbeConcurrency,
		MaxCandidates:       s.MaxCandidates,
	})
	if err != nil {
		return err
	}
	if s.StateFile != "" {
		if err := restoreState(ctx, p, s.StateFile); err != nil {
			return err
		}
	}

	if s.File != "" {
		if _, err := os.Stat(s.File); err != nil {
			return fmt.Errorf("FPC_FILE: %w", err)
		}
	}
	byInterval := sourcesByInterval(s)
	intervals := slices.Sorted(maps.Keys(byInterval))
	if len(byInterval)+len(captcha) == 0 {
		log.Warn(ctx, "no source of candidates: FPC_LISTS=none, no FPC_FILE and no captcha collectors; the pool lives on its state file only")
	}

	apiLn, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return fmt.Errorf("FPC_LISTEN: %w", err)
	}
	var gw *Gateway
	var gwLn net.Listener
	if s.GatewayListen != "" {
		if gwLn, err = net.Listen("tcp", s.GatewayListen); err != nil {
			_ = apiLn.Close()
			return fmt.Errorf("FPC_GATEWAY_LISTEN: %w", err)
		}
		gw = NewGateway(p, w, guard, gwLn.Addr().String())
	}

	stopping, stop := context.WithCancel(context.Background())
	defer stop()
	var gwStats func() *GatewayStats
	if gw != nil {
		gwStats = gw.Stats
	}
	api := NewAPI(p, s.APIToken, gwStats, stopping)
	if runner != nil {
		api.captcha = runner.status
	}
	srv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// A lease may wait up to a minute for its site's pace.
		WriteTimeout: pool.MaxWait + 15*time.Second,
		IdleTimeout:  2 * time.Minute,
	}

	serveErr := make(chan error, 2)
	go func() {
		if err := srv.Serve(newLimitListener(apiLn, apiMaxConns)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- fmt.Errorf("API: %w", err)
		}
	}()
	if gw != nil {
		go func() {
			if err := gw.Serve(gwLn); err != nil {
				serveErr <- fmt.Errorf("gateway: %w", err)
			}
		}()
	}
	gwAddr := ""
	if gwLn != nil {
		gwAddr = gwLn.Addr().String()
	}
	log.Info(ctx, "serving", zap.String("api", apiLn.Addr().String()), zap.String("gateway", gwAddr),
		zap.Bool("token", s.APIToken != ""), zap.String("state_file", s.StateFile), zap.Int("lists", len(s.Lists)),
		zap.String("file", s.File), zap.Int("captcha_collectors", len(captcha)), zap.Int("captcha_daily", s.CaptchaDaily),
		zap.String("nat64", prefixString(s)),
		zap.Int("max_candidates", s.MaxCandidates), zap.String("liveness_url", s.LivenessURL))

	poolCtx, stopPool := context.WithCancel(context.Background())
	defer stopPool()
	var bg sync.WaitGroup
	bg.Go(func() { p.Run(poolCtx) })
	f := newFeeder(p)
	if runner != nil && runner.reason != "" {
		// Shown in /v1/stats and the metrics as unavailable, never run.
		for _, src := range runner.sources() {
			f.record(pool.SourceStatus{Name: src.Name, Kind: src.Kind, Error: runner.reason})
		}
		p.SourcesRead(f.statuses(), false)
	}
	for _, iv := range intervals {
		bg.Go(func() { f.loop(poolCtx, byInterval[iv], iv) })
	}
	if len(captcha) > 0 {
		// A loop of their own: a run takes minutes and must never hold
		// the lists up.
		first := runner.firstWait(time.Now())
		if first > 0 {
			log.Info(ctx, "captcha collectors: the last run was recent, the next waits", zap.Duration("wait", first))
		}
		bg.Go(func() { f.loopFrom(poolCtx, captcha, s.CaptchaInterval, captchaRetry, first) })
	}
	if s.StateFile != "" {
		bg.Go(func() { saveLoop(poolCtx, p, s.StateFile, s.SaveInterval) })
	}

	var runErr error
	select {
	case <-ctx.Done():
		log.Info(ctx, "stopping")
	case runErr = <-serveErr:
		log.Error(ctx, "a listener failed, stopping", zap.Error(runErr))
	}

	// Stop taking calls first and let those in flight end: callers waiting
	// for a proxy are answered at once. Then the gateway's tunnels, then the
	// pool, so that every lease is settled before the state is written.
	stop()
	dctx, cancel := context.WithTimeout(context.Background(), apiDrain)
	if err := srv.Shutdown(dctx); err != nil {
		_ = srv.Close()
	}
	cancel()
	if gw != nil {
		gctx, cancel := context.WithTimeout(context.Background(), gatewayDrain)
		gw.Shutdown(gctx)
		cancel()
	}
	stopPool()
	bg.Wait()
	if s.StateFile != "" {
		if err := pool.SaveFile(s.StateFile, p.Snapshot()); err != nil {
			log.Error(ctx, "the state could not be saved at shutdown", zap.String("file", s.StateFile), zap.Error(err))
			if runErr == nil {
				runErr = fmt.Errorf("FPC_STATE_FILE: %w", err)
			}
		} else {
			log.Info(ctx, "state saved", zap.String("file", s.StateFile))
		}
	}
	log.Info(ctx, "stopped")
	return runErr
}

// sourcesByInterval puts the lists and the file into groups that are read
// together: a list with an interval of its own on that timetable, the rest
// and the file every FPC_LISTS_INTERVAL.
func sourcesByInterval(s Settings) map[time.Duration][]Source {
	out := map[time.Duration][]Source{}
	// The lists are read only from public addresses, their redirects
	// included: the same rule as for the proxies and the browser.
	fetcher := textlists.NewFetcher(netguard.New(s.Deny), s.NAT64)
	for _, l := range s.Lists {
		iv := listInterval(s, l)
		out[iv] = append(out[iv], Source{Name: l.Name, Kind: "list", Collect: func(ctx context.Context) ([]collection.Proxy, error) {
			return l.CollectWith(ctx, fetcher, ListLimits)
		}})
	}
	if s.File != "" {
		out[s.ListsInterval] = append(out[s.ListsInterval], FileSource(s.File))
	}
	return out
}

// listInterval is how often a list is read: its own interval, or
// FPC_LISTS_INTERVAL for one without.
func listInterval(s Settings, l textlists.Source) time.Duration {
	if l.Interval > 0 {
		return l.Interval
	}
	return s.ListsInterval
}

// forgetAfter is how long an address no source names and that is not alive
// stays: three readings of the slowest list, at least an hour, at most a day.
// The captcha collectors are read far more seldom, and what they found must
// not be dropped between two of their readings.
func forgetAfter(s Settings, captcha bool) time.Duration {
	slowest := s.ListsInterval
	for _, l := range s.Lists {
		slowest = max(slowest, listInterval(s, l))
	}
	d := min(max(3*slowest, time.Hour), 24*time.Hour)
	if captcha {
		d = max(d, s.CaptchaInterval+s.ListsInterval)
	}
	return d
}

func prefixString(s Settings) string {
	if !s.NAT64.IsValid() {
		return ""
	}
	return s.NAT64.String()
}

// ListLimits bound one reading of a list. The largest of the built-in ones is
// about 230 KB and 8,000 lines today; past these a list is not what it was.
var ListLimits = textlists.Limits{MaxBytes: 4 << 20, MaxLines: 100_000}

// restoreState loads the state file into the empty pool. A file that cannot
// be read is put aside, not fatal: the service would only crash-loop on it,
// and starting empty costs ten minutes of warming up. A directory that cannot
// be written is fatal, because nothing would ever be kept.
func restoreState(ctx context.Context, p *pool.Pool, path string) error {
	// A save killed half way leaves its temporary file, and every broken
	// state is put aside under a name of its own: without this both would
	// pile up on the volume until it is full.
	if removed := pool.CleanLeftovers(path); len(removed) > 0 {
		log.Info(ctx, "leftovers of earlier runs removed", zap.String("file", path), zap.Int("removed", len(removed)))
	}
	st, err := pool.LoadFile(path)
	if err != nil {
		aside := fmt.Sprintf("%s.broken-%d", path, time.Now().Unix())
		log.Error(ctx, "the state file cannot be read, it is put aside and the service starts empty",
			zap.String("file", path), zap.String("aside", aside), zap.Error(err))
		_ = os.Rename(path, aside)
		st = nil
	}
	if st != nil {
		res, err := p.Restore(st)
		if err != nil {
			log.Error(ctx, "the state cannot be restored, the service starts empty", zap.String("file", path), zap.Error(err))
		} else {
			log.Info(ctx, "state restored", zap.String("file", path), zap.Time("saved_at", st.SavedAt),
				zap.Int("candidates", res.Candidates), zap.Int("alive", res.Alive), zap.Int("sites", res.Sites),
				zap.Bool("fresh", res.Fresh), zap.Strings("skipped", res.Skipped))
		}
	}
	// Write it back at once: a volume that cannot be written stops the start
	// here, with its name, and not a minute later in a log line.
	if err := pool.SaveFile(path, p.Snapshot()); err != nil {
		return fmt.Errorf("FPC_STATE_FILE: %s cannot be written: %w", path, err)
	}
	return nil
}

// saveLoop writes the state every interval until ctx ends; the last write is
// the shutdown's.
func saveLoop(ctx context.Context, p *pool.Pool, path string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			start := time.Now()
			err := pool.SaveFile(path, p.Snapshot())
			switch {
			case err != nil && !failing:
				log.Error(ctx, "the state could not be saved", zap.String("file", path), zap.Error(err))
				failing = true
			case err == nil && failing:
				log.Info(ctx, "the state is saved again", zap.String("file", path))
				failing = false
			case err == nil:
				log.Debug(ctx, "state saved", zap.Int64("ms", time.Since(start).Milliseconds()))
			}
		}
	}
}
