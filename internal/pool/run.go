package pool

import (
	"context"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Run keeps the pool current until ctx ends: it checks who is alive, sifts
// the sites and drops the leases nobody reported. It returns when everything
// in flight has come back. Nothing in it stops the process.
func (p *Pool) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { p.livenessLoop(ctx) })
	wg.Go(func() { p.passLoop(ctx) })
	wg.Go(func() { p.housekeeping(ctx) })
	wg.Wait()
}

// housekeeping drops expired leases and writes a line about the pool once a
// minute, so that the log alone tells how it is doing.
func (p *Pool) housekeeping(ctx context.Context) {
	sweep := time.NewTicker(10 * time.Second)
	defer sweep.Stop()
	report := time.NewTicker(time.Minute)
	defer report.Stop()
	var last Stats
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-sweep.C:
			p.sweepLeases(now)
		case <-report.C:
			st := p.Stats()
			checked := st.ChecksAlive + st.ChecksDead + st.ChecksFrozen - last.ChecksAlive - last.ChecksDead - last.ChecksFrozen
			log.Info(ctx, "pool", zap.Bool("ready", st.Ready), zap.Int("candidates", st.Candidates), zap.Int("alive", st.Alive),
				zap.Int("exits", st.Exits), zap.Int("unchecked", st.Unchecked), zap.Uint64("checked_last_minute", checked),
				zap.Bool("blackout", st.Blackout), zap.Int("sites", len(st.Sites)-1), zap.Int("open_leases", st.OpenLeases))
			last = st
		}
	}
}
