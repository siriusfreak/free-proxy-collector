// Tests of the candidate lifecycle (lifecycle.go): who gives a place away
// under the cap, who comes back when, and what Forget drops. The long run
// over a churning world is in the service package (lifecycle_test.go there).

package pool

import (
	"fmt"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire/wiretest"
)

// many returns n candidate URLs of a block of their own.
func many(block, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("http://45.%d.%d.%d:8080", 90+block, i/250, i%250+1))
	}
	return out
}

func (r *rig) has(url string) (inside, outside bool) {
	r.p.mu.Lock()
	defer r.p.mu.Unlock()
	return r.p.cands[url] != nil, r.p.outside[url] != nil
}

func TestCapGivesThePlacesOfTheDeadToTheNeverTried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.MaxCandidates = 10 })
		defer r.stop()
		// Two that answer, put into the world without offering them yet.
		live := []*wiretest.Proxy{r.w.Add(proxyURL(1), exitIP(1)), r.w.Add(proxyURL(2), exitIP(2))}
		dead := many(0, 28) // and 28 that never do
		list := append([]string{live[0].URL, live[1].URL}, dead...)
		first := r.offer(list...)
		if first.New != 10 || first.OverCap != 20 || first.Replaced != 0 {
			t.Fatalf("first reading: %+v", first)
		}
		r.start()
		time.Sleep(time.Minute) // everybody inside was looked at once
		synctest.Wait()

		// The next reading: every dead one inside makes room for a never
		// tried one; the live ones stay.
		res := r.offer(list...)
		st := r.p.Stats()
		aliveBefore := st.Alive
		if res.Replaced != res.New || res.New == 0 || st.Candidates != 10 {
			t.Errorf("second reading: %+v, %d candidates", res, st.Candidates)
		}
		if res.Replaced != 10-aliveBefore {
			t.Errorf("replaced %d, want every dead one of the %d: %+v", res.Replaced, 10-aliveBefore, res)
		}
		if st.Outside != res.Replaced {
			t.Errorf("%d outside, want the %d that gave their place away", st.Outside, res.Replaced)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		// Third and fourth readings: the rest of the never tried come in;
		// the tried ones wait outside, their next check is two hours away.
		r.offer(list...)
		time.Sleep(time.Minute)
		synctest.Wait()
		res = r.offer(list...)
		if res.OverCap != 0 || res.Back != 0 || res.Waiting == 0 {
			t.Errorf("once all were tried: %+v", res)
		}
		for _, px := range live {
			if in, _ := r.has(px.URL); !in {
				t.Errorf("%s answers and left the pool", px.URL)
			}
		}
		if st := r.p.Stats(); st.Alive != 2 || st.Candidates != 10 || st.Candidates+st.Outside != 30 {
			t.Errorf("after the turnover: %+v", st)
		}
	})
}

func TestTriedComeBackWhenTheirCheckIsDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// No second look: the test follows the schedule of the dead alone.
		r := newRig(t, func(c *Config) { c.MaxCandidates = 4; c.DeadInterval = time.Hour; c.SecondLook = time.Hour })
		defer r.stop()
		a, b := many(0, 4), many(1, 4)
		r.offer(a...)
		r.start()
		time.Sleep(time.Minute)
		synctest.Wait()
		// b takes the places of a, which waits outside for an hour.
		if res := r.offer(append(a, b...)...); res.New != 4 || res.Replaced != 4 || r.p.Stats().Outside != 4 {
			t.Fatalf("b in: %+v, %d outside", res, r.p.Stats().Outside)
		}
		time.Sleep(30 * time.Minute)
		// Before a is due nobody gives it a place: b's checks are not due
		// either, the two would merely swap.
		if res := r.offer(append(a, b...)...); res.Back != 0 || res.Waiting != 4 {
			t.Errorf("half an hour on: %+v", res)
		}
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		// An hour after its check a is due, b (checked a minute later) is
		// not: a comes back in b's places.
		res := r.offer(append(a, b...)...)
		if res.Back != 4 || res.Replaced != 4 {
			t.Errorf("an hour on: %+v", res)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		// It came back on its schedule: one check, its second miss.
		r.p.mu.Lock()
		c := r.p.cands[a[0]]
		fails := -1
		if c != nil {
			fails = c.fails
		}
		r.p.mu.Unlock()
		if fails != 2 {
			t.Errorf("%s came back with %d misses, want 2", a[0], fails)
		}
	})
}

func TestForgetPutsTheLongDeadOutsideOnlyNearTheCap(t *testing.T) {
	for _, capped := range []bool{false, true} {
		t.Run(fmt.Sprintf("capped=%v", capped), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, func(c *Config) {
					if capped {
						c.MaxCandidates = 3
					}
				})
				defer r.stop()
				px := r.add(1, 1)[0]
				r.offer(many(0, 2)...)
				r.start()
				time.Sleep(time.Minute)
				px.SetDead(true)
				// Misses at 1, 4 and 16 minutes after the death, then every
				// two hours: four hours on it has missed more than three. The
				// two that never answered miss at 0, 2 and 6 hours.
				for range 7 {
					time.Sleep(time.Hour)
					r.offer(append(many(0, 2), px.URL)...) // the lists still name everybody
				}
				synctest.Wait()
				res := r.p.Forget()
				in, out := r.has(px.URL)
				if capped && (res.Dead != 3 || in || !out) {
					t.Errorf("capped: %+v, inside %v outside %v; want all three dead ones outside", res, in, out)
				}
				if !capped && (res.Dead != 0 || !in || out) {
					t.Errorf("uncapped: %+v, inside %v outside %v; want every listed address a candidate", res, in, out)
				}
			})
		})
	}
}

func TestForgetDropsTheUnlistedOutsideToo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.MaxCandidates = 2; c.ForgetAfter = 2 * time.Hour })
		defer r.stop()
		r.offer(many(0, 2)...)
		r.start()
		time.Sleep(time.Minute)
		synctest.Wait()
		r.offer(many(1, 2)...) // the first two go outside, and the lists stop naming them
		if st := r.p.Stats(); st.Outside != 2 {
			t.Fatalf("outside %d", st.Outside)
		}
		time.Sleep(time.Hour)
		r.offer(many(1, 2)...)
		if res := r.p.Forget(); res.Outside != 0 {
			t.Errorf("an hour unlisted: %+v", res)
		}
		time.Sleep(time.Hour)
		r.offer(many(1, 2)...)
		synctest.Wait()
		if res := r.p.Forget(); res.Outside != 2 || res.Unlisted != 0 {
			t.Errorf("two hours unlisted: %+v", res)
		}
		if st := r.p.Stats(); st.Outside != 0 || st.Candidates != 2 {
			t.Errorf("after: %+v", st)
		}
	})
}

func TestStateKeepsWhoWaitsOutside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.MaxCandidates = 2 })
		r.offer(many(0, 2)...)
		r.start()
		time.Sleep(time.Minute)
		synctest.Wait()
		r.offer(many(1, 2)...)
		r.stop()
		if err := SaveFile(path, r.p.Snapshot()); err != nil {
			t.Fatal(err)
		}
		st, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		r2 := newRig(t, func(c *Config) { c.MaxCandidates = 2 })
		res, err := r2.p.Restore(st)
		if err != nil {
			t.Fatal(err)
		}
		if res.Candidates != 2 || res.Outside != 2 {
			t.Errorf("restored %+v", res)
		}
		if in, out := r2.has(many(0, 1)[0]); in || !out {
			t.Errorf("the tried one is inside %v, outside %v", in, out)
		}
		// Offered again it still counts as tried: it waits, it is not new.
		if res := r2.offer(append(many(0, 2), many(1, 2)...)...); res.New != 0 || res.Waiting != 2 || res.Known != 2 {
			t.Errorf("after the restart: %+v", res)
		}
	})
}
