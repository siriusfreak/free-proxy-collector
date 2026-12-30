package pool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 3, nil, func(in *SiteInput) { in.PaceMS = new(250) })
		r.report(Report{Site: "site", Addr: "45.83.0.2:8080", Outcome: Refused, Status: 403})
		r.mustLease("site")
		r.stop()
		st := r.p.Snapshot()
		if err := SaveFile(path, st); err != nil {
			t.Fatal(err)
		}

		// A restart within minutes: the live ones are believed at once.
		r2 := newRig(t, nil)
		r2.w = r.w
		loaded, err := LoadFile(path)
		if err != nil || loaded == nil {
			t.Fatalf("LoadFile: %v", err)
		}
		res, err := r2.p.Restore(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if res.Candidates != 3 || res.Alive != 3 || res.Sites != 1 || !res.Fresh {
			t.Errorf("restored %+v", res)
		}
		v, ok := r2.p.Site("site")
		if !ok || v.PaceMS != 250 {
			t.Fatalf("site %+v", v)
		}
		n := v.Numbers
		if n.Usable != 2 || n.Refused != 1 || n.LastValidation == nil {
			t.Errorf("numbers after restore %+v", n)
		}
		pv, _ := r2.view("site", proxyURL(1))
		if pv.Successes == 0 {
			t.Errorf("the scores did not come back: %+v", pv)
		}
		if _, err := r2.p.Restore(loaded); err == nil {
			t.Error("Restore into a pool that is not empty must fail")
		}

		// A state of yesterday: the history stays, liveness has to be shown again.
		loaded.SavedAt = time.Now().Add(-24 * time.Hour)
		r3 := newRig(t, nil)
		res, err = r3.p.Restore(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if res.Fresh || res.Alive != 0 || res.Candidates != 3 {
			t.Errorf("stale restore %+v", res)
		}
		if ready, alive := r3.p.Health(); ready || alive != 0 {
			t.Errorf("stale restore: ready %v alive %d", ready, alive)
		}
	})
}

func TestStateRefusesWhatTheAPIWould(t *testing.T) {
	r := newRig(t, nil)
	st := &State{
		Version: StateVersion,
		SavedAt: time.Now(),
		Candidates: []CandidateState{
			{URL: "http://45.83.0.1:8080", Alive: true, Exit: "45.83.0.1"},
			{URL: "http://10.0.0.1:8080", Alive: true, Exit: "10.0.0.1"},
			{URL: "socks4://45.83.0.2:1080"},
			{URL: "not a url"},
		},
		Sites: []SiteState{
			{Name: "ok", Config: SiteConfig{Probe: Probe{URL: "https://site.example/"}, PerProxyHour: 20, MinUsable: 15, RevalidateS: 1800, RefusedRestS: 3600}},
			{Name: "plain", Config: SiteConfig{Probe: Probe{URL: "http://site.example/"}, PerProxyHour: 20, MinUsable: 15, RevalidateS: 1800, RefusedRestS: 3600}},
		},
	}
	res, err := r.p.Restore(st)
	if err != nil {
		t.Fatal(err)
	}
	if res.Candidates != 1 || res.Sites != 1 || len(res.Skipped) != 2 {
		t.Errorf("%+v", res)
	}
	if !strings.Contains(strings.Join(res.Skipped, ";"), "plain") {
		t.Errorf("skipped: %v", res.Skipped)
	}
	if _, err := r.p.Restore(&State{Version: 99}); err == nil {
		t.Error("another layout must be refused")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if st, err := LoadFile(path); st != nil || err != nil {
		t.Errorf("a missing file is the first start: %v %v", st, err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadFile(path); st != nil || err != nil {
		t.Errorf("an empty file is the first start: %v %v", st, err)
	}
	if err := os.WriteFile(path, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Error("another layout must be an error")
	}
	if err := SaveFile(path, &State{Version: StateVersion}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("SaveFile left files behind: %v", entries)
	}
}
