package pool

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
)

// C1: an unpaced lease (a gateway retry) does not wait, but its request does
// reach the site, so the next paced caller is spaced from it.
func TestUnpacedLeaseCountsTowardThePace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := warm(t, 2, nil, func(in *SiteInput) { in.PaceMS = intp(10_000) })
		defer r.stop()
		start := time.Now()
		if _, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Unpaced: true, Held: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.p.Lease(context.Background(), LeaseRequest{Site: "site", Wait: 20 * time.Second}); err != nil {
			t.Fatal(err)
		}
		if at := time.Since(start); at != 10*time.Second {
			t.Errorf("the paced lease came %s after the unpaced one, want 10 s", at)
		}
	})
}

// C7: the liveness loop never has more checks marked in flight than it runs.
func TestLivenessCheckingIsBoundedByTheConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.LivenessConcurrency = 10 })
		r.add(1, 100)
		r.start()
		defer r.stop()
		peak := 0
		for range 40 {
			time.Sleep(25 * time.Millisecond)
			synctest.Wait()
			peak = max(peak, r.p.Stats().Checking)
		}
		if peak > 10 {
			t.Errorf("stats.checking reached %d with LivenessConcurrency 10", peak)
		}
		if peak == 0 {
			t.Errorf("nothing was ever checked")
		}
	})
}

// S3: a probe goes to public names on the HTTPS ports only, by the same rule
// as the gateway's targets and with the operator's denials.
func TestProbeURLRule(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Guard = netguard.New([]netip.Prefix{netip.MustParsePrefix("8.8.4.4/32")})
	})
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://be.wizzair.com/api", true},
		{"https://be.wizzair.com:443/api", true},
		{"https://shop.example.org:8443/x", true},
		{"https://8.8.8.8/", true},
		{"https://localhost/", false},
		{"https://router/", false},
		{"https://metadata.google.internal/", false},
		{"https://printer.local/", false},
		{"https://0x7f.1/", false},
		{"https://2130706433/", false},
		{"https://10.0.0.1/", false},
		{"https://[::1]/", false},
		{"https://example.com:22/", false},
		{"https://8.8.4.4/", false},
	} {
		_, _, err := r.p.PutSite("s", SiteInput{Probe: Probe{URL: tc.url}})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok %v", tc.url, err, tc.ok)
		}
		var fe *FieldError
		if err != nil && (!errors.As(err, &fe) || fe.Field != "probe.url") {
			t.Errorf("%s: %v is not an error of probe.url", tc.url, err)
		}
	}
}

// C5, S1: leftovers of killed saves and old broken states are removed, and
// a state too large to be read back is never written.
func TestStateLeftoversAndBound(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, name := range []string{".state.json.123.tmp", ".state.json.456.tmp", "state.json.broken-100",
		"state.json.broken-300", "state.json.broken-200", "other.json", ".other.json.1.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	CleanLeftovers(path)
	entries, _ := os.ReadDir(dir)
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{".other.json.1.tmp", "other.json", "state.json.broken-300"}; !slices.Equal(left, want) {
		t.Errorf("left %v, want %v", left, want)
	}

	if err := SaveFile(path, &State{Version: StateVersion}); err != nil {
		t.Fatal(err)
	}
	defer func(old int) { maxStateBytes = old }(maxStateBytes)
	maxStateBytes = 4 << 10
	huge := &State{Version: StateVersion}
	for i := range 200 {
		huge.Candidates = append(huge.Candidates, CandidateState{URL: fmt.Sprintf("http://45.83.0.%d:8080", i)})
	}
	if err := SaveFile(path, huge); err == nil {
		t.Error("a state over the read bound was written")
	}
	if st, err := LoadFile(path); err != nil || st == nil {
		t.Errorf("the last good state is gone: %v", err)
	}
}
