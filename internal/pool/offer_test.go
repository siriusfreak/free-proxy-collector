package pool

import (
	"fmt"
	"testing"
)

func TestOfferSourcesSamplesEveryList(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxCandidates = 100 })
	var a, b []Candidate
	for i := range 200 {
		a = append(a, mustCandidate(t, fmt.Sprintf("http://45.83.%d.%d:8080", i/250, i%250+1)))
		b = append(b, mustCandidate(t, fmt.Sprintf("socks5://45.84.%d.%d:1080", i/250, i%250+1)))
	}
	// The second list repeats one address of the first: it stays the first's.
	b = append(b, a[0])
	res := r.p.OfferSources([][]Candidate{a, b})
	if res[0].New+res[1].New != 100 || res[0].New < 25 || res[1].New < 25 {
		t.Errorf("the cap was not shared: %+v", res)
	}
	if res[0].Listed != 200 || res[1].Listed != 201 || res[1].Known != 1 {
		t.Errorf("counts: %+v", res)
	}
	if res[0].New+res[0].OverCap != 200 || res[1].New+res[1].OverCap != 200 {
		t.Errorf("every address is new or over the cap: %+v", res)
	}
}
