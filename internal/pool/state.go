package pool

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// What the pool keeps across restarts: the candidates with their liveness,
// the registered sites, and what every site made of every proxy. Without it a
// restart starts from the bare lists, about ten minutes of looking before the
// first proxy can be handed out, and every site gets a probe from every live
// address again.

// StateVersion is the version of the file's layout.
const StateVersion = 1

// maxStateBytes bounds the file that is read back: the whole lists with every
// site's verdicts are a few megabytes.
// A variable for the tests.
var maxStateBytes = 256 << 20

// State is everything that is kept.
type State struct {
	Version    int              `json:"version"`
	SavedAt    time.Time        `json:"saved_at"`
	Candidates []CandidateState `json:"candidates"`
	Sites      []SiteState      `json:"sites"`
	// Any are the scores of the built-in site of every live proxy.
	Any []VerdictState `json:"any"`
}

// CandidateState is one candidate. Times are Unix seconds, 0 = never.
type CandidateState struct {
	URL       string  `json:"url"`
	FirstSeen int64   `json:"first_seen,omitempty"`
	ListedAt  int64   `json:"listed_at,omitempty"`
	CheckedAt int64   `json:"checked_at,omitempty"`
	AliveAt   int64   `json:"alive_at,omitempty"`
	NextAt    int64   `json:"next_at,omitempty"`
	Fails     int     `json:"fails,omitempty"`
	Alive     bool    `json:"alive,omitempty"`
	Exit      string  `json:"exit,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"`
	// Outside: a listed address that gave its place away under the cap and
	// waits for its next check (lifecycle.go). An older version reads it as
	// an ordinary dead candidate.
	Outside bool `json:"outside,omitempty"`
}

// SiteState is one registered site with its verdicts.
type SiteState struct {
	Name      string         `json:"name"`
	Config    SiteConfig     `json:"config"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	PassEnd   time.Time      `json:"pass_end"`
	LastPass  PassResult     `json:"last_pass"`
	Verdicts  []VerdictState `json:"verdicts"`
}

// VerdictState is what a site made of one proxy. Times are Unix seconds.
type VerdictState struct {
	URL         string  `json:"url"`
	State       string  `json:"state"`
	OK          int     `json:"ok,omitempty"`
	Fail        int     `json:"fail,omitempty"`
	Refused     int     `json:"refused,omitempty"`
	Strikes     int     `json:"strikes,omitempty"`
	Rounds      int     `json:"rounds,omitempty"`
	LatencyMS   float64 `json:"latency_ms,omitempty"`
	LastStatus  int     `json:"last_status,omitempty"`
	LastOK      int64   `json:"last_ok,omitempty"`
	LastFail    int64   `json:"last_fail,omitempty"`
	LastRefused int64   `json:"last_refused,omitempty"`
	JudgedAt    int64   `json:"judged_at,omitempty"`
	RetryAt     int64   `json:"retry_at,omitempty"`
	Uses        []int64 `json:"uses,omitempty"`
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(s int64) time.Time {
	if s <= 0 {
		return time.Time{}
	}
	return time.Unix(s, 0)
}

// Snapshot copies the state out of the pool.
func (p *Pool) Snapshot() *State {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	st := &State{Version: StateVersion, SavedAt: now, Candidates: make([]CandidateState, 0, len(p.cands)), Sites: []SiteState{}}
	for _, c := range p.cands {
		cs := CandidateState{
			URL:       c.key,
			FirstSeen: unix(c.firstSeen),
			ListedAt:  unix(c.listedAt),
			CheckedAt: unix(c.checkedAt),
			AliveAt:   unix(c.aliveAt),
			NextAt:    unix(c.nextAt),
			Fails:     c.fails,
			Alive:     c.alive,
			LatencyMS: float64(int(c.latency*10+0.5)) / 10,
		}
		if c.exit.IsValid() {
			cs.Exit = c.exit.String()
		}
		st.Candidates = append(st.Candidates, cs)
	}
	for key, o := range p.outside {
		st.Candidates = append(st.Candidates, CandidateState{
			URL:       key,
			FirstSeen: unix(o.firstSeen),
			ListedAt:  unix(o.listedAt),
			CheckedAt: unix(o.checkedAt),
			AliveAt:   unix(o.aliveAt),
			NextAt:    unix(o.nextAt),
			Fails:     o.fails,
			Outside:   true,
		})
	}
	slices.SortFunc(st.Candidates, func(a, b CandidateState) int { return strings.Compare(a.URL, b.URL) })
	st.Any = verdictStates(p.any, now)
	for _, s := range p.sites {
		st.Sites = append(st.Sites, SiteState{
			Name:      s.name,
			Config:    s.cfg,
			CreatedAt: s.created,
			UpdatedAt: s.updated,
			PassEnd:   s.passEnd,
			LastPass:  s.lastPass,
			Verdicts:  verdictStates(s, now),
		})
	}
	slices.SortFunc(st.Sites, func(a, b SiteState) int { return strings.Compare(a.Name, b.Name) })
	return st
}

func verdictStates(s *site, now time.Time) []VerdictState {
	out := make([]VerdictState, 0, len(s.verdicts))
	for key, v := range s.verdicts {
		v.trim(now)
		vs := VerdictState{
			URL:         key,
			State:       v.state.String(),
			OK:          v.ok,
			Fail:        v.fail,
			Refused:     v.refused,
			Strikes:     v.strikes,
			Rounds:      v.rounds,
			LatencyMS:   float64(int(v.latency*10+0.5)) / 10,
			LastStatus:  v.lastStatus,
			LastOK:      unix(v.lastOK),
			LastFail:    unix(v.lastFail),
			LastRefused: unix(v.lastRefused),
			JudgedAt:    unix(v.judgedAt),
			RetryAt:     unix(v.retryAt),
		}
		for _, u := range v.uses {
			vs.Uses = append(vs.Uses, u.Unix())
		}
		out = append(out, vs)
	}
	slices.SortFunc(out, func(a, b VerdictState) int { return strings.Compare(a.URL, b.URL) })
	return out
}

// Restored says what a state brought back.
type Restored struct {
	Candidates int
	Outside    int      // listed addresses waiting outside the pool
	Alive      int      // candidates taken as alive without a new check
	Sites      int      //
	Fresh      bool     // the state was young enough to trust its liveness
	Skipped    []string // what was left out, and why
}

// Restore fills an empty pool from a state. Call it before Run.
//
// Who is alive is believed only when the state is younger than two rounds of
// liveness checks, which is the case after a restart or a roll-out: then the
// pool hands proxies out at once. From an older state the proxies keep their
// history, but one that was alive has to answer a check before it is used
// again, and the pool is not ready before all of those were asked.
func (p *Pool) Restore(st *State) (Restored, error) {
	var res Restored
	if st == nil {
		return res, errors.New("pool: no state")
	}
	if st.Version != StateVersion {
		return res, fmt.Errorf("pool: the state has layout %d, this version reads %d", st.Version, StateVersion)
	}
	now := time.Now()
	age := now.Sub(st.SavedAt)
	res.Fresh = age >= -time.Minute && age <= 2*p.cfg.LiveInterval

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.cands) > 0 || len(p.sites) > 0 {
		return res, errors.New("pool: Restore wants an empty pool")
	}

	// The live ones first: under a cap they are the ones worth keeping, and
	// the quickest of an exit address becomes its speaker.
	cands := slices.Clone(st.Candidates)
	slices.SortStableFunc(cands, func(a, b CandidateState) int {
		if a.Alive != b.Alive {
			if a.Alive {
				return -1
			}
			return 1
		}
		if a.LatencyMS != b.LatencyMS {
			if a.LatencyMS < b.LatencyMS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.URL, b.URL)
	})
	notPublic, overCap := 0, 0
	for _, cs := range cands {
		cand, err := parseCandidateURL(cs.URL)
		if err != nil {
			notPublic++
			continue
		}
		// The rule may be stricter now than when the state was written.
		if !p.cfg.Guard.PublicAddrPort(cand.Addr) {
			notPublic++
			continue
		}
		if cs.Outside || (p.cfg.MaxCandidates > 0 && len(p.cands) >= p.cfg.MaxCandidates) {
			// Outside the pool, or over a cap that is lower now: one that was
			// looked at waits outside with its schedule, one never looked at
			// is offered again by the next reading of its list.
			if !cs.Outside && cs.CheckedAt == 0 {
				overCap++
				continue
			}
			if p.cands[cand.URL()] != nil || p.outside[cand.URL()] != nil {
				continue
			}
			o := &outsider{
				scheme:    cand.Scheme,
				addr:      cand.Addr,
				firstSeen: fromUnix(cs.FirstSeen),
				listedAt:  fromUnix(cs.ListedAt),
				checkedAt: fromUnix(cs.CheckedAt),
				aliveAt:   fromUnix(cs.AliveAt),
				nextAt:    fromUnix(cs.NextAt),
				fails:     max(cs.Fails, 0),
			}
			if o.listedAt.IsZero() {
				o.listedAt = now
			}
			p.outside[cand.URL()] = o
			res.Outside++
			continue
		}
		if p.outside[cand.URL()] != nil {
			continue // the same address inside and outside: inside came first
		}
		c := &candidate{
			key:       cand.URL(),
			scheme:    cand.Scheme,
			addr:      cand.Addr,
			firstSeen: fromUnix(cs.FirstSeen),
			listedAt:  fromUnix(cs.ListedAt),
			checkedAt: fromUnix(cs.CheckedAt),
			aliveAt:   fromUnix(cs.AliveAt),
			nextAt:    fromUnix(cs.NextAt),
			fails:     max(cs.Fails, 0),
			latency:   max(cs.LatencyMS, 0),
		}
		if c.listedAt.IsZero() {
			c.listedAt = now
		}
		if p.cands[c.key] != nil {
			continue
		}
		exit, _ := netip.ParseAddr(cs.Exit)
		exit = exit.Unmap()
		p.cands[c.key] = c
		switch {
		case cs.Alive && exit.IsValid() && res.Fresh:
			c.alive = true
			p.joinExit(c, exit)
			res.Alive++
		case cs.Alive:
			// It answered when the state was written, which is too long ago
			// to believe: it has to answer again before it is used, and it
			// is looked at before anything else.
			c.exit = exit
			c.nextAt, c.recheck = time.Time{}, true
			c.first = true
			p.firstLeft++
		default:
			// A dead one keeps its schedule: it is most likely still dead.
			c.exit = exit
			if c.checkedAt.IsZero() {
				c.first = true
				p.firstLeft++
			}
		}
		res.Candidates++
	}
	if notPublic > 0 {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%d candidates that are not public addresses", notPublic))
	}
	if overCap > 0 {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%d candidates over the cap", overCap))
	}

	p.restoreVerdictsLocked(p.any, st.Any)
	for _, ss := range st.Sites {
		// Through the same door as a caller's registration: a state written
		// by hand or by another version must not bring in what the API
		// would refuse.
		cfg, err := configInput(ss.Config).normalize(ss.Name, p.cfg.Guard)
		if err != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("site %q: %v", ss.Name, err))
			continue
		}
		if p.sites[ss.Name] != nil || len(p.sites) >= MaxSites {
			res.Skipped = append(res.Skipped, fmt.Sprintf("site %q: twice in the state, or over the limit of sites", ss.Name))
			continue
		}
		s := newSite(ss.Name, cfg, now)
		if !ss.CreatedAt.IsZero() {
			s.created = ss.CreatedAt
		}
		if !ss.UpdatedAt.IsZero() {
			s.updated = ss.UpdatedAt
		}
		s.passEnd, s.lastPass = ss.PassEnd, ss.LastPass
		p.restoreVerdictsLocked(s, ss.Verdicts)
		p.sites[s.name] = s
		res.Sites++
	}
	if len(p.cands) > 0 {
		wake(p.wakeLive)
	}
	return res, nil
}

func (p *Pool) restoreVerdictsLocked(s *site, list []VerdictState) {
	for _, vs := range list {
		if p.cands[vs.URL] == nil {
			continue
		}
		v := &verdict{
			state:       parseStanding(vs.State),
			ok:          max(vs.OK, 0),
			fail:        max(vs.Fail, 0),
			refused:     max(vs.Refused, 0),
			strikes:     max(vs.Strikes, 0),
			rounds:      max(vs.Rounds, 0),
			latency:     max(vs.LatencyMS, 0),
			lastStatus:  vs.LastStatus,
			lastOK:      fromUnix(vs.LastOK),
			lastFail:    fromUnix(vs.LastFail),
			lastRefused: fromUnix(vs.LastRefused),
			judgedAt:    fromUnix(vs.JudgedAt),
			retryAt:     fromUnix(vs.RetryAt),
		}
		for _, u := range vs.Uses {
			v.uses = append(v.uses, fromUnix(u))
		}
		slices.SortFunc(v.uses, func(a, b time.Time) int { return a.Compare(b) })
		s.verdicts[vs.URL] = v
	}
}

// configInput turns stored settings back into what a caller would write.
func configInput(c SiteConfig) SiteInput {
	return SiteInput{
		Probe: c.Probe, Accept: c.Accept, Refuse: c.Refuse,
		PaceMS: &c.PaceMS, PerProxyHour: &c.PerProxyHour, MinUsable: &c.MinUsable,
		RevalidateS: &c.RevalidateS, RefusedRestS: &c.RefusedRestS,
	}
}

// parseCandidateURL reads "http://203.0.113.7:8080" back into a candidate.
func parseCandidateURL(raw string) (Candidate, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return Candidate{}, fmt.Errorf("pool: %q is not a proxy", raw)
	}
	scheme := wire.Scheme(u.Scheme)
	ap, err := netip.ParseAddrPort(u.Host)
	if err != nil || !scheme.Valid() {
		return Candidate{}, fmt.Errorf("pool: %q is not a proxy", raw)
	}
	return Candidate{Scheme: scheme, Addr: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// SaveFile writes the state to path so that a reader, or a crash, never sees
// half of it: into a file next to it first, then renamed over it.
func SaveFile(path string, st *State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(data) > maxStateBytes {
		// LoadFile would refuse it and the next start would put it aside:
		// keep the last state that can be read instead.
		return fmt.Errorf("the state is %d bytes, over the %d a start reads back", len(data), maxStateBytes)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	// The rename itself is safe only once the directory is on disk too.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// CleanLeftovers removes what earlier saves left next to path: the temporary
// files of a save that was killed half way (each would stay on the volume for
// good), and every put-aside broken state but the newest. It returns the
// names it removed.
func CleanLeftovers(path string) []string {
	dir, base := filepath.Dir(path), filepath.Base(path)
	var removed []string
	tmps, _ := filepath.Glob(filepath.Join(dir, "."+globEscape(base)+".*.tmp"))
	for _, name := range tmps {
		if os.Remove(name) == nil {
			removed = append(removed, name)
		}
	}
	broken, _ := filepath.Glob(filepath.Join(dir, globEscape(base)+".broken-*"))
	// The names end in the unix time they were put aside at.
	slices.SortFunc(broken, func(a, b string) int {
		return cmp.Compare(brokenAt(a), brokenAt(b))
	})
	for i := 0; i+1 < len(broken); i++ {
		if os.Remove(broken[i]) == nil {
			removed = append(removed, broken[i])
		}
	}
	return removed
}

func brokenAt(name string) int64 {
	_, at, _ := strings.Cut(filepath.Base(name), ".broken-")
	n, _ := strconv.ParseInt(at, 10, 64)
	return n
}

// globEscape quotes the characters filepath.Match would read as a pattern.
func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`*?[]\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// LoadFile reads a state back. A file that is not there is (nil, nil): the
// first start.
func LoadFile(path string) (*State, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxStateBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("the state file is over %d bytes", maxStateBytes)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil // an empty file, as a volume may hold before the first save
	}
	st := &State{}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("the state file does not parse: %w", err)
	}
	if st.Version != StateVersion {
		return nil, fmt.Errorf("the state file has layout %d, this version reads %d", st.Version, StateVersion)
	}
	return st, nil
}
