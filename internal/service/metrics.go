package service

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/siriusfreak/free-proxy-collector/internal/pool"
)

// anySiteLabel is the label of the built-in site "": an empty label value is
// the same as no label to Prometheus, and no registered site can start with
// "_".
const anySiteLabel = "_any"

// metrics writes the Prometheus text format by hand: a handful of gauges and
// counters do not need a client library.
func (a *API) metrics(w http.ResponseWriter, _ *http.Request) {
	st := a.poolStats()
	var gw *GatewayStats
	if a.gateway != nil {
		gw = a.gateway()
	}
	m := &promWriter{}

	m.gauge("fpc_ready", "1 once the first liveness round over every candidate has finished.", b2f(st.Ready))
	m.gauge("fpc_candidates", "Addresses known from the sources.", float64(st.Candidates))
	m.gauge("fpc_alive", "Candidates that answered their last liveness check.", float64(st.Alive))
	m.gauge("fpc_exits", "Distinct exit addresses of the live candidates.", float64(st.Exits))
	m.gauge("fpc_unchecked", "Candidates never checked yet.", float64(st.Unchecked))
	m.gauge("fpc_outside", "Listed addresses that gave their place away under the cap and wait for their next check.", float64(st.Outside))
	m.gauge("fpc_checking", "Liveness checks in flight.", float64(st.Checking))
	m.gauge("fpc_blackout", "1 while nothing answers at all, taken for this side's trouble.", b2f(st.Blackout))
	m.gauge("fpc_open_leases", "Leases handed out and not reported or expired yet.", float64(st.OpenLeases))
	if st.ListsReadAt != nil {
		m.gauge("fpc_lists_read_timestamp_seconds", "The last reading of the sources that got at least one.", float64(st.ListsReadAt.Unix()))
	}

	for _, def := range []struct {
		name, help string
		val        func(pool.SourceStatus) float64
	}{
		{"fpc_source_listed", "Addresses the source named at its last reading.", func(s pool.SourceStatus) float64 { return float64(s.Listed) }},
		{"fpc_source_new", "Of them, not known before.", func(s pool.SourceStatus) float64 { return float64(s.New) }},
		{"fpc_source_dropped", "Of them, left out: not public, unsupported, or over the cap.", func(s pool.SourceStatus) float64 { return float64(s.Dropped) }},
		{"fpc_source_up", "1 when the last reading of the source succeeded.", func(s pool.SourceStatus) float64 { return b2f(s.Error == "") }},
	} {
		m.head(def.name, "gauge", def.help)
		for _, s := range st.Sources {
			m.sample(def.name, def.val(s), "source", s.Name, "kind", s.Kind)
		}
	}

	a.captchaMetrics(m, st.Sources)

	m.head("fpc_liveness_checks_total", "counter", "Liveness checks since start, by result.")
	m.sample("fpc_liveness_checks_total", float64(st.ChecksAlive), "result", "alive")
	m.sample("fpc_liveness_checks_total", float64(st.ChecksDead), "result", "dead")
	m.sample("fpc_liveness_checks_total", float64(st.ChecksFrozen), "result", "frozen")
	m.head("fpc_candidates_turnover_total", "counter", "The lifecycle of candidates since start: forgotten as unlisted, put outside as long dead or for a newcomer, taken back in.")
	m.sample("fpc_candidates_turnover_total", float64(st.ForgottenUnlisted), "event", "forgotten_unlisted")
	m.sample("fpc_candidates_turnover_total", float64(st.ForgottenDead), "event", "outside_dead")
	m.sample("fpc_candidates_turnover_total", float64(st.Replaced), "event", "replaced")
	m.sample("fpc_candidates_turnover_total", float64(st.Readmitted), "event", "readmitted")
	m.counter("fpc_reports_dropped_total", "Failures reported during a blackout, not counted against the proxies.", float64(st.DroppedReports))

	label := func(s pool.SiteStats) string {
		if s.Site == "" {
			return anySiteLabel
		}
		return s.Site
	}
	perSite := []struct {
		name, kind, help string
		val              func(pool.SiteStats) (float64, bool)
	}{
		{"fpc_site_usable", "gauge", "Proxies the site accepts and that are not retired.", func(s pool.SiteStats) (float64, bool) { return float64(s.Usable), true }},
		{"fpc_site_available", "gauge", "Usable proxies below their hourly cap.", func(s pool.SiteStats) (float64, bool) { return float64(s.Available), true }},
		{"fpc_site_unjudged", "gauge", "Live proxies the site has not judged yet.", func(s pool.SiteStats) (float64, bool) { return float64(s.Unjudged), true }},
		{"fpc_site_validating", "gauge", "1 while a validation pass of the site runs.", func(s pool.SiteStats) (float64, bool) { return b2f(s.Validating), true }},
		{"fpc_site_leases_last_hour", "gauge", "Leases of the site in the last 60 minutes.", func(s pool.SiteStats) (float64, bool) { return float64(s.LeasesLastHour), true }},
		{"fpc_site_pass_rate_last_hour", "gauge", "Share of ok among the reports of the last 60 minutes.", func(s pool.SiteStats) (float64, bool) {
			if s.PassRateLastHour == nil {
				return 0, false
			}
			return *s.PassRateLastHour, true
		}},
		{"fpc_site_last_validation_timestamp_seconds", "gauge", "End of the last validation pass that ran to its end.", func(s pool.SiteStats) (float64, bool) {
			if s.LastValidation == nil {
				return 0, false
			}
			return float64(s.LastValidation.FinishedAt.Unix()), true
		}},
		{"fpc_site_leases_total", "counter", "Leases of the site since start.", func(s pool.SiteStats) (float64, bool) { return float64(s.LeasesTotal), true }},
	}
	for _, def := range perSite {
		m.head(def.name, def.kind, def.help)
		for _, s := range st.Sites {
			if v, ok := def.val(s); ok {
				m.sample(def.name, v, "site", label(s))
			}
		}
	}
	m.head("fpc_site_retired", "gauge", "Proxies retired for the site, by reason.")
	for _, s := range st.Sites {
		m.sample("fpc_site_retired", float64(s.Refused), "site", label(s), "reason", "refused")
		m.sample("fpc_site_retired", float64(s.Failed), "site", label(s), "reason", "failed")
	}
	outcomes := []pool.Outcome{pool.OK, pool.Refused, pool.Failed}
	m.head("fpc_site_reports_total", "counter", "Outcomes reported by callers and the gateway since start.")
	for _, s := range st.Sites {
		for _, o := range outcomes {
			m.sample("fpc_site_reports_total", float64(s.ReportsTotal[o]), "site", label(s), "outcome", o.String())
		}
	}
	m.head("fpc_site_probes_total", "counter", "Outcomes of the service's own probes since start.")
	for _, s := range st.Sites {
		if s.Site == "" {
			continue // the built-in site has no probe
		}
		for _, o := range outcomes {
			m.sample("fpc_site_probes_total", float64(s.ProbesTotal[o]), "site", label(s), "outcome", o.String())
		}
	}

	if gw != nil {
		m.gauge("fpc_gateway_tunnels_active", "Tunnels of the gateway open now.", float64(gw.Active))
		m.head("fpc_gateway_tunnels_total", "counter", "Tunnels of the gateway since start, by result.")
		keys := make([]string, 0, len(gw.Tunnels))
		for k := range gw.Tunnels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			m.sample("fpc_gateway_tunnels_total", float64(gw.Tunnels[k]), "result", k)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(m.b.String()))
}

// captchaMetrics writes the captcha collectors' numbers.
func (a *API) captchaMetrics(m *promWriter, sources []pool.SourceStatus) {
	var cs []pool.SourceStatus
	for _, s := range sources {
		if s.Captcha != nil {
			cs = append(cs, s)
		}
	}
	if len(cs) == 0 {
		return
	}
	for _, def := range []struct {
		name, kind, help string
		val              func(*pool.CaptchaStatus) float64
	}{
		{"fpc_captcha_available", "gauge", "1 when the captcha collector can run here (a browser was found).", func(c *pool.CaptchaStatus) float64 { return b2f(c.Available) }},
		{"fpc_captcha_runs_total", "counter", "Runs of the captcha collector since start.", func(c *pool.CaptchaStatus) float64 { return float64(c.Runs) }},
		{"fpc_captcha_solves_total", "counter", "Captchas solved for the collector since start.", func(c *pool.CaptchaStatus) float64 { return float64(c.Solves) }},
		{"fpc_captcha_failures_total", "counter", "Solves that failed since start.", func(c *pool.CaptchaStatus) float64 { return float64(c.Failures) }},
		{"fpc_captcha_spent_total", "counter", "Money the solves took since start, in the solver account's currency.", func(c *pool.CaptchaStatus) float64 { return c.Spent }},
	} {
		m.head(def.name, def.kind, def.help)
		for _, s := range cs {
			m.sample(def.name, def.val(s.Captcha), "source", s.Name)
		}
	}
	// Shared by every collector: the first one's numbers are everyone's.
	c := cs[0].Captcha
	m.gauge("fpc_captcha_budget_daily", "Captcha solves allowed in 24 hours (FPC_CAPTCHA_DAILY).", float64(c.BudgetDaily))
	m.gauge("fpc_captcha_budget_left", "Captcha solves left of the last 24 hours.", float64(c.BudgetLeft))
	m.counter("fpc_captcha_guard_refused_total", "Requests of the collectors' browser the guard refused: not public, or not a web port.", float64(c.RefusedByGuard))
	if c.Balance != nil {
		m.gauge("fpc_captcha_balance", "The solver account's balance after the last run that solved a captcha.", *c.Balance)
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

type promWriter struct{ b strings.Builder }

func (m *promWriter) head(name, kind, help string) {
	fmt.Fprintf(&m.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

func (m *promWriter) gauge(name, help string, v float64) {
	m.head(name, "gauge", help)
	m.sample(name, v)
}

func (m *promWriter) counter(name, help string, v float64) {
	m.head(name, "counter", help)
	m.sample(name, v)
}

// sample writes one line; labels come as name, value pairs.
func (m *promWriter) sample(name string, v float64, labels ...string) {
	m.b.WriteString(name)
	if len(labels) > 0 {
		m.b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				m.b.WriteByte(',')
			}
			m.b.WriteString(labels[i])
			m.b.WriteString(`="`)
			m.b.WriteString(escapeLabel(labels[i+1]))
			m.b.WriteByte('"')
		}
		m.b.WriteByte('}')
	}
	m.b.WriteByte(' ')
	m.b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
	m.b.WriteByte('\n')
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
