package service

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Bounds of the API.
const (
	DefaultWait     = 5 * time.Second
	DefaultLimit    = 50
	maxLimit        = 10000
	maxSiteBody     = 256 << 10
	maxReportBody   = 16 << 10
	shutdownMessage = "the service is stopping"
)

// API serves /v1, /healthz and /metrics.
type API struct {
	pool    *pool.Pool
	token   []byte
	gateway func() *GatewayStats // nil without a gateway
	// captcha is the live status of a captcha collector; nil without them.
	captcha func(name string) *pool.CaptchaStatus
	// stopping ends when the service begins to stop: callers waiting for a
	// proxy are answered at once instead of holding the shutdown up.
	stopping context.Context
}

// NewAPI builds the handler. token "" turns authentication off.
func NewAPI(p *pool.Pool, token string, gateway func() *GatewayStats, stopping context.Context) *API {
	if stopping == nil {
		stopping = context.Background()
	}
	a := &API{pool: p, gateway: gateway, stopping: stopping}
	if token != "" {
		a.token = []byte(token)
	}
	return a
}

// Handler routes the requests.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", a.only(http.MethodGet, a.healthz))
	mux.HandleFunc("/metrics", a.only(http.MethodGet, a.metrics))
	mux.HandleFunc("/v1/sites", a.auth(a.only(http.MethodGet, a.listSites)))
	mux.HandleFunc("/v1/sites/{site}", a.auth(a.siteHandler))
	// A lease has side effects (a pace slot, a use of the proxy's hour) and
	// a HEAD answer carries no body to hand its id over in: GET only.
	mux.HandleFunc("/v1/proxy", a.auth(a.strictly(http.MethodGet, a.lease)))
	mux.HandleFunc("/v1/report", a.auth(a.only(http.MethodPost, a.report)))
	mux.HandleFunc("/v1/proxies", a.auth(a.only(http.MethodGet, a.proxies)))
	mux.HandleFunc("/v1/stats", a.auth(a.only(http.MethodGet, a.stats)))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") && !a.authorized(r) {
			// Nothing about the API's paths for a caller without the token.
			writeError(w, http.StatusUnauthorized, "unauthorized", "Authorization: Bearer <token> is required", nil)
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint, see docs/API.md", nil)
	})
	return mux
}

func (a *API) authorized(r *http.Request) bool {
	if a.token == nil {
		return true
	}
	h := r.Header.Get("Authorization")
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok)), a.token) == 1
}

func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="free-proxy-collector"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "Authorization: Bearer <token> is required", nil)
			return
		}
		next(w, r)
	}
}

func (a *API) only(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method && !(method == http.MethodGet && r.Method == http.MethodHead) {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use "+method, nil)
			return
		}
		next(w, r)
	}
}

// strictly is only without the HEAD-for-GET allowance, for handlers whose GET
// changes something.
func (a *API) strictly(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use "+method, nil)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"internal","detail":"the answer could not be encoded"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// writeError answers {"error":code,"detail":detail} plus extra fields.
func writeError(w http.ResponseWriter, status int, code, detail string, extra map[string]any) {
	body := map[string]any{"error": code, "detail": detail}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, status, body)
}

func (a *API) healthz(w http.ResponseWriter, _ *http.Request) {
	ready, alive := a.pool.Health()
	writeJSON(w, http.StatusOK, map[string]any{"ready": ready, "alive": alive})
}

// Sites.

func (a *API) listSites(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sites": a.pool.Sites()})
}

func (a *API) siteHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("site")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		view, ok := a.pool.Site(name)
		if !ok {
			writeError(w, http.StatusNotFound, "unknown_site", fmt.Sprintf("no site %q is registered", name), nil)
			return
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPut:
		a.putSite(w, r, name)
	case http.MethodDelete:
		if !a.pool.DeleteSite(name) {
			writeError(w, http.StatusNotFound, "unknown_site", fmt.Sprintf("no site %q is registered", name), nil)
			return
		}
		log.Info(r.Context(), "site deleted", zap.String("site", name))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use GET, PUT or DELETE", nil)
	}
}

// siteBody is a site as a caller sends it, with the answer's own fields
// allowed so that an answer can be sent back as it is.
type siteBody struct {
	pool.SiteInput
	CreatedAt json.RawMessage `json:"created_at,omitempty"`
	UpdatedAt json.RawMessage `json:"updated_at,omitempty"`
}

func (a *API) putSite(w http.ResponseWriter, r *http.Request, name string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSiteBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("a site is at most %d bytes", maxSiteBody), nil)
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "the body could not be read", nil)
		return
	}
	var body siteBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "the body is not a site: "+err.Error(), nil)
		return
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "bad_request", "the body holds more than one JSON value", nil)
		return
	}
	view, created, err := a.pool.PutSite(name, body.SiteInput)
	var fe *pool.FieldError
	switch {
	case errors.As(err, &fe):
		writeError(w, http.StatusBadRequest, "bad_request", fe.Msg, map[string]any{"field": fe.Field})
		return
	case errors.Is(err, pool.ErrTooManySites):
		writeError(w, http.StatusConflict, "too_many_sites", fmt.Sprintf("at most %d sites can be registered", pool.MaxSites), nil)
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	log.Info(r.Context(), "site registered", zap.String("site", name), zap.Bool("created", created),
		zap.String("probe", view.Probe.Method+" "+view.Probe.URL))
	writeJSON(w, status, view)
}

// Leases.

// LeaseJSON is the answer of GET /v1/proxy.
type LeaseJSON struct {
	Lease     string `json:"lease"`
	Site      string `json:"site"`
	Scheme    string `json:"scheme"`
	Addr      string `json:"addr"`
	URL       string `json:"url"`
	Dial      string `json:"dial"`
	ExitIP    string `json:"exit_ip"`
	LatencyMS int    `json:"latency_ms"`
	ExpiresS  int    `json:"expires_in_s"`
}

func leaseJSON(l *pool.Lease) LeaseJSON {
	exit := ""
	if l.Exit.IsValid() {
		exit = l.Exit.String()
	}
	return LeaseJSON{
		Lease:     l.ID,
		Site:      l.Site,
		Scheme:    string(l.Proxy.Scheme),
		Addr:      l.Proxy.Addr.String(),
		URL:       l.Proxy.URL(),
		Dial:      l.Dial,
		ExitIP:    exit,
		LatencyMS: l.LatencyMS,
		ExpiresS:  int(l.ExpiresIn / time.Second),
	}
}

func (a *API) lease(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	wait := DefaultWait
	if v := q.Get("wait_ms"); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil || ms < 0 || time.Duration(ms)*time.Millisecond > pool.MaxWait {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("wait_ms: want 0 to %d", pool.MaxWait.Milliseconds()),
				map[string]any{"field": "wait_ms"})
			return
		}
		wait = time.Duration(ms) * time.Millisecond
	}
	var exclude []string
	for _, v := range q["exclude"] {
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				exclude = append(exclude, item)
			}
		}
	}
	site := q.Get("site")
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(a.stopping, cancel)
	defer stop()
	l, err := a.pool.Lease(ctx, pool.LeaseRequest{Site: site, Wait: wait, Exclude: exclude})
	if err != nil {
		a.leaseError(w, r, site, err)
		return
	}
	writeJSON(w, http.StatusOK, leaseJSON(l))
}

func (a *API) leaseError(w http.ResponseWriter, r *http.Request, site string, err error) {
	var un *pool.Unavailable
	switch {
	case errors.Is(err, pool.ErrUnknownSite):
		writeError(w, http.StatusNotFound, "unknown_site", fmt.Sprintf("no site %q is registered", site), nil)
	case errors.As(err, &un):
		retry := max(int(math.Ceil(un.RetryAfter.Seconds())), 1)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeError(w, http.StatusServiceUnavailable, un.Code, un.Detail,
			map[string]any{"usable": un.Usable, "retry_after_ms": max(un.RetryAfter.Milliseconds(), 0)})
	case r.Context().Err() != nil:
		// The caller went away; nobody reads this.
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "shutting_down", shutdownMessage, nil)
	}
}

// reportBody is the body of POST /v1/report.
type reportBody struct {
	Lease     string `json:"lease"`
	Site      string `json:"site"`
	Addr      string `json:"addr"`
	Scheme    string `json:"scheme"`
	Outcome   string `json:"outcome"`
	LatencyMS int    `json:"latency_ms"`
	Status    int    `json:"status"`
}

func (a *API) report(w http.ResponseWriter, r *http.Request) {
	var body reportBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReportBody))
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "the body is not a report: "+err.Error(), nil)
		return
	}
	o, err := pool.ParseOutcome(body.Outcome)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), map[string]any{"field": "outcome"})
		return
	}
	if body.Lease == "" && body.Addr == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "a report names a lease, or a site and an addr", map[string]any{"field": "lease"})
		return
	}
	if body.Status != 0 && (body.Status < 100 || body.Status > 599) {
		writeError(w, http.StatusBadRequest, "bad_request", "status: not an HTTP status", map[string]any{"field": "status"})
		return
	}
	if body.LatencyMS < 0 || body.LatencyMS > 600000 {
		writeError(w, http.StatusBadRequest, "bad_request", "latency_ms: want 0 to 600000", map[string]any{"field": "latency_ms"})
		return
	}
	err = a.pool.Report(pool.Report{Lease: body.Lease, Site: body.Site, Addr: body.Addr, Scheme: body.Scheme,
		Outcome: o, LatencyMS: body.LatencyMS, Status: body.Status})
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, pool.ErrUnknownLease):
		writeError(w, http.StatusNotFound, "unknown_lease", "the lease is unknown, expired or reported already; report by site and addr instead", nil)
	case errors.Is(err, pool.ErrUnknownSite):
		writeError(w, http.StatusNotFound, "unknown_site", fmt.Sprintf("no site %q is registered", body.Site), nil)
	case errors.Is(err, pool.ErrUnknownProxy):
		writeError(w, http.StatusNotFound, "unknown_proxy", "no candidate has that address", nil)
	default:
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
	}
}

// Lists.

func (a *API) proxies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	site := q.Get("site")
	limit := DefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > maxLimit {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("limit: want 0 to %d", maxLimit), map[string]any{"field": "limit"})
			return
		}
		limit = n
	}
	format := q.Get("format")
	switch format {
	case "", "json", "res", "txt":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "format: want json, res or txt", map[string]any{"field": "format"})
		return
	}
	list, err := a.pool.Best(site, limit)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown_site", fmt.Sprintf("no site %q is registered", site), nil)
		return
	}
	switch format {
	case "res":
		out := make([]collection.Proxy, 0, len(list))
		for _, pv := range list {
			if p, ok := resProxy(pv); ok {
				out = append(out, p)
			}
		}
		writeJSON(w, http.StatusOK, out)
	case "txt":
		var b strings.Builder
		for _, pv := range list {
			b.WriteString(pv.URL)
			b.WriteByte('\n')
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, b.String())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"site": site, "count": len(list), "proxies": list})
	}
}

// resProxy is a proxy as the one-shot command writes it into res.json.
func resProxy(pv pool.ProxyView) (collection.Proxy, bool) {
	ap, err := netip.ParseAddrPort(pv.Addr)
	if err != nil {
		return collection.Proxy{}, false
	}
	t := collection.ProxyTypeHTTP
	if pv.Scheme == "socks5" {
		t = collection.ProxyTypeSOCKS5
	}
	return collection.Proxy{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port()), Type: t}, true
}

// StatsJSON is the answer of GET /v1/stats.
type StatsJSON struct {
	pool.Stats
	Gateway *GatewayStats `json:"gateway,omitempty"`
}

// poolStats is the pool's numbers with the captcha collectors' own filled
// in.
func (a *API) poolStats() pool.Stats {
	st := a.pool.Stats()
	if a.captcha != nil {
		for i := range st.Sources {
			if st.Sources[i].Kind == "captcha" {
				st.Sources[i].Captcha = a.captcha(st.Sources[i].Name)
			}
		}
	}
	return st
}

func (a *API) stats(w http.ResponseWriter, _ *http.Request) {
	st := StatsJSON{Stats: a.poolStats()}
	if a.gateway != nil {
		st.Gateway = a.gateway()
	}
	writeJSON(w, http.StatusOK, st)
}
