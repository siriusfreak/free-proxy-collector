package pool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/wire"
)

// Defaults and bounds of a site's settings.
const (
	DefaultPerProxyHour = 20
	DefaultMinUsable    = 15
	DefaultRevalidateS  = 1800
	DefaultRefusedRestS = 6 * 3600
	DefaultProbeTimeout = 15 * time.Second

	minRevalidateS = 60
	maxRestS       = 7 * 24 * 3600
	maxPaceMS      = 10 * 60 * 1000
	maxSubstrings  = 16
	maxSubstring   = 512
	maxStatuses    = 32
	maxHeaders     = 32
	maxHeaderValue = 4096
	maxProbeBody   = 64 << 10
	maxProbeURL    = 4096
	maxSiteName    = 64

	// maxAnswer is how much of a probe's answer is looked at. The largest
	// page the first caller reads is about 2 MB; what lies beyond 16 MB is
	// not a page.
	maxAnswer = 16 << 20
)

// Probe is the request that tells whether a site accepts a proxy: a cheap,
// real call whose answer holds the site's data.
type Probe struct {
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"`
	TimeoutMS int               `json:"timeout_ms"`
}

// Accept says which answer holds the site's data.
type Accept struct {
	// Statuses that count; empty = any 2xx.
	Statuses []int `json:"statuses"`
	// Contains are substrings that must all be in the body.
	Contains []string `json:"contains"`
}

// Refuse says which answer is the site turning the address away.
type Refuse struct {
	Statuses []int `json:"statuses"`
	// Contains are substrings any of which in the body means refusal.
	Contains []string `json:"contains"`
	// Location are substrings any of which in the Location of a redirect
	// means refusal ("/help/bots").
	Location []string `json:"location"`
}

// SiteConfig is a registered site: the probe, the rules and the limits, with
// every default filled in.
type SiteConfig struct {
	Probe  Probe  `json:"probe"`
	Accept Accept `json:"accept"`
	Refuse Refuse `json:"refuse"`
	// PaceMS is the least time between two leases of the site, over all
	// callers together. 0 = none.
	PaceMS int `json:"pace_ms"`
	// PerProxyHour is how many leases one proxy gets per hour for the site.
	PerProxyHour int `json:"per_proxy_hour"`
	// MinUsable starts a validation pass when fewer usable proxies remain.
	MinUsable int `json:"min_usable"`
	// RevalidateS starts one after this long at the latest.
	RevalidateS int `json:"revalidate_s"`
	// RefusedRestS is how long a refused proxy rests before a pass tries it
	// again.
	RefusedRestS int `json:"refused_rest_s"`
}

// SiteInput is a site as a caller writes it. A number that is left out takes
// its default; the probe and the rules are taken as they are.
type SiteInput struct {
	Probe        Probe  `json:"probe"`
	Accept       Accept `json:"accept"`
	Refuse       Refuse `json:"refuse"`
	PaceMS       *int   `json:"pace_ms"`
	PerProxyHour *int   `json:"per_proxy_hour"`
	MinUsable    *int   `json:"min_usable"`
	RevalidateS  *int   `json:"revalidate_s"`
	RefusedRestS *int   `json:"refused_rest_s"`

	// Site and Numbers are what the service answers with next to the
	// settings. They are accepted and ignored, so that an answer can be sent
	// back as it is; a name that differs from the one in the path is an error.
	Site    *string         `json:"site,omitempty"`
	Numbers json.RawMessage `json:"numbers,omitempty"`
}

// FieldError is a setting of a site that cannot be taken.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }

func bad(field, format string, args ...any) error {
	return &FieldError{Field: field, Msg: fmt.Sprintf(format, args...)}
}

// CheckSiteName says whether name can be a site: 1 to 64 of a-z, 0-9, ".",
// "_" and "-", starting with a letter or a digit. It is a path segment, a
// label of the metrics and the user name of the gateway, hence the short
// alphabet.
func CheckSiteName(name string) error {
	if name == "" {
		return bad("site", "the empty name is the built-in site of every live proxy and cannot be registered")
	}
	if len(name) > maxSiteName {
		return bad("site", "longer than %d characters", maxSiteName)
	}
	for i, r := range name {
		letter := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if letter || (i > 0 && (r == '.' || r == '_' || r == '-')) {
			continue
		}
		return bad("site", "want a-z, 0-9, '.', '_' and '-', starting with a letter or a digit")
	}
	return nil
}

// hopHeaders are headers of the connection, not of the request: the transport
// writes them itself, and through a tunnel they would only confuse.
var hopHeaders = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Proxy-Authorization": true, "Keep-Alive": true,
	"Transfer-Encoding": true, "Te": true, "Trailer": true, "Upgrade": true, "Content-Length": true, "Host": true,
}

// Normalize checks a site as a caller wrote it and fills in the defaults,
// with the built-in address rule.
func (in SiteInput) Normalize(name string) (SiteConfig, error) {
	return in.normalize(name, builtinGuard)
}

// normalize is Normalize with the pool's address rule, which may deny more.
func (in SiteInput) normalize(name string, guard *netguard.Policy) (SiteConfig, error) {
	var c SiteConfig
	if err := CheckSiteName(name); err != nil {
		return c, err
	}
	if in.Site != nil && *in.Site != name {
		return c, bad("site", "the body names %q, the path names %q", *in.Site, name)
	}

	// The probe.
	c.Probe.Method = strings.ToUpper(strings.TrimSpace(in.Probe.Method))
	if c.Probe.Method == "" {
		c.Probe.Method = http.MethodGet
	}
	switch c.Probe.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return c, bad("probe.method", "%q: a probe is a GET, a HEAD or a POST", in.Probe.Method)
	}
	c.Probe.URL = strings.TrimSpace(in.Probe.URL)
	if err := checkProbeURL(c.Probe.URL, guard); err != nil {
		return c, err
	}
	c.Probe.Headers = map[string]string{}
	if len(in.Probe.Headers) > maxHeaders {
		return c, bad("probe.headers", "more than %d headers", maxHeaders)
	}
	for k, v := range in.Probe.Headers {
		key := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if key == "" || strings.ContainsAny(key, " \t\r\n:\"(),/;<=>?@[\\]{}") {
			return c, bad("probe.headers", "%q is not a header name", k)
		}
		if hopHeaders[key] {
			return c, bad("probe.headers", "%s belongs to the connection and is written by the service itself", key)
		}
		if len(v) > maxHeaderValue || strings.ContainsAny(v, "\r\n\x00") {
			return c, bad("probe.headers", "the value of %s has a line break or is over %d bytes", key, maxHeaderValue)
		}
		if _, twice := c.Probe.Headers[key]; twice {
			return c, bad("probe.headers", "%s is given twice", key)
		}
		c.Probe.Headers[key] = v
	}
	c.Probe.Body = in.Probe.Body
	if len(c.Probe.Body) > maxProbeBody {
		return c, bad("probe.body", "over %d bytes", maxProbeBody)
	}
	if c.Probe.Body != "" && c.Probe.Method != http.MethodPost {
		return c, bad("probe.body", "only a POST carries a body")
	}
	c.Probe.TimeoutMS = in.Probe.TimeoutMS
	if c.Probe.TimeoutMS == 0 {
		c.Probe.TimeoutMS = int(DefaultProbeTimeout / time.Millisecond)
	}
	if c.Probe.TimeoutMS < 1000 || c.Probe.TimeoutMS > 60000 {
		return c, bad("probe.timeout_ms", "%d: want 1000 to 60000", in.Probe.TimeoutMS)
	}

	// The rules.
	var err error
	if c.Accept.Statuses, err = cleanStatuses("accept.statuses", in.Accept.Statuses); err != nil {
		return c, err
	}
	if c.Refuse.Statuses, err = cleanStatuses("refuse.statuses", in.Refuse.Statuses); err != nil {
		return c, err
	}
	for _, s := range c.Accept.Statuses {
		if slices.Contains(c.Refuse.Statuses, s) {
			return c, bad("refuse.statuses", "%d is accepted and refused at once", s)
		}
	}
	if c.Accept.Contains, err = cleanSubstrings("accept.contains", in.Accept.Contains); err != nil {
		return c, err
	}
	if c.Refuse.Contains, err = cleanSubstrings("refuse.contains", in.Refuse.Contains); err != nil {
		return c, err
	}
	if c.Refuse.Location, err = cleanSubstrings("refuse.location", in.Refuse.Location); err != nil {
		return c, err
	}
	if c.Probe.Method == http.MethodHead && len(c.Accept.Contains)+len(c.Refuse.Contains) > 0 {
		return c, bad("probe.method", "the answer to a HEAD has no body to look into")
	}

	// The limits.
	c.PaceMS = deref(in.PaceMS, 0)
	if c.PaceMS < 0 || c.PaceMS > maxPaceMS {
		return c, bad("pace_ms", "%d: want 0 to %d", c.PaceMS, maxPaceMS)
	}
	c.PerProxyHour = deref(in.PerProxyHour, DefaultPerProxyHour)
	if c.PerProxyHour < 1 || c.PerProxyHour > 100000 {
		return c, bad("per_proxy_hour", "%d: want 1 or more", c.PerProxyHour)
	}
	c.MinUsable = deref(in.MinUsable, DefaultMinUsable)
	if c.MinUsable < 0 || c.MinUsable > 100000 {
		return c, bad("min_usable", "%d: want 0 or more", c.MinUsable)
	}
	c.RevalidateS = deref(in.RevalidateS, DefaultRevalidateS)
	if c.RevalidateS < minRevalidateS || c.RevalidateS > maxRestS {
		// A pass is one request per live address: a site must not get one
		// every few seconds because of a typing mistake.
		return c, bad("revalidate_s", "%d: want %d to %d", c.RevalidateS, minRevalidateS, maxRestS)
	}
	c.RefusedRestS = deref(in.RefusedRestS, DefaultRefusedRestS)
	if c.RefusedRestS < minRevalidateS || c.RefusedRestS > maxRestS {
		return c, bad("refused_rest_s", "%d: want %d to %d", c.RefusedRestS, minRevalidateS, maxRestS)
	}
	return c, nil
}

func deref(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

func checkProbeURL(raw string, guard *netguard.Policy) error {
	if raw == "" {
		return bad("probe.url", "is required")
	}
	if len(raw) > maxProbeURL {
		return bad("probe.url", "over %d bytes", maxProbeURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("probe.url", "does not parse")
	}
	if u.Scheme != "https" {
		// Nothing travels in the clear through a stranger's proxy, and a
		// proxy could answer a plain request with anything.
		return bad("probe.url", "want an https URL")
	}
	if u.Host == "" || u.Hostname() == "" {
		return bad("probe.url", "has no host")
	}
	if u.User != nil {
		return bad("probe.url", "credentials do not belong in a probe: it goes through strangers' proxies")
	}
	if u.Fragment != "" {
		return bad("probe.url", "has a fragment, which is never sent")
	}
	// The proxy resolves and connects to the host, not this process; still,
	// a validation pass sends the probe through hundreds of strangers'
	// proxies, so it must not ask them for their own loopback, LAN or cloud
	// metadata. The same rule as the gateway's targets.
	if err := guard.TargetAllowed(u.Hostname()); err != nil {
		return bad("probe.url", "%s: %v", u.Hostname(), err)
	}
	switch u.Port() {
	case "", "443", "8443":
	default:
		return bad("probe.url", "port %s: a probe goes to 443 or 8443 only, not to other services of a host", u.Port())
	}
	return nil
}

// builtinGuard is the address rule without an operator's additions.
var builtinGuard = netguard.New(nil)

func cleanStatuses(field string, in []int) ([]int, error) {
	out := []int{}
	if len(in) > maxStatuses {
		return nil, bad(field, "more than %d statuses", maxStatuses)
	}
	for _, s := range in {
		if s < 100 || s > 599 {
			return nil, bad(field, "%d is not an HTTP status", s)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
}

func cleanSubstrings(field string, in []string) ([]string, error) {
	out := []string{}
	if len(in) > maxSubstrings {
		return nil, bad(field, "more than %d substrings", maxSubstrings)
	}
	for _, s := range in {
		if s == "" {
			return nil, bad(field, "an empty substring is in every answer")
		}
		if len(s) > maxSubstring {
			return nil, bad(field, "a substring over %d bytes", maxSubstring)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// rules is the part of a site that decides what an answer means. When it
// changes, what was learnt under the old rules is void.
func (c *SiteConfig) rules() string {
	raw, _ := json.Marshal(struct {
		P Probe
		A Accept
		R Refuse
	}{c.Probe, c.Accept, c.Refuse})
	return string(raw)
}

// request is the probe as the wire sends it.
func (c *SiteConfig) request() wire.Request {
	h := http.Header{}
	for k, v := range c.Probe.Headers {
		h.Set(k, v)
	}
	return wire.Request{
		Method:  c.Probe.Method,
		URL:     c.Probe.URL,
		Header:  h,
		Body:    []byte(c.Probe.Body),
		Timeout: time.Duration(c.Probe.TimeoutMS) * time.Millisecond,
	}
}

// judge reads the answer to a probe and says what the site made of the proxy
// that carried it, and why. A proxy can return anything, so "accepted" needs
// the status and every substring of the site's own data; a known refusal is
// the site's word about the address; everything else (a proxy's own error
// page, a body that broke off) is the proxy's failure.
func (c *SiteConfig) judge(resp *http.Response) (Outcome, string) {
	status := resp.StatusCode
	if slices.Contains(c.Refuse.Statuses, status) {
		return Refused, "HTTP " + strconv.Itoa(status)
	}
	if status >= 300 && status <= 399 {
		loc := resp.Header.Get("Location")
		for _, s := range c.Refuse.Location {
			if strings.Contains(loc, s) {
				return Refused, "HTTP " + strconv.Itoa(status) + " to a page of refusal"
			}
		}
	}
	nRefuse := len(c.Refuse.Contains)
	needles := make([][]byte, 0, nRefuse+len(c.Accept.Contains))
	for _, s := range c.Refuse.Contains {
		needles = append(needles, []byte(s))
	}
	for _, s := range c.Accept.Contains {
		needles = append(needles, []byte(s))
	}
	// The first sign of a refusal settles it: the rest of the page is not read.
	found, err := scan(resp.Body, needles, func(i int) bool { return i < nRefuse }, maxAnswer)
	for i := 0; i < nRefuse; i++ {
		if found[i] {
			return Refused, "the body holds a sign of refusal"
		}
	}
	if err != nil {
		return Failed, "the body broke off"
	}
	ok := status >= 200 && status <= 299
	if len(c.Accept.Statuses) > 0 {
		ok = slices.Contains(c.Accept.Statuses, status)
	}
	if !ok {
		return Failed, "HTTP " + strconv.Itoa(status)
	}
	for i := nRefuse; i < len(needles); i++ {
		if !found[i] {
			return Failed, "the body lacks the site's data"
		}
	}
	return OK, ""
}

// scan reads r to its end, or to limit bytes, and reports which needles it
// holds. It keeps no more than one read and the longest needle in memory,
// however large the page: thirty probes in flight must not hold thirty pages.
// When stop says so for a needle just found, the reading ends at once.
func scan(r io.Reader, needles [][]byte, stop func(i int) bool, limit int64) ([]bool, error) {
	found := make([]bool, len(needles))
	longest := 0
	for _, n := range needles {
		longest = max(longest, len(n))
	}
	const chunk = 32 << 10
	buf := make([]byte, max(longest-1, 0)+chunk)
	carry := 0 // bytes at the start of buf kept from the read before
	var total int64
	for total < limit {
		want := int(min(int64(chunk), limit-total))
		n, err := r.Read(buf[carry : carry+want])
		if n > 0 {
			total += int64(n)
			window := buf[:carry+n]
			for i, needle := range needles {
				if !found[i] && bytes.Contains(window, needle) {
					found[i] = true
					if stop != nil && stop(i) {
						return found, nil
					}
				}
			}
			// A needle may lie across two reads: keep the tail it could
			// start in.
			keep := min(max(longest-1, 0), len(window))
			copy(buf, window[len(window)-keep:])
			carry = keep
		}
		if err == io.EOF {
			return found, nil
		}
		if err != nil {
			return found, err
		}
	}
	return found, nil
}
