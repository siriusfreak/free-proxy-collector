// Package service is the `serve` mode: the pool of free proxies behind an
// HTTP API, an optional CONNECT gateway, the sources that feed the pool and
// the state file that carries it across restarts.
package service

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/netguard"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Settings are the service's configuration, read from the environment.
type Settings struct {
	Listen        string // FPC_LISTEN
	GatewayListen string // FPC_GATEWAY_LISTEN; "" = no gateway
	APIToken      string // FPC_API_TOKEN; "" = no authentication
	StateFile     string // FPC_STATE_FILE; "" = start empty, keep nothing
	Lists         []textlists.Source
	File          string // FPC_FILE: a res.json to import
	LivenessURL   string
	LivenessConc  int
	ValidateConc  int
	NAT64         netip.Prefix
	Deny          []netip.Prefix // FPC_DENY: ranges never connected to, on top of the built-in rule
	MaxCandidates int
	LogLevel      string
	LogJSON       bool

	LiveInterval    time.Duration // FPC_LIVE_INTERVAL
	DeadInterval    time.Duration // FPC_DEAD_INTERVAL
	ListsInterval   time.Duration // FPC_LISTS_INTERVAL
	CaptchaInterval time.Duration // FPC_CAPTCHA_INTERVAL
	SaveInterval    time.Duration // how often the state file is written

	// ConfigFile is the one-shot command's YAML (--config), read only for its
	// captcha collectors.
	ConfigFile string

	// The captcha collectors (captcha.go). They run when there is a key.
	RuCaptchaKey      string   // FPC_RUCAPTCHA_KEY; never logged
	CaptchaCollectors []string // FPC_CAPTCHA_COLLECTORS; nil = the YAML's or the default set
	CaptchaDaily      int      // FPC_CAPTCHA_DAILY: solves in 24 hours, shared
	CaptchaMaxPages   int      // FPC_CAPTCHA_MAX_PAGES: pages per run of one collector
	ChromePath        string   // FPC_CHROME_PATH
	ChromeNoSandbox   bool     // FPC_CHROME_NO_SANDBOX
}

// String leaves the secrets out: a Settings printed by mistake must not
// carry them.
func (s Settings) String() string {
	c := s
	if c.APIToken != "" {
		c.APIToken = "[set]"
	}
	if c.RuCaptchaKey != "" {
		c.RuCaptchaKey = "[set]"
	}
	type plain Settings
	return fmt.Sprintf("%+v", plain(c))
}

// Defaults that are the service's and not the pool's.
const (
	DefaultListen        = ":8080"
	DefaultListsInterval = 30 * time.Minute
	// DefaultMaxCandidates bounds the pool when FPC_MAX_CANDIDATES is not
	// set. The built-in lists name about 30,000 addresses; a list that suddenly
	// names millions (they are strangers' files) would otherwise fill the
	// pod's memory and the state file. 0 set explicitly is no cap.
	DefaultMaxCandidates   = 100_000
	DefaultCaptchaInterval = 6 * time.Hour
	DefaultSaveInterval    = time.Minute
)

// Getenv is os.Getenv, or a map in tests.
type Getenv func(string) string

// LoadSettings reads the environment. Every error names the variable, so
// that a typo in a manifest stops the pod with a message that says where.
func LoadSettings(env Getenv) (Settings, error) {
	s := Settings{
		Listen:          DefaultListen,
		LivenessURL:     pool.DefaultLivenessURL,
		LivenessConc:    pool.DefaultLivenessConcurrency,
		ValidateConc:    pool.DefaultValidateConcurrency,
		LogLevel:        "info",
		LogJSON:         true,
		LiveInterval:    pool.DefaultLiveInterval,
		DeadInterval:    pool.DefaultDeadInterval,
		ListsInterval:   DefaultListsInterval,
		CaptchaInterval: DefaultCaptchaInterval,
		CaptchaDaily:    DefaultCaptchaDaily,
		CaptchaMaxPages: DefaultCaptchaMaxPages,
		SaveInterval:    DefaultSaveInterval,
		Lists:           append([]textlists.Source(nil), textlists.WellKnown...),
	}
	get := func(name string) string { return strings.TrimSpace(env(name)) }
	fail := func(name, format string, args ...any) error {
		return fmt.Errorf("%s: %s", name, fmt.Sprintf(format, args...))
	}

	if v := get("FPC_LISTEN"); v != "" {
		if err := checkListen(v); err != nil {
			return s, fail("FPC_LISTEN", "%v", err)
		}
		s.Listen = v
	}
	if v := get("FPC_GATEWAY_LISTEN"); v != "" {
		if err := checkListen(v); err != nil {
			return s, fail("FPC_GATEWAY_LISTEN", "%v", err)
		}
		s.GatewayListen = v
	}
	s.APIToken = get("FPC_API_TOKEN")
	if strings.ContainsAny(s.APIToken, " \t\r\n") {
		return s, fail("FPC_API_TOKEN", "holds white space, which no Authorization header can carry")
	}
	s.StateFile = get("FPC_STATE_FILE")
	s.File = get("FPC_FILE")

	if v := get("FPC_LISTS"); v != "" {
		lists, err := ParseLists(v)
		if err != nil {
			return s, fail("FPC_LISTS", "%v", err)
		}
		s.Lists = lists
	}
	if v := get("FPC_LIVENESS_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return s, fail("FPC_LIVENESS_URL", "%q: want an https URL", v)
		}
		s.LivenessURL = v
	}
	s.RuCaptchaKey = get("FPC_RUCAPTCHA_KEY")
	if strings.ContainsAny(s.RuCaptchaKey, " \t\r\n\"\\") {
		return s, fail("FPC_RUCAPTCHA_KEY", "holds white space or quotes; a ruCaptcha key is 32 hexadecimal digits")
	}
	if v := get("FPC_CAPTCHA_COLLECTORS"); v != "" {
		s.CaptchaCollectors = []string{}
		if !strings.EqualFold(v, "none") {
			seen := map[string]bool{}
			for _, n := range strings.Split(v, ",") {
				n = strings.TrimSpace(n)
				if n == "" || seen[n] {
					continue
				}
				if !isCaptchaCollector(n) {
					return s, fail("FPC_CAPTCHA_COLLECTORS", "%q: the collectors are %s, or none", n, strings.Join(CaptchaCollectorNames, ", "))
				}
				seen[n] = true
				s.CaptchaCollectors = append(s.CaptchaCollectors, n)
			}
		}
	}
	s.ChromePath = get("FPC_CHROME_PATH")
	switch v := strings.ToLower(get("FPC_CHROME_NO_SANDBOX")); v {
	case "", "false", "0", "no":
	case "true", "1", "yes":
		s.ChromeNoSandbox = true
	default:
		return s, fail("FPC_CHROME_NO_SANDBOX", "%q: want true or false", v)
	}
	var err error
	if s.CaptchaDaily, err = intVar(get, "FPC_CAPTCHA_DAILY", s.CaptchaDaily, 0, 1000); err != nil {
		return s, err
	}
	if s.CaptchaMaxPages, err = intVar(get, "FPC_CAPTCHA_MAX_PAGES", s.CaptchaMaxPages, 1, 100); err != nil {
		return s, err
	}
	if s.LivenessConc, err = intVar(get, "FPC_LIVENESS_CONCURRENCY", s.LivenessConc, 1, 5000); err != nil {
		return s, err
	}
	if s.ValidateConc, err = intVar(get, "FPC_VALIDATE_CONCURRENCY", s.ValidateConc, 1, 1000); err != nil {
		return s, err
	}
	if s.MaxCandidates, err = intVar(get, "FPC_MAX_CANDIDATES", DefaultMaxCandidates, 0, 10_000_000); err != nil {
		return s, err
	}
	if s.NAT64, err = netguard.ParseNAT64(get("FPC_NAT64_PREFIX")); err != nil {
		return s, fail("FPC_NAT64_PREFIX", "%v", err)
	}
	if s.Deny, err = netguard.ParsePrefixes(get("FPC_DENY")); err != nil {
		return s, fail("FPC_DENY", "%v", err)
	}
	if v := get("FPC_LOG_LEVEL"); v != "" {
		if _, err := log.ParseLevel(v); err != nil {
			return s, fail("FPC_LOG_LEVEL", "%v", err)
		}
		s.LogLevel = v
	}
	switch v := strings.ToLower(get("FPC_LOG_FORMAT")); v {
	case "", "json":
	case "console", "text":
		s.LogJSON = false
	default:
		return s, fail("FPC_LOG_FORMAT", "%q: want json or console", v)
	}
	durations := []struct {
		name     string
		dst      *time.Duration
		min, max time.Duration
	}{
		{"FPC_LIVE_INTERVAL", &s.LiveInterval, 10 * time.Second, 24 * time.Hour},
		{"FPC_DEAD_INTERVAL", &s.DeadInterval, time.Minute, 7 * 24 * time.Hour},
		{"FPC_LISTS_INTERVAL", &s.ListsInterval, time.Minute, 7 * 24 * time.Hour},
		{"FPC_CAPTCHA_INTERVAL", &s.CaptchaInterval, 10 * time.Minute, 30 * 24 * time.Hour},
	}
	for _, d := range durations {
		v := get(d.name)
		if v == "" {
			continue
		}
		x, err := time.ParseDuration(v)
		if err != nil || x < d.min || x > d.max {
			return s, fail(d.name, "%q: want a duration from %s to %s, such as 30m", v, d.min, d.max)
		}
		*d.dst = x
	}
	// Without a token /v1 is open to anyone who reaches the port: sites can
	// be registered (each a probe through every proxy), deleted, or reported
	// refused. A Secret that lacks the key must not turn into an open API, so
	// a listener beyond loopback wants a token, unless that is asked for.
	switch v := strings.ToLower(get("FPC_ALLOW_NO_TOKEN")); v {
	case "", "false", "0", "no":
		if s.APIToken == "" && !loopbackListen(s.Listen) {
			return s, fail("FPC_API_TOKEN", "is not set and FPC_LISTEN %q is not a loopback address: set a token, or FPC_ALLOW_NO_TOKEN=true for an open API", s.Listen)
		}
	case "true", "1", "yes":
	default:
		return s, fail("FPC_ALLOW_NO_TOKEN", "%q: want true or false", v)
	}
	return s, nil
}

// loopbackListen reports whether a listen address takes connections from
// this machine only.
func loopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func intVar(get func(string) string, name string, def, lo, hi int) (int, error) {
	v := get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s: %q: want a whole number from %d to %d", name, v, lo, hi)
	}
	return n, nil
}

// checkListen accepts what net.Listen takes for TCP: "[::]:8080", ":8080",
// "127.0.0.1:18080".
func checkListen(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%q: want host:port, such as [::]:8080", v)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("%q: the port is not a number up to 65535", v)
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil && host != "localhost" {
			return fmt.Errorf("%q: listen on an address, not a name", v)
		}
	}
	return nil
}

// ParseLists reads FPC_LISTS: comma-separated URLs of plain ip:port lists, or
// "none" for no lists at all. A URL may be prefixed with its kind,
// "socks5=https://..." or "http=https://..."; without one a URL of the
// built-in set keeps its kind, and any other is a SOCKS5 list when its URL
// says "socks5", a SOCKS4 one (skipped) when it says "socks4", and HTTP
// otherwise.
func ParseLists(v string) ([]textlists.Source, error) {
	if strings.EqualFold(strings.TrimSpace(v), "none") {
		return []textlists.Source{}, nil
	}
	var out []textlists.Source
	seen := map[string]bool{}
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		kind := ""
		if k, rest, ok := strings.Cut(item, "="); ok && !strings.Contains(k, "/") {
			kind, item = strings.ToLower(k), rest
		}
		u, err := url.Parse(item)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("%q is not an http(s) URL", item)
		}
		if seen[item] {
			continue
		}
		seen[item] = true
		src := textlists.Source{URL: item}
		known := false
		for _, w := range textlists.WellKnown {
			if w.URL == item {
				src, known = w, true
			}
		}
		if !known {
			src.Name = listName(u)
			low := strings.ToLower(item)
			switch {
			case strings.Contains(low, "socks5"):
				src.Type = collection.ProxyTypeSOCKS5
			case strings.Contains(low, "socks4"):
				src.Type = collection.ProxyTypeSOCKS4
			default:
				src.Type = collection.ProxyTypeHTTP
			}
		}
		switch kind {
		case "":
		case "http", "https":
			src.Type = collection.ProxyTypeHTTP
		case "socks5":
			src.Type = collection.ProxyTypeSOCKS5
		case "socks4":
			src.Type = collection.ProxyTypeSOCKS4
		default:
			return nil, fmt.Errorf("%q: the kind of a list is http, socks5 or socks4", kind)
		}
		out = append(out, src)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no URL in it; \"none\" turns the lists off")
	}
	return out, nil
}

// listName names a list by its host and path, for the stats and the metrics.
func listName(u *url.URL) string {
	name := u.Host + u.Path
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}
