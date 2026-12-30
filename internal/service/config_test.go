package service

import (
	"strings"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/pool"
)

func envOf(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestLoadSettingsDefaults(t *testing.T) {
	s, err := LoadSettings(envOf(map[string]string{"FPC_ALLOW_NO_TOKEN": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != ":8080" || s.GatewayListen != "" || s.APIToken != "" || s.StateFile != "" || s.File != "" {
		t.Errorf("listeners and files: %+v", s)
	}
	if len(s.Lists) != len(textlists.WellKnown) {
		t.Errorf("lists: %d, want the %d built-in ones", len(s.Lists), len(textlists.WellKnown))
	}
	if s.LivenessURL != pool.DefaultLivenessURL || s.LivenessConc != 150 || s.ValidateConc != 30 || s.MaxCandidates != DefaultMaxCandidates {
		t.Errorf("pool settings: %+v", s)
	}
	if s.NAT64.IsValid() || s.LogLevel != "info" || !s.LogJSON {
		t.Errorf("nat64/log: %+v", s)
	}
	if s.LiveInterval != 5*time.Minute || s.DeadInterval != 2*time.Hour || s.ListsInterval != 30*time.Minute {
		t.Errorf("intervals: %+v", s)
	}
}

func TestLoadSettingsReadsEverything(t *testing.T) {
	s, err := LoadSettings(envOf(map[string]string{
		"FPC_LISTEN":                "[::]:8080",
		"FPC_GATEWAY_LISTEN":        "[::]:3128",
		"FPC_API_TOKEN":             "s3cret",
		"FPC_STATE_FILE":            "/data/state.json",
		"FPC_LISTS":                 "https://example.org/a.txt, socks5=https://example.org/b.txt",
		"FPC_FILE":                  "/data/res.json",
		"FPC_LIVENESS_URL":          "https://ip.example/",
		"FPC_LIVENESS_CONCURRENCY":  "20",
		"FPC_VALIDATE_CONCURRENCY":  "5",
		"FPC_NAT64_PREFIX":          "2001:db8:64::/96",
		"FPC_MAX_CANDIDATES":        "2500",
		"FPC_LOG_LEVEL":             "debug",
		"FPC_LOG_FORMAT":            "console",
		"FPC_DENY":                  "203.0.113.0/24,198.51.100.9",
		"FPC_LISTS_INTERVAL":        "10m",
		"FPC_LIVE_INTERVAL":         "1m",
		"FPC_DEAD_INTERVAL":         "30m",
		"FPC_CAPTCHA_INTERVAL":      "12h",
		"FPC_SOMETHING_UNKNOWN_SET": "is ignored",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "[::]:8080" || s.GatewayListen != "[::]:3128" || s.APIToken != "s3cret" || s.StateFile != "/data/state.json" {
		t.Errorf("%+v", s)
	}
	if len(s.Lists) != 2 || s.Lists[0].Type != collection.ProxyTypeHTTP || s.Lists[1].Type != collection.ProxyTypeSOCKS5 {
		t.Errorf("lists: %+v", s.Lists)
	}
	if s.NAT64.String() != "2001:db8:64::/96" || s.MaxCandidates != 2500 || s.LivenessConc != 20 || s.ValidateConc != 5 {
		t.Errorf("%+v", s)
	}
	if len(s.Deny) != 2 || s.LogJSON || s.LogLevel != "debug" {
		t.Errorf("%+v", s)
	}
	if s.ListsInterval != 10*time.Minute || s.LiveInterval != time.Minute || s.DeadInterval != 30*time.Minute || s.CaptchaInterval != 12*time.Hour {
		t.Errorf("intervals: %+v", s)
	}
}

func TestLoadSettingsNamesTheVariable(t *testing.T) {
	for name, value := range map[string]string{
		"FPC_LISTEN":               "8080",
		"FPC_GATEWAY_LISTEN":       "proxy.local:3128",
		"FPC_API_TOKEN":            "two words",
		"FPC_LISTS":                "ftp://example.org/x",
		"FPC_LIVENESS_URL":         "http://api.ipify.org",
		"FPC_LIVENESS_CONCURRENCY": "0",
		"FPC_VALIDATE_CONCURRENCY": "many",
		"FPC_NAT64_PREFIX":         "64:ff9b::/64",
		"FPC_MAX_CANDIDATES":       "-1",
		"FPC_LOG_LEVEL":            "loud",
		"FPC_LOG_FORMAT":           "xml",
		"FPC_DENY":                 "2001:db8::/32",
		"FPC_LISTS_INTERVAL":       "5s",
		"FPC_LIVE_INTERVAL":        "soon",
	} {
		_, err := LoadSettings(envOf(map[string]string{name: value}))
		if err == nil || !strings.HasPrefix(err.Error(), name+":") {
			t.Errorf("%s=%q: error %v, want one that starts with the variable's name", name, value, err)
		}
	}
}

func TestParseLists(t *testing.T) {
	got, err := ParseLists(textlists.WellKnown[1].URL + ",https://example.org/socks4.txt,https://example.org/list?x=1, http=https://example.org/socks5-but-http.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	if got[0] != textlists.WellKnown[1] {
		t.Errorf("a built-in URL keeps its name and kind: %+v", got[0])
	}
	if got[1].Type != collection.ProxyTypeSOCKS4 || got[2].Type != collection.ProxyTypeHTTP || got[3].Type != collection.ProxyTypeHTTP {
		t.Errorf("kinds: %+v", got)
	}
	if got[2].Name != "example.org/list" {
		t.Errorf("name: %q", got[2].Name)
	}
	if none, err := ParseLists("none"); err != nil || len(none) != 0 {
		t.Errorf("none: %v %v", none, err)
	}
	if _, err := ParseLists(" , "); err == nil {
		t.Error("an empty list must be an error")
	}
	if _, err := ParseLists("socks7=https://example.org/x"); err == nil {
		t.Error("an unknown kind must be an error")
	}
}

// S5: an API beyond loopback without a token is refused at start.
func TestLoadSettingsWantsATokenBeyondLoopback(t *testing.T) {
	for _, tc := range []struct {
		env map[string]string
		ok  bool
	}{
		{map[string]string{}, false},
		{map[string]string{"FPC_LISTEN": "[::]:8080"}, false},
		{map[string]string{"FPC_LISTEN": "10.0.0.5:8080"}, false},
		{map[string]string{"FPC_LISTEN": "[::]:8080", "FPC_API_TOKEN": "tok"}, true},
		{map[string]string{"FPC_LISTEN": "127.0.0.1:18080"}, true},
		{map[string]string{"FPC_LISTEN": "[::1]:18080"}, true},
		{map[string]string{"FPC_LISTEN": "localhost:18080"}, true},
		{map[string]string{"FPC_LISTEN": "[::]:8080", "FPC_ALLOW_NO_TOKEN": "true"}, true},
		{map[string]string{"FPC_LISTEN": "[::]:8080", "FPC_ALLOW_NO_TOKEN": "false"}, false},
		{map[string]string{"FPC_LISTEN": "127.0.0.1:1", "FPC_ALLOW_NO_TOKEN": "maybe"}, false},
	} {
		_, err := LoadSettings(envOf(tc.env))
		if (err == nil) != tc.ok {
			t.Errorf("%v: err = %v, want ok %v", tc.env, err, tc.ok)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "FPC_API_TOKEN:") && !strings.HasPrefix(err.Error(), "FPC_ALLOW_NO_TOKEN:") {
			t.Errorf("%v: %v does not name the variable", tc.env, err)
		}
	}
}
