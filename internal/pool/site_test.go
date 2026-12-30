package pool

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

func intp(n int) *int { return &n }

func TestCheckSiteName(t *testing.T) {
	for _, ok := range []string{"ryanair", "wizz-air", "easyjet.com", "a", "0", "kayak_explore", "a1.b2-c3", strings.Repeat("x", 64)} {
		if err := CheckSiteName(ok); err != nil {
			t.Errorf("CheckSiteName(%q) = %v, want none", ok, err)
		}
	}
	for _, bad := range []string{"", "Ryanair", "-x", ".x", "_x", "a b", "a/b", "a?b", "сайт", "a\n", strings.Repeat("x", 65), "a%20b", "a\"b"} {
		if err := CheckSiteName(bad); err == nil {
			t.Errorf("CheckSiteName(%q) must fail", bad)
		}
	}
}

func TestNormalizeFillsDefaults(t *testing.T) {
	in := SiteInput{Probe: Probe{URL: " https://be.wizzair.com/29.33.0/Api/asset/map?languageCode=en-gb "}}
	c, err := in.Normalize("wizzair")
	if err != nil {
		t.Fatal(err)
	}
	if c.Probe.Method != "GET" || c.Probe.URL != "https://be.wizzair.com/29.33.0/Api/asset/map?languageCode=en-gb" || c.Probe.TimeoutMS != 15000 {
		t.Errorf("probe = %+v", c.Probe)
	}
	if c.PaceMS != 0 || c.PerProxyHour != 20 || c.MinUsable != 15 || c.RevalidateS != 1800 || c.RefusedRestS != 21600 {
		t.Errorf("limits = %+v", c)
	}
	// Lists are never null in an answer, and a caller can tell "none" from "missing".
	raw, _ := json.Marshal(c)
	for _, want := range []string{`"statuses":[]`, `"contains":[]`, `"location":[]`, `"headers":{}`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the answer %s lacks %s", raw, want)
		}
	}
}

func TestNormalizeKeepsWhatWasWritten(t *testing.T) {
	in := SiteInput{
		Probe: Probe{
			Method:    "post",
			URL:       "https://be.wizzair.com/Api/search/timetable",
			Headers:   map[string]string{"content-type": "application/json", "origin": "https://wizzair.com", "ACCEPT": "application/json"},
			Body:      `{"flightList":[]}`,
			TimeoutMS: 20000,
		},
		Accept:       Accept{Statuses: []int{200, 200, 201}, Contains: []string{"outboundFlights", "outboundFlights", "price"}},
		Refuse:       Refuse{Statuses: []int{429, 403}, Contains: []string{"captcha"}, Location: []string{"/help/bots"}},
		PaceMS:       intp(2000),
		PerProxyHour: intp(5),
		MinUsable:    intp(0),
		RevalidateS:  intp(600),
		RefusedRestS: intp(7200),
		Site:         func() *string { s := "wizzair"; return &s }(),
		Numbers:      json.RawMessage(`{"usable":3}`),
	}
	c, err := in.Normalize("wizzair")
	if err != nil {
		t.Fatal(err)
	}
	if c.Probe.Method != "POST" || c.Probe.Body != `{"flightList":[]}` || c.Probe.TimeoutMS != 20000 {
		t.Errorf("probe = %+v", c.Probe)
	}
	if got := c.Probe.Headers; len(got) != 3 || got["Content-Type"] != "application/json" || got["Origin"] != "https://wizzair.com" || got["Accept"] != "application/json" {
		t.Errorf("headers = %v", got)
	}
	if got := c.Accept.Statuses; len(got) != 2 || got[0] != 200 || got[1] != 201 {
		t.Errorf("accept.statuses = %v", got)
	}
	if got := c.Accept.Contains; len(got) != 2 || got[0] != "outboundFlights" || got[1] != "price" {
		t.Errorf("accept.contains = %v", got)
	}
	if got := c.Refuse.Statuses; len(got) != 2 || got[0] != 403 || got[1] != 429 {
		t.Errorf("refuse.statuses = %v", got)
	}
	if c.PaceMS != 2000 || c.PerProxyHour != 5 || c.MinUsable != 0 || c.RevalidateS != 600 || c.RefusedRestS != 7200 {
		t.Errorf("limits = %+v", c)
	}
	// What the service answers can be sent back unchanged.
	again, err := configInput(c).Normalize("wizzair")
	if err != nil {
		t.Fatal(err)
	}
	if again.rules() != c.rules() {
		t.Errorf("a second normalisation changed the rules:\n%s\n%s", c.rules(), again.rules())
	}
}

func TestNormalizeRefuses(t *testing.T) {
	good := func() SiteInput { return SiteInput{Probe: Probe{URL: "https://site.example/data"}} }
	cases := []struct {
		field string
		edit  func(*SiteInput)
	}{
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "http://site.example/data" }}, // not in the clear
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "ftp://site.example/data" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https:///data" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://user:secret@site.example/" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://site.example/#frag" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://192.168.1.1/admin" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://127.0.0.1:8443/" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://[::1]/" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://169.254.169.254/latest/meta-data" }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://site.example/" + strings.Repeat("a", 5000) }},
		{"probe.url", func(in *SiteInput) { in.Probe.URL = "https://site.example/%zz" }},
		{"probe.method", func(in *SiteInput) { in.Probe.Method = "DELETE" }},
		{"probe.method", func(in *SiteInput) { in.Probe.Method = "HEAD"; in.Accept.Contains = []string{"x"} }},
		{"probe.body", func(in *SiteInput) { in.Probe.Body = "x" }}, // a GET with a body
		{"probe.body", func(in *SiteInput) { in.Probe.Method = "POST"; in.Probe.Body = strings.Repeat("x", 70000) }},
		{"probe.timeout_ms", func(in *SiteInput) { in.Probe.TimeoutMS = 500 }},
		{"probe.timeout_ms", func(in *SiteInput) { in.Probe.TimeoutMS = 120000 }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"Host": "other.example"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"Content-Length": "3"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"Proxy-Authorization": "Basic x"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"X Bad": "1"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"": "1"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"X-A": "1\r\nX-Injected: 2"} }},
		{"probe.headers", func(in *SiteInput) { in.Probe.Headers = map[string]string{"accept": "a", "Accept": "b"} }},
		{"accept.statuses", func(in *SiteInput) { in.Accept.Statuses = []int{99} }},
		{"refuse.statuses", func(in *SiteInput) { in.Refuse.Statuses = []int{600} }},
		{"refuse.statuses", func(in *SiteInput) { in.Accept.Statuses = []int{200}; in.Refuse.Statuses = []int{200} }},
		{"accept.contains", func(in *SiteInput) { in.Accept.Contains = []string{""} }},
		{"refuse.contains", func(in *SiteInput) { in.Refuse.Contains = []string{strings.Repeat("x", 600)} }},
		{"refuse.location", func(in *SiteInput) { in.Refuse.Location = make([]string, 20) }},
		{"pace_ms", func(in *SiteInput) { in.PaceMS = intp(-1) }},
		{"pace_ms", func(in *SiteInput) { in.PaceMS = intp(3600000) }},
		{"per_proxy_hour", func(in *SiteInput) { in.PerProxyHour = intp(0) }},
		{"min_usable", func(in *SiteInput) { in.MinUsable = intp(-5) }},
		{"revalidate_s", func(in *SiteInput) { in.RevalidateS = intp(5) }}, // a pass every five seconds is a storm
		{"refused_rest_s", func(in *SiteInput) { in.RefusedRestS = intp(1) }},
		{"site", func(in *SiteInput) { other := "other"; in.Site = &other }},
	}
	for i, c := range cases {
		in := good()
		c.edit(&in)
		_, err := in.Normalize("site")
		var fe *FieldError
		if !errors.As(err, &fe) {
			t.Errorf("case %d (%s): err = %v, want a FieldError", i, c.field, err)
			continue
		}
		if fe.Field != c.field {
			t.Errorf("case %d: the error names %q (%v), want %q", i, fe.Field, err, c.field)
		}
	}
	if _, err := good().Normalize("Bad Name"); err == nil {
		t.Error("a bad site name must be refused")
	}
	if _, err := good().Normalize(""); err == nil {
		t.Error("the empty name is the built-in site and cannot be registered")
	}
}

func response(status int, header http.Header, body io.Reader) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(body)}
}

func TestJudge(t *testing.T) {
	site := SiteConfig{
		Accept: Accept{Statuses: []int{200}, Contains: []string{`"cities"`, `"iata"`}},
		Refuse: Refuse{Statuses: []int{403, 429}, Contains: []string{"Access Denied", "px-captcha"}, Location: []string{"/help/bots", "consent."}},
	}
	loc := func(to string) http.Header { return http.Header{"Location": {to}} }
	cases := []struct {
		name   string
		status int
		header http.Header
		body   string
		want   Outcome
	}{
		{"the site's data", 200, nil, `{"cities":[{"iata":"BER"}]}`, OK},
		{"a refusing status", 403, nil, `{"cities":[{"iata":"BER"}]}`, Refused},
		{"too many requests", 429, nil, "", Refused},
		{"a bot page with 200", 200, nil, `<html>Access Denied</html>`, Refused},
		{"a sign of refusal next to the data", 200, nil, `{"cities":[],"iata":1} <div id="px-captcha">`, Refused},
		{"a redirect to the bots page", 302, loc("https://www.kayak.de/help/bots.html"), "", Refused},
		{"a redirect to the consent wall", 302, loc("https://consent.google.com/m?continue=x"), "", Refused},
		{"a redirect elsewhere", 301, loc("https://site.example/new"), "", Failed},
		{"a Location on a 200 is no redirect", 200, loc("/help/bots"), `{"cities":[{"iata":"BER"}]}`, OK},
		{"half of the data", 200, nil, `{"cities":[]}`, Failed},
		{"a proxy's own page", 200, nil, `<html>Squid: cache access denied</html>`, Failed},
		{"an empty body", 200, nil, "", Failed},
		{"a status that is not accepted", 206, nil, `{"cities":[{"iata":"BER"}]}`, Failed},
		{"a gateway error", 502, nil, "Bad Gateway", Failed},
		{"not found", 404, nil, "", Failed},
	}
	for _, c := range cases {
		got, why := site.judge(response(c.status, c.header, strings.NewReader(c.body)))
		if got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
		if (got == OK) != (why == "") {
			t.Errorf("%s: outcome %s with the reason %q", c.name, got, why)
		}
	}

	// Without statuses any 2xx is accepted, and without substrings the status decides alone.
	any2xx := SiteConfig{Refuse: Refuse{Statuses: []int{403}}}
	for status, want := range map[int]Outcome{200: OK, 204: OK, 299: OK, 301: Failed, 403: Refused, 404: Failed, 500: Failed} {
		if got, _ := any2xx.judge(response(status, nil, strings.NewReader("anything"))); got != want {
			t.Errorf("any 2xx: status %d is %s, want %s", status, got, want)
		}
	}
}

func TestJudgeBodyThatBreaksOff(t *testing.T) {
	site := SiteConfig{
		Accept: Accept{Contains: []string{"cities"}},
		Refuse: Refuse{Contains: []string{"denied"}},
	}
	broken := errors.New("connection reset")
	// The data was there, but the answer never ended: a truncated page is no answer.
	got, _ := site.judge(response(200, nil, io.MultiReader(strings.NewReader(`{"cities":[`), iotest.ErrReader(broken))))
	if got != Failed {
		t.Errorf("a body that broke off after the data: %s, want failed", got)
	}
	// A refusal that was read before the break is still the site's word.
	got, _ = site.judge(response(200, nil, io.MultiReader(strings.NewReader(`access denied`), iotest.ErrReader(broken))))
	if got != Refused {
		t.Errorf("a refusal before the break: %s, want refused", got)
	}
}

func TestJudgeStopsReadingAtARefusal(t *testing.T) {
	site := SiteConfig{Refuse: Refuse{Contains: []string{"denied"}}}
	body := &countingReader{r: io.MultiReader(strings.NewReader("access denied"), bytes.NewReader(make([]byte, 8<<20)))}
	if got, _ := site.judge(response(200, nil, body)); got != Refused {
		t.Fatalf("got %s", got)
	}
	if body.n > 1<<20 {
		t.Errorf("%d bytes were read after the refusal was found", body.n)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestScan(t *testing.T) {
	needles := [][]byte{[]byte("alpha"), []byte("omega"), []byte("x"), []byte("absent")}
	text := strings.Repeat("-", 100000) + "alpha" + strings.Repeat("-", 70000) + "omega" + "x"

	// However the reads fall, a needle that lies across two of them is found.
	for _, r := range []io.Reader{
		strings.NewReader(text),
		iotest.OneByteReader(strings.NewReader(text)),
		iotest.HalfReader(strings.NewReader(text)),
		iotest.DataErrReader(strings.NewReader(text)),
	} {
		found, err := scan(r, needles, nil, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if !found[0] || !found[1] || !found[2] || found[3] {
			t.Errorf("found = %v, want the first three", found)
		}
	}
	// Every split point of a needle across two reads.
	for cut := 1; cut < len("needle-in-two"); cut++ {
		whole := "....needle-in-two...."
		at := strings.Index(whole, "needle-in-two") + cut
		r := io.MultiReader(strings.NewReader(whole[:at]), strings.NewReader(whole[at:]))
		found, err := scan(r, [][]byte{[]byte("needle-in-two")}, nil, 1<<20)
		if err != nil || !found[0] {
			t.Errorf("cut at %d: found %v err %v", cut, found, err)
		}
	}
	// What lies beyond the limit is not looked at, and is not an error.
	found, err := scan(strings.NewReader(text), needles, nil, 100003)
	if err != nil || found[0] || found[1] {
		t.Errorf("limit before the needle: found %v err %v", found, err)
	}
	found, err = scan(strings.NewReader(text), needles, nil, 100005)
	if err != nil || !found[0] || found[1] {
		t.Errorf("limit right after the first needle: found %v err %v", found, err)
	}
	// stop ends the reading at once.
	r := &countingReader{r: strings.NewReader(text)}
	found, err = scan(r, needles, func(i int) bool { return i == 0 }, 1<<20)
	if err != nil || !found[0] || found[1] || r.n >= len(text) {
		t.Errorf("stop: found %v err %v read %d of %d", found, err, r.n, len(text))
	}
	// No needles: the body is still read to its end, and an error is told.
	boom := errors.New("boom")
	if _, err := scan(io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(boom)), nil, nil, 1<<20); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the reader's", err)
	}
	if found, err := scan(strings.NewReader(""), needles, nil, 1<<20); err != nil || found[0] {
		t.Errorf("empty body: %v %v", found, err)
	}
}

func TestProbeRequest(t *testing.T) {
	c, err := SiteInput{Probe: Probe{
		Method: "POST", URL: "https://site.example/api", Body: `{"a":1}`, TimeoutMS: 9000,
		Headers: map[string]string{"Content-Type": "application/json", "Origin": "https://site.example"},
	}}.Normalize("site")
	if err != nil {
		t.Fatal(err)
	}
	r := c.request()
	if r.Method != "POST" || r.URL != "https://site.example/api" || string(r.Body) != `{"a":1}` || r.Timeout.Seconds() != 9 {
		t.Errorf("request = %+v", r)
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://site.example" {
		t.Errorf("headers = %v", r.Header)
	}
}
