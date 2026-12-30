package ruCaptcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "k3y-0f-the-test-0123456789abcdef"

// fakeAPI is the ruCaptcha API v2 in the test process: tasks are solved after
// `polls` calls of getTaskResult.
type fakeAPI struct {
	t     *testing.T
	polls int
	cost  string
	// fail makes createTask answer with this error code.
	fail string
	// unsolvable makes getTaskResult answer ERROR_CAPTCHA_UNSOLVABLE.
	unsolvable bool

	mu     sync.Mutex
	next   int64
	seen   map[int64]int
	bodies []string
	leaks  []string
}

func newFake(t *testing.T) (*fakeAPI, *httptest.Server) {
	f := &fakeAPI{t: t, polls: 2, cost: "0.00299", next: 7000, seen: map[int64]int{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Contains(r.URL.String(), testKey) || strings.Contains(fmt.Sprint(r.Header), testKey) {
		f.leaks = append(f.leaks, r.URL.String())
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "want a JSON POST", http.StatusMethodNotAllowed)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	f.bodies = append(f.bodies, string(raw))
	var in struct {
		ClientKey string          `json:"clientKey"`
		TaskID    int64           `json:"taskId"`
		Task      json.RawMessage `json:"task"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		http.Error(w, "bad JSON", http.StatusBadRequest)
		return
	}
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if in.ClientKey != testKey {
		answer(map[string]any{"errorId": 1, "errorCode": "ERROR_KEY_DOES_NOT_EXIST", "errorDescription": "The key does not exist"})
		return
	}
	switch r.URL.Path {
	case "/createTask":
		if f.fail != "" {
			answer(map[string]any{"errorId": 10, "errorCode": f.fail})
			return
		}
		f.next++
		f.seen[f.next] = 0
		answer(map[string]any{"errorId": 0, "taskId": f.next})
	case "/getTaskResult":
		n, ok := f.seen[in.TaskID]
		if !ok {
			answer(map[string]any{"errorId": 16, "errorCode": "ERROR_NO_SUCH_CAPCHA_ID"})
			return
		}
		if f.unsolvable {
			answer(map[string]any{"errorId": 12, "errorCode": "ERROR_CAPTCHA_UNSOLVABLE", "errorDescription": "Workers could not solve the Captcha"})
			return
		}
		f.seen[in.TaskID] = n + 1
		if n+1 < f.polls {
			answer(map[string]any{"errorId": 0, "status": "processing"})
			return
		}
		answer(map[string]any{"errorId": 0, "status": "ready", "cost": f.cost,
			"solution": map[string]string{"gRecaptchaResponse": fmt.Sprintf("token-%d", in.TaskID)}})
	case "/getBalance":
		answer(map[string]any{"errorId": 0, "balance": 12.5})
	default:
		answer(map[string]any{"errorId": 14, "errorCode": "ERROR_NO_SUCH_METHOD"})
	}
}

func client(srv *httptest.Server, key string) *RuCaptcha {
	return NewWithOptions(Options{APIKey: key, BaseURL: srv.URL, Client: srv.Client(),
		FirstPoll: time.Millisecond, PollInterval: time.Millisecond, MaxSolveTime: 5 * time.Second})
}

// The bug of the old client: AddRequest locked and never unlocked, so the
// second captcha hung for ever. Several in a row and at once must all finish.
func TestManySolvesInARowAndAtOnce(t *testing.T) {
	f, srv := newFake(t)
	rc := client(srv, testKey)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range 3 {
		id, err := rc.AddRequest(ctx, "http://free-proxy.cz/", "site-key")
		if err != nil {
			t.Fatalf("AddRequest %d: %v", i, err)
		}
		tok, err := rc.WaitForResult(ctx, id)
		if err != nil || tok != "token-"+id {
			t.Fatalf("WaitForResult %d: %q %v", i, tok, err)
		}
	}
	var wg sync.WaitGroup
	var bad atomic.Int32
	for range 8 {
		wg.Go(func() {
			id, err := rc.AddRequest(ctx, "http://free-proxy.cz/", "site-key")
			if err != nil {
				bad.Add(1)
				return
			}
			if tok, err := rc.WaitForResult(ctx, id); err != nil || tok != "token-"+id {
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d of 8 concurrent solves failed", bad.Load())
	}
	st := rc.Stats()
	if st.Created != 11 || st.Solved != 11 || st.Failed != 0 || st.Spent < 0.0328 || st.Spent > 0.0330 {
		t.Errorf("stats %+v", st)
	}
	if b, err := rc.Balance(ctx); err != nil || b != 12.5 {
		t.Errorf("balance %v %v", b, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.leaks) > 0 {
		t.Errorf("the key was in a URL or a header: %v", f.leaks)
	}
	var task struct {
		Task map[string]any `json:"task"`
	}
	_ = json.Unmarshal([]byte(f.bodies[0]), &task)
	if task.Task["type"] != "RecaptchaV2TaskProxyless" || task.Task["websiteKey"] != "site-key" || task.Task["isInvisible"] != false {
		t.Errorf("createTask body: %s", f.bodies[0])
	}
}

func TestErrorsNeverCarryTheKey(t *testing.T) {
	ctx := context.Background()
	f, srv := newFake(t)

	// The API's errors keep their type.
	f.fail = "ERROR_ZERO_BALANCE"
	rc := client(srv, testKey)
	_, err := rc.AddRequest(ctx, "http://free-proxy.cz/", "k")
	var ae *APIError
	if !errors.As(err, &ae) || !ae.Permanent() {
		t.Errorf("zero balance: %v", err)
	}
	f.fail = ""

	f.unsolvable = true
	id, err := rc.AddRequest(ctx, "http://free-proxy.cz/", "k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.WaitForResult(ctx, id); !errors.As(err, &ae) || ae.Permanent() || ae.Code != "ERROR_CAPTCHA_UNSOLVABLE" {
		t.Errorf("unsolvable: %v", err)
	}
	if st := rc.Stats(); st.Failed != 1 || st.Solved != 0 {
		t.Errorf("stats after a failure: %+v", st)
	}
	f.unsolvable = false

	// A transport error quotes the URL; a key placed where an error quotes
	// it must come out as [key].
	dead := NewWithOptions(Options{APIKey: testKey, BaseURL: "https://127.0.0.1:1/" + testKey, Client: srv.Client()})
	_, err = dead.AddRequest(ctx, "http://free-proxy.cz/", "k")
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Errorf("transport error: %v", err)
	}
	if _, err := dead.Balance(ctx); err == nil || strings.Contains(err.Error(), testKey) {
		t.Errorf("balance transport error: %v", err)
	}

	// A wrong key is the API's error, and it does not echo the key either.
	wrong := client(srv, "wrong-"+testKey)
	if _, err := wrong.AddRequest(ctx, "http://free-proxy.cz/", "k"); err == nil || strings.Contains(err.Error(), testKey) {
		t.Errorf("wrong key: %v", err)
	}

	// An id that was never created is refused without a call.
	if _, err := rc.WaitForResult(ctx, "123"); err == nil {
		t.Error("an unknown task id was waited for")
	}
}

func TestWaitEndsWithItsContextAndTime(t *testing.T) {
	f, srv := newFake(t)
	f.polls = 1 << 30 // never ready
	rc := NewWithOptions(Options{APIKey: testKey, BaseURL: srv.URL, Client: srv.Client(),
		FirstPoll: time.Millisecond, PollInterval: time.Millisecond, MaxSolveTime: 50 * time.Millisecond})
	id, err := rc.AddRequest(context.Background(), "http://free-proxy.cz/", "k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.WaitForResult(context.Background(), id); !errors.Is(err, ErrTimeout) {
		t.Errorf("no deadline: %v, want ErrTimeout after MaxSolveTime", err)
	}
	id, _ = rc.AddRequest(context.Background(), "http://free-proxy.cz/", "k")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rc.WaitForResult(ctx, id); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// A rate limiter that says no is waited out, not taken for a failure.
type stingy struct{ n atomic.Int32 }

func (s *stingy) Acquire(context.Context) error {
	if s.n.Add(1)%3 != 0 {
		return errors.New("rate limit exceeded")
	}
	return nil
}

func TestRateLimiterIsWaitedOut(t *testing.T) {
	_, srv := newFake(t)
	rc := NewWithOptions(Options{APIKey: testKey, BaseURL: srv.URL, Client: srv.Client(), RateLimiter: &stingy{},
		FirstPoll: time.Millisecond, PollInterval: time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := rc.AddRequest(ctx, "http://free-proxy.cz/", "k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.WaitForResult(ctx, id); err != nil {
		t.Fatal(err)
	}
}

// The key travels in the body of every call: only over TLS.
func TestEndpointsUseTLS(t *testing.T) {
	if !strings.HasPrefix(DefaultBaseURL, "https://") {
		t.Errorf("%s: the key would travel in the clear", DefaultBaseURL)
	}
	rc := NewWithOptions(Options{APIKey: testKey})
	if rc.base != DefaultBaseURL {
		t.Errorf("default base %s", rc.base)
	}
}

// A 307 or 308 of the API is not followed: it would replay the body, key
// included, to whatever host and scheme it names.
func TestRedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), testKey) {
			t.Errorf("the key reached %s", r.Host)
		}
		_, _ = w.Write([]byte(`{"errorId":0,"taskId":1}`))
	}))
	defer other.Close()
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, code)
		}))
		// The caller's own client, as the service passes one with a timeout:
		// its redirects are refused all the same.
		rc := NewWithOptions(Options{APIKey: testKey, BaseURL: api.URL, Client: api.Client()})
		_, err := rc.AddRequest(context.Background(), "https://site.example/", "sitekey")
		if err == nil {
			t.Errorf("HTTP %d: no error", code)
		} else if strings.Contains(err.Error(), testKey) {
			t.Errorf("HTTP %d: the error carries the key", code)
		}
		if _, err := rc.Balance(context.Background()); err == nil {
			t.Errorf("HTTP %d: balance without an error", code)
		}
		api.Close()
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the other server was called %d times", n)
	}
}
