// Package ruCaptcha solves reCAPTCHA v2 through the ruCaptcha API, version 2
// (https://rucaptcha.com/api-docs): createTask, getTaskResult, getBalance.
//
// The key travels only in the JSON body of a POST to BaseURL (over TLS by
// default), never in a URL, and no error this package returns carries it:
// every error text is passed through redact. A redirect of the API is never
// followed, since a 307 or 308 would replay the body, key included, to the
// place it names.
package ruCaptcha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is the API's root.
const DefaultBaseURL = "https://api.rucaptcha.com"

// Defaults of the polling: reCAPTCHA takes 15-60 s to solve, and the
// documentation asks for 5 s or more between two getTaskResult calls.
const (
	DefaultFirstPoll    = 10 * time.Second
	DefaultPollInterval = 5 * time.Second
	DefaultMaxSolveTime = 4 * time.Minute
	DefaultHTTPTimeout  = 30 * time.Second
	maxResponseBytes    = 1 << 20
)

// RateLimiter bounds the calls to the API. Acquire returns an error when no
// call may be made now; the call is tried again a poll interval later.
type RateLimiter interface {
	Acquire(ctx context.Context) error
}

// Options are what New does not take positionally. Zero values are the
// defaults.
type Options struct {
	APIKey       string
	BaseURL      string       // DefaultBaseURL
	Client       *http.Client // a client with DefaultHTTPTimeout
	RateLimiter  RateLimiter  // nil: no limit of our own
	FirstPoll    time.Duration
	PollInterval time.Duration
	// MaxSolveTime bounds WaitForResult when its context has no deadline.
	MaxSolveTime time.Duration
	// Invisible marks the reCAPTCHA as invisible (data-size="invisible").
	// The sites here show the checkbox, so the default is false.
	Invisible bool
	// UserAgent is sent to the solver for the page, when set.
	UserAgent string
}

// Solution is a solved task.
type Solution struct {
	Token string
	// Cost is what the task took from the balance, as the API reports it;
	// 0 when it did not say.
	Cost float64
}

// Stats count the work since New.
type Stats struct {
	Created int     `json:"created"` // tasks the API took
	Solved  int     `json:"solved"`
	Failed  int     `json:"failed"` // tasks that ended in an error or ran out of time
	Spent   float64 `json:"spent"`  // the sum of the costs of the solved ones
}

// APIError is an answer of the API with errorId != 0.
type APIError struct {
	ID          int
	Code        string
	Description string
}

func (e *APIError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("ruCaptcha: %s (%d): %s", e.Code, e.ID, e.Description)
	}
	return fmt.Sprintf("ruCaptcha: %s (%d)", e.Code, e.ID)
}

// Permanent says whether trying again cannot help until a human acts: a
// wrong key, no money, a blocked address or account.
func (e *APIError) Permanent() bool {
	switch e.Code {
	case "ERROR_KEY_DOES_NOT_EXIST", "ERROR_WRONG_USER_KEY", "ERROR_ZERO_BALANCE", "ERROR_IP_NOT_ALLOWED",
		"ERROR_IP_BLOCKED", "ERROR_ACCOUNT_SUSPENDED":
		return true
	}
	return false
}

var (
	errUnknownTask = errors.New("ruCaptcha: no such task of this client")
	errNoToken     = errors.New("ruCaptcha: the task is ready but carries no token")
	// ErrTimeout is a task that was not solved within MaxSolveTime.
	ErrTimeout = errors.New("ruCaptcha: the task was not solved in time")
)

// RuCaptcha is a client of the API. It is safe for concurrent use.
type RuCaptcha struct {
	opts Options
	base string

	mu      sync.Mutex
	pending map[string]struct{} // task ids created and not waited for yet
	stats   Stats
}

// New is the client the one-shot command uses: timeOut bounds each HTTP call
// (0 = DefaultHTTPTimeout). ctx is not kept: every call takes its own.
func New(_ context.Context, apiKey string, rateLimiter RateLimiter, timeOut time.Duration) *RuCaptcha {
	if timeOut <= 0 {
		timeOut = DefaultHTTPTimeout
	}
	return NewWithOptions(Options{APIKey: apiKey, RateLimiter: rateLimiter, Client: &http.Client{Timeout: timeOut}})
}

// NewWithOptions builds a client.
func NewWithOptions(o Options) *RuCaptcha {
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: DefaultHTTPTimeout}
	} else {
		c := *o.Client // the caller's client is not changed
		o.Client = &c
	}
	o.Client.CheckRedirect = refuseRedirect
	if o.FirstPoll <= 0 {
		o.FirstPoll = DefaultFirstPoll
	}
	if o.PollInterval <= 0 {
		o.PollInterval = DefaultPollInterval
	}
	if o.MaxSolveTime <= 0 {
		o.MaxSolveTime = DefaultMaxSolveTime
	}
	return &RuCaptcha{opts: o, base: strings.TrimSuffix(o.BaseURL, "/"), pending: map[string]struct{}{}}
}

// errRedirect is the API answering with a redirect, which is not followed.
var errRedirect = errors.New("ruCaptcha: the API answered with a redirect; not followed, so that the key is not sent elsewhere")

func refuseRedirect(*http.Request, []*http.Request) error { return errRedirect }

// Stats returns the counters.
func (rc *RuCaptcha) Stats() Stats {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.stats
}

// redact removes the key from an error's text. The API's own errors never
// quote it, but a transport error quotes the URL and a proxy or a TLS error
// may quote anything; this is the one place every error leaves through.
func (rc *RuCaptcha) redact(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = fmt.Errorf("%s %s: %w", ue.Op, rc.base, ue.Err)
	}
	if k := rc.opts.APIKey; k != "" && strings.Contains(err.Error(), k) {
		return &redacted{msg: strings.ReplaceAll(err.Error(), k, "[key]"), err: err}
	}
	return err
}

// redacted keeps errors.Is working on the cause while its text is clean.
type redacted struct {
	msg string
	err error
}

func (r *redacted) Error() string { return r.msg }
func (r *redacted) Unwrap() error { return r.err }

type apiAnswer struct {
	ErrorID          int             `json:"errorId"`
	ErrorCode        string          `json:"errorCode"`
	ErrorDescription string          `json:"errorDescription"`
	TaskID           json.RawMessage `json:"taskId"`
	Status           string          `json:"status"`
	Solution         struct {
		GRecaptchaResponse string `json:"gRecaptchaResponse"`
		Token              string `json:"token"`
	} `json:"solution"`
	Cost    json.RawMessage `json:"cost"`
	Balance json.RawMessage `json:"balance"`
}

// call posts body (the key is added here) to method and decodes the answer.
func (rc *RuCaptcha) call(ctx context.Context, method string, body map[string]any) (*apiAnswer, error) {
	if rc.opts.RateLimiter != nil {
		for {
			err := rc.opts.RateLimiter.Acquire(ctx)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	body["clientKey"] = rc.opts.APIKey
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rc.base+"/"+method, bytes.NewReader(raw))
	if err != nil {
		return nil, rc.redact(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := rc.opts.Client.Do(req)
	if err != nil {
		return nil, rc.redact(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, rc.redact(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ruCaptcha %s: HTTP %d", method, resp.StatusCode)
	}
	var a apiAnswer
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("ruCaptcha %s: the answer is not JSON", method)
	}
	if a.ErrorID != 0 {
		return &a, &APIError{ID: a.ErrorID, Code: a.ErrorCode, Description: a.ErrorDescription}
	}
	return &a, nil
}

// number reads a JSON number or a string holding one ("0.00299").
func number(raw json.RawMessage) (float64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// AddRequest creates a reCAPTCHA v2 task for the page and returns its id.
func (rc *RuCaptcha) AddRequest(ctx context.Context, pageURL, dataSiteKey string) (string, error) {
	task := map[string]any{
		"type":        "RecaptchaV2TaskProxyless",
		"websiteURL":  pageURL,
		"websiteKey":  dataSiteKey,
		"isInvisible": rc.opts.Invisible,
	}
	if rc.opts.UserAgent != "" {
		task["userAgent"] = rc.opts.UserAgent
	}
	a, err := rc.call(ctx, "createTask", map[string]any{"task": task})
	if err != nil {
		return "", rc.redact(err)
	}
	id := strings.Trim(strings.TrimSpace(string(a.TaskID)), `"`)
	if id == "" || id == "null" || id == "0" {
		return "", errors.New("ruCaptcha createTask: no taskId in the answer")
	}
	rc.mu.Lock()
	rc.pending[id] = struct{}{}
	rc.stats.Created++
	rc.mu.Unlock()
	return id, nil
}

// WaitForResult waits for the task's token.
func (rc *RuCaptcha) WaitForResult(ctx context.Context, requestID string) (string, error) {
	s, err := rc.WaitForSolution(ctx, requestID)
	return s.Token, err
}

// WaitForSolution polls the task until it is solved, fails, or ctx ends
// (MaxSolveTime when ctx has no deadline). The task is forgotten either way.
func (rc *RuCaptcha) WaitForSolution(ctx context.Context, requestID string) (Solution, error) {
	rc.mu.Lock()
	_, ok := rc.pending[requestID]
	delete(rc.pending, requestID)
	rc.mu.Unlock()
	if !ok {
		return Solution{}, errUnknownTask
	}
	s, err := rc.poll(ctx, requestID)
	rc.mu.Lock()
	if err != nil {
		rc.stats.Failed++
	} else {
		rc.stats.Solved++
		rc.stats.Spent += s.Cost
	}
	rc.mu.Unlock()
	return s, rc.redact(err)
}

func (rc *RuCaptcha) poll(ctx context.Context, id string) (Solution, error) {
	if _, has := ctx.Deadline(); !has {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, rc.opts.MaxSolveTime)
		defer cancel()
	}
	taskID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return Solution{}, errUnknownTask
	}
	wait := rc.opts.FirstPoll
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return Solution{}, ErrTimeout
			}
			return Solution{}, ctx.Err()
		case <-time.After(wait):
		}
		wait = rc.opts.PollInterval
		a, err := rc.call(ctx, "getTaskResult", map[string]any{"taskId": taskID})
		var ae *APIError
		switch {
		case errors.As(err, &ae):
			return Solution{}, err
		case err != nil:
			if ctx.Err() != nil {
				continue // reported by the select above
			}
			// A transport error or a 5xx: the documentation says to wait
			// and ask again.
			continue
		case a.Status == "ready":
			tok := a.Solution.GRecaptchaResponse
			if tok == "" {
				tok = a.Solution.Token
			}
			if tok == "" {
				return Solution{}, errNoToken
			}
			cost, _ := number(a.Cost)
			return Solution{Token: tok, Cost: cost}, nil
		}
		// "processing"
	}
}

// Balance asks for the account's balance.
func (rc *RuCaptcha) Balance(ctx context.Context) (float64, error) {
	a, err := rc.call(ctx, "getBalance", map[string]any{})
	if err != nil {
		return 0, rc.redact(err)
	}
	b, ok := number(a.Balance)
	if !ok {
		return 0, errors.New("ruCaptcha getBalance: no balance in the answer")
	}
	return b, nil
}
