package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The client against a fake API and a fake proxy, both on loopback.
func TestLeaseFetchReport(t *testing.T) {
	// The "proxy" answers the absolute-URI request a client sends to an HTTP
	// proxy for a plain-http target.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "site.example" {
			t.Errorf("the proxy got %s, want a request for site.example", r.URL)
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer upstream.Close()
	dial := strings.TrimPrefix(upstream.URL, "http://")

	var reported Report
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tkn" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/proxy":
			if r.URL.Query().Get("site") != "shop" || r.URL.Query().Get("exclude") != "9.9.9.9:80" {
				t.Errorf("lease query %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(Lease{Lease: "L1", Site: "shop", Scheme: "http", Addr: "1.2.3.4:8080", Dial: dial})
		case "/v1/report":
			_ = json.NewDecoder(r.Body).Decode(&reported)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	c := &Client{API: api.URL, Token: "tkn", HTTP: api.Client()}
	l, err := c.Lease(context.Background(), "shop", time.Second, "9.9.9.9:80")
	if err != nil {
		t.Fatal(err)
	}
	outcome, status, _, body := fetch(l, "http://site.example/catalog", "items")
	if outcome != "ok" || status != 200 || string(body) != `{"items":[]}` {
		t.Fatalf("%s %d %q", outcome, status, body)
	}
	if err := c.Report(context.Background(), Report{Lease: l.Lease, Outcome: outcome, Status: status}); err != nil {
		t.Fatal(err)
	}
	if reported.Lease != "L1" || reported.Outcome != "ok" || reported.Status != 200 {
		t.Errorf("reported %+v", reported)
	}
}

func TestNoProxy(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"no_proxy","detail":"…","usable":0,"retry_after_ms":7000}`))
	}))
	defer api.Close()
	c := &Client{API: api.URL, HTTP: api.Client()}
	_, err := c.Lease(context.Background(), "", time.Second)
	var np *ErrNoProxy
	if !errors.As(err, &np) || np.Code != "no_proxy" || np.RetryAfter != 7*time.Second {
		t.Fatalf("%v", err)
	}
}
