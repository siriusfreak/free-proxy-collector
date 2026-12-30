package service

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/siriusfreak/free-proxy-collector/internal/pool"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// startRun runs the whole service without any source: nothing leaves the
// process.
func startRun(t *testing.T, s Settings) (string, func() error) {
	t.Helper()
	s.Listen = freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, s) }()
	base := "http://" + s.Listen
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service did not listen: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return base, func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(20 * time.Second):
			t.Fatal("Run did not return after the cancel")
			return nil
		}
	}
}

func TestRunKeepsSitesAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	s, err := LoadSettings(envOf(map[string]string{"FPC_LISTS": "none", "FPC_STATE_FILE": state, "FPC_API_TOKEN": "tok"}))
	if err != nil {
		t.Fatal(err)
	}
	base, stop := startRun(t, s)
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("the state file is written at start: %v", err)
	}
	body, _ := json.Marshal(shop(nil))
	req, _ := http.NewRequest(http.MethodPut, base+"/v1/sites/shop", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	st, err := pool.LoadFile(state)
	if err != nil || st == nil || len(st.Sites) != 1 || st.Sites[0].Name != "shop" {
		t.Fatalf("state after the shutdown: %+v %v", st, err)
	}

	base, stop = startRun(t, s)
	req, _ = http.NewRequest(http.MethodGet, base+"/v1/sites/shop", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"https://site.example`) {
		t.Errorf("after the restart: %d %s", resp.StatusCode, raw)
	}
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestRunPutsABrokenStateAside(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := LoadSettings(envOf(map[string]string{"FPC_LISTS": "none", "FPC_STATE_FILE": state}))
	_, stop := startRun(t, s)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(state + ".broken-*")
	if len(matches) != 1 {
		t.Errorf("the broken file was not put aside: %v", matches)
	}
	if st, err := pool.LoadFile(state); err != nil || st == nil {
		t.Errorf("a new state was not written: %v", err)
	}
}

func TestRunStopsOnAnUnwritableState(t *testing.T) {
	s, _ := LoadSettings(envOf(map[string]string{"FPC_LISTS": "none", "FPC_STATE_FILE": "/nonexistent-dir/state.json"}))
	s.Listen = freePort(t)
	err := Run(context.Background(), s)
	if err == nil || !strings.HasPrefix(err.Error(), "FPC_STATE_FILE:") {
		t.Errorf("%v", err)
	}
}

func TestRunStopsOnAListenerInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, _ := LoadSettings(envOf(map[string]string{"FPC_LISTS": "none"}))
	s.Listen = ln.Addr().String()
	if err := Run(context.Background(), s); err == nil || !strings.HasPrefix(err.Error(), "FPC_LISTEN:") {
		t.Errorf("%v", err)
	}
}
