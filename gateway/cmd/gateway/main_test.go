package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRunRefusesToStartWithoutValidConfiguration(t *testing.T) {
	cases := map[string]map[string]string{
		"no kagent target":    {},
		"invalid kagent url":  {"GATEWAY_KAGENT_URL": "not a url"},
		"invalid listen addr": {"GATEWAY_KAGENT_URL": "https://kagent.internal", "GATEWAY_LISTEN_ADDR": "nope"},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			// A listener-less run that returns promptly proves no server was started.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			var stderr bytes.Buffer
			err := run(ctx, func(k string) string { return values[k] }, &stderr, nil)

			if err == nil {
				t.Fatal("run succeeded without a valid configuration")
			}
			if ctx.Err() != nil {
				t.Fatal("run blocked instead of refusing to start")
			}
		})
	}
}

func TestRunServesProbesAndKeepsBusinessRoutesClosedUntilWired(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	values := map[string]string{"GATEWAY_KAGENT_URL": "http://kagent.internal:8083", "GATEWAY_LISTEN_ADDR": "127.0.0.1:0"}
	go func() {
		done <- run(ctx, func(k string) string { return values[k] }, &bytes.Buffer{}, func(a net.Addr) { ready <- a })
	}()

	var base string
	select {
	case a := <-ready:
		base = "http://" + a.String()
	case err := <-done:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}

	get := func(path string, headers map[string]string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(res.Body)
		return res.StatusCode, buf.String()
	}

	if status, _ := get("/healthz", nil); status != http.StatusOK {
		t.Errorf("/healthz = %d", status)
	}
	if status, _ := get("/readyz", nil); status != http.StatusServiceUnavailable {
		t.Errorf("/readyz = %d, want 503 while identity and kagent adapters are not wired", status)
	}
	status, body := get("/v1/tenants/3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f/agents", map[string]string{"X-User": "alice", "Authorization": "Bearer x"})
	var problem struct{ Code string }
	if err := json.Unmarshal([]byte(body), &problem); err != nil || status != http.StatusServiceUnavailable || problem.Code != "unavailable" {
		t.Errorf("business route = %d %s", status, body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("graceful shutdown returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if strings.Contains(body, "kagent.internal") {
		t.Errorf("response exposes the kagent target: %s", body)
	}
}
