package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverPeerURLWithPortOverride(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/apps" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"id":"wgrid","port":8768,"portOverride":24502},{"id":"wtower","port":8765}]`))
	}))
	defer srv.Close()

	if got := discoverPeerURL(srv.URL, "wgrid"); got != "http://127.0.0.1:24502" {
		t.Fatalf("discoverPeerURL(wgrid) = %q, want http://127.0.0.1:24502", got)
	}
	if got := discoverPeerURL(srv.URL, "wtower"); got != "http://127.0.0.1:8765" {
		t.Fatalf("discoverPeerURL(wtower) = %q, want http://127.0.0.1:8765", got)
	}
}

func TestIntelRetryIfDownRediscoversPort(t *testing.T) {
	grid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/networks" {
			_, _ = w.Write([]byte(`{"providers":[{"name":"Cloudflare","kind":"provider","cidrs":["1.1.1.0/24"],"updated_at":1}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer grid.Close()

	intel := NewIntel("http://127.0.0.1:1") // unreachable stale port
	intel.Poll()
	if up, _, _, _, _ := intel.Snapshot(); up {
		t.Fatal("expected initial Poll to stale port to fail")
	}
	intel.SetDiscover(func() string { return grid.URL })
	intel.RetryIfDown(0)

	up, lastErr, _, providers, nets := intel.Snapshot()
	if !up || lastErr != "" || nets != 1 || len(providers) != 1 {
		t.Fatalf("expected Intel recovery after RetryIfDown, got up=%v err=%q providers=%v nets=%d", up, lastErr, providers, nets)
	}
}
