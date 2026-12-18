package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWiredDiscoversDynamicPeers(t *testing.T) {
	whawk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/status" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer whawk.Close()

	wpurge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/info":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/apps":
			_, _ = w.Write([]byte(`{"apps":[{"name":"Google Chrome","id":"com.google.Chrome","running":true}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer wpurge.Close()

	var whawkPort, wpurgePort int
	_, _ = fmt.Sscanf(whawk.URL, "http://127.0.0.1:%d", &whawkPort)
	_, _ = fmt.Sscanf(wpurge.URL, "http://127.0.0.1:%d", &wpurgePort)

	launcher := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/apps" {
			_, _ = fmt.Fprintf(w, `[{"id":"whawk","port":8899,"portOverride":%d},{"id":"wpurge","port":%d}]`, whawkPort, wpurgePort)
			return
		}
		http.NotFound(w, r)
	}))
	defer launcher.Close()

	wired := NewWired(launcher.URL, "")
	st := wired.Status()
	if !st["whawk"].Running || st["whawk"].URL != whawk.URL {
		t.Fatalf("whawk peer = %+v, want running at %s", st["whawk"], whawk.URL)
	}
	if !st["wpurge"].Running || st["wpurge"].URL != wpurge.URL {
		t.Fatalf("wpurge peer = %+v, want running at %s", st["wpurge"], wpurge.URL)
	}

	purge := newWPurgeClient("", func() string { return wired.PeerURL("wpurge") })
	apps, err := purge.Apps(true)
	if err != nil || len(apps) != 1 || apps[0].Name != "Google Chrome" {
		t.Fatalf("purge.Apps = %+v, err=%v", apps, err)
	}
}
