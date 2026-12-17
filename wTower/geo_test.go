package wtower

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestCcToFlag(t *testing.T) {
	cases := map[string]string{
		"DE":  "\U0001F1E9\U0001F1EA", // regional indicator D + E
		"US":  "\U0001F1FA\U0001F1F8",
		"JP":  "\U0001F1EF\U0001F1F5",
		"br":  "\U0001F1E7\U0001F1F7", // case-insensitive
		"":    "",
		"D":   "", // too short
		"USA": "", // too long
		"D3":  "", // not letters
		"31":  "", // digits
		"ÜS":  "", // non-ASCII
		"D-":  "",
	}
	for cc, want := range cases {
		if got := ccToFlag(cc); got != want {
			t.Errorf("ccToFlag(%q) = %q, want %q", cc, got, want)
		}
	}
}

func TestGeoCacheRoundTrip(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var ips []string
		if err := json.NewDecoder(r.Body).Decode(&ips); err != nil {
			http.Error(w, "bad batch body", http.StatusBadRequest)
			return
		}
		results := make([]map[string]any, 0, len(ips))
		for _, ip := range ips {
			results = append(results, map[string]any{
				"status": "success", "country": "Germany", "countryCode": "DE",
				"city": "Berlin", "query": ip,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(results)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "geo_cache.json")
	cache := newGeoCache(path, server.URL+"/batch")
	if _, ok := cache.Get("203.0.113.10"); ok {
		t.Fatal("fresh cache must miss")
	}
	var entry GeoEntry
	var ok bool
	deadline := time.Now().Add(5 * time.Second)
	for !ok && time.Now().Before(deadline) {
		entry, ok = cache.Get("203.0.113.10")
		if !ok {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !ok {
		t.Fatal("geo entry never resolved")
	}
	if entry.CC != "DE" || entry.Country != "Germany" || entry.City != "Berlin" {
		t.Fatalf("resolved entry = %#v", entry)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("cache file not written: %v", err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Errorf("cache file perms = %o, want 600", perm)
	}

	// reload from disk: the entry must be served from the file, with no
	// further network lookups
	hitsBefore := hits.Load()
	reloaded := newGeoCache(path, server.URL+"/batch")
	entry, ok = reloaded.Get("203.0.113.10")
	if !ok || entry.CC != "DE" || entry.Country != "Germany" {
		t.Fatalf("reloaded entry = %#v ok=%v", entry, ok)
	}
	time.Sleep(150 * time.Millisecond)
	if count := hits.Load(); count != hitsBefore {
		t.Fatalf("reloaded cache issued %d extra lookups", count-hitsBefore)
	}
}

func TestGeoCacheSkipsPrivateIPs(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("[]"))
	}))
	defer server.Close()

	cache := newGeoCache(filepath.Join(t.TempDir(), "geo_cache.json"), server.URL)
	for _, ip := range []string{
		"127.0.0.1", "::1", "192.168.1.10", "10.1.2.3", "172.16.0.9",
		"fe80::1", "fd00::5", "224.0.0.251", "239.255.255.250", "ff02::1",
		"0.0.0.0", "*", "",
	} {
		if _, ok := cache.Get(ip); ok {
			t.Errorf("Get(%q) reported a cache hit", ip)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if count := hits.Load(); count != 0 {
		t.Fatalf("%d network lookups attempted for non-external IPs", count)
	}
}

func TestConnectionsSnapshotEnrichedWithDuration(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := NewCtx(nil, store, NewEventBus(store))
	ctx.Net.UpdateConnections([]map[string]any{{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51000,
		"remote_ip": "203.0.113.10", "remote_port": 443,
	}})

	response := httptest.NewRecorder()
	NewHandler(ctx).ServeHTTP(response, httptest.NewRequest(http.MethodGet,
		"/api/connections", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("connections API returned %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Connections []map[string]any `json:"connections"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Connections) != 1 {
		t.Fatalf("got %d connections, want 1", len(payload.Connections))
	}
	row := payload.Connections[0]
	first, ok := row["first_seen"].(float64)
	if !ok || first <= 0 {
		t.Errorf("first_seen = %#v, want the history record's started_at", row["first_seen"])
	}
	if row["scope"] != "external" {
		t.Errorf("scope = %#v, want external", row["scope"])
	}
}

func TestConnBytesMergeInSnapshot(t *testing.T) {
	state := NewNetState(10)
	state.UpdateConnBytes(map[string][2]int64{
		ConnBytesKey("tcp4", "192.168.1.2:51653", "39.97.141.140:443"): {6506, 45837},
	})
	state.UpdateConnections([]map[string]any{{
		"pid": 1, "app": "app", "proto": "tcp", "state": "ESTABLISHED",
		"local_ip": "192.168.1.2", "local_port": 51653,
		"remote_ip": "39.97.141.140", "remote_port": 443,
	}})
	conns, _ := state.Snapshot()["connections"].([]map[string]any)
	if len(conns) != 1 {
		t.Fatalf("got %d connections, want 1", len(conns))
	}
	if conns[0]["bytes_in"] != int64(6506) || conns[0]["bytes_out"] != int64(45837) {
		t.Fatalf("bytes = %#v / %#v, want 6506 / 45837",
			conns[0]["bytes_in"], conns[0]["bytes_out"])
	}
}
