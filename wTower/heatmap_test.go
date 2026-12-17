package wtower

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestHeatmapStoreAndAPI(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	now := Now()
	ts := float64(int64(now/3600)*3600 + 1800) // midpoint of current epoch hour
	wantHour := time.Unix(int64(ts), 0).Local().Hour()

	// 0. Connection activity by hour across external / internal / lan / loopback
	if err := store.RecordConnectionSnapshot(ts, []map[string]any{
		{"app": "Safari", "pid": "1", "proto": "TCP", "local_ip": "192.168.1.10", "local_port": 50000, "remote_ip": "1.1.1.1", "remote_port": 443, "state": "ESTABLISHED"},
		{"app": "mDNSResponder", "pid": "2", "proto": "UDP", "local_ip": "192.168.1.10", "local_port": 5353, "remote_ip": "192.168.1.1", "remote_port": 53, "state": "BOUND"},
		{"app": "wtower", "pid": "3", "proto": "TCP", "local_ip": "127.0.0.1", "local_port": 51000, "remote_ip": "127.0.0.1", "remote_port": 8765, "state": "ESTABLISHED"},
	}); err != nil {
		t.Fatalf("RecordConnectionSnapshot: %v", err)
	}
	for scope, wantCount := range map[string]int{
		"external": 1,
		"internal": 2,
		"lan":      1,
		"loopback": 1,
		"all":      3,
	} {
		got, err := store.ActivityByHour(ts-3600, scope)
		if err != nil || len(got) != wantCount {
			t.Fatalf("ActivityByHour(%q) = %+v (len %d), want len %d, err=%v", scope, got, len(got), wantCount, err)
		}
	}

	// 1. Traffic buckets (bytes by app + scope + hour)
	if err := store.AddTrafficBuckets(ts, []DestinationDelta{
		{App: "Safari", Scope: "external", BytesIn: 1000, BytesOut: 250},
		{App: "Safari", Scope: "external", BytesIn: 500, BytesOut: 50},
		{App: "mDNSResponder", Scope: "lan", BytesIn: 200, BytesOut: 100},
	}); err != nil {
		t.Fatalf("AddTrafficBuckets: %v", err)
	}
	sinceBucket := int64(ts/3600) - 1
	extRows, err := store.TrafficByHour(sinceBucket, "external")
	if err != nil {
		t.Fatalf("TrafficByHour(external): %v", err)
	}
	if len(extRows) != 1 || extRows[0].App != "Safari" || extRows[0].Hour != wantHour ||
		extRows[0].BytesIn != 1500 || extRows[0].BytesOut != 300 {
		t.Fatalf("unexpected external TrafficByHour: %+v", extRows)
	}
	allRows, err := store.TrafficByHour(sinceBucket, "all")
	if err != nil || len(allRows) != 2 {
		t.Fatalf("TrafficByHour(all) = %+v, err=%v", allRows, err)
	}

	// 2. App energy by hour (existing energy_buckets table)
	if err := store.AddEnergySample(ts, 80.0, "discharging", 12.5, []EnergyDelta{
		{App: "Xcode", Power: 10.0, CPU: 4.5},
		{App: "Safari", Power: 2.5, CPU: 1.0},
	}); err != nil {
		t.Fatalf("AddEnergySample: %v", err)
	}
	energyRows, err := store.AppEnergyByHour(sinceBucket)
	if err != nil || len(energyRows) != 2 {
		t.Fatalf("AppEnergyByHour = %+v, err=%v", energyRows, err)
	}

	// 3. Events by hour (existing events table)
	if err := store.Insert(&Event{
		Ts: ts, Category: "privacy", Kind: "mic_start", App: "zoom.us",
	}); err != nil {
		t.Fatalf("Insert(privacy): %v", err)
	}
	if err := store.Insert(&Event{
		Ts: ts, Category: "file", Kind: "file_write", App: "Code",
	}); err != nil {
		t.Fatalf("Insert(file): %v", err)
	}
	privRows, err := store.EventsByHour(ts-3600, "privacy")
	if err != nil || len(privRows) != 1 || privRows[0].App != "zoom.us" || privRows[0].Count != 1 {
		t.Fatalf("EventsByHour(privacy) = %+v, err=%v", privRows, err)
	}

	// 4. Domain traffic by day (existing usage_daily table)
	today := LocalDay(ts)
	if err := store.AddUsageDaily([]UsageDailyDelta{
		{Day: today, Kind: "domain", Key: "github.com", BytesIn: 4096, BytesOut: 1024},
	}); err != nil {
		t.Fatalf("AddUsageDaily: %v", err)
	}
	domRows, err := store.DomainTrafficByDay(today, today)
	if err != nil || len(domRows) != 1 || domRows[0].Domain != "github.com" {
		t.Fatalf("DomainTrafficByDay = %+v, err=%v", domRows, err)
	}

	// 5. HTTP handler smoke check across all metrics
	ctx := &Ctx{
		Store: store,
		Cfg:   NewConfig(filepath.Join(t.TempDir(), "cfg.json")),
		Bus:   NewEventBus(store),
	}
	srv := NewHandler(ctx)
	for _, tc := range []struct {
		url      string
		wantCode int
	}{
		{"/api/heatmap?metric=connections&hours=24&scope=external", 200},
		{"/api/heatmap?metric=bytes&hours=24&scope=external", 200},
		{"/api/heatmap?metric=energy&hours=24", 200},
		{"/api/heatmap?metric=events&hours=24&category=privacy", 200},
		{"/api/heatmap?metric=domains&days=14", 200},
		{"/api/heatmap?metric=bogus", 400},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("GET %s = %d, want %d (body: %s)", tc.url, rec.Code, tc.wantCode, rec.Body.String())
		}
		if tc.wantCode == 200 {
			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("GET %s invalid JSON: %v", tc.url, err)
			}
		}
	}
}
