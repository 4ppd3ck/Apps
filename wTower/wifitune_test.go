package wtower

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWifiTuneCSVAndAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := NewConfig(filepath.Join(dir, "config.json"))
	store, err := NewStore(filepath.Join(dir, "monitor.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	csvPath := filepath.Join(cfg.DataDir(), "wifi-results.csv")
	if err := os.MkdirAll(filepath.Dir(csvPath), 0o755); err != nil {
		t.Fatal(err)
	}
	csvBody := "time,os,arch,band,channel,width,signal,noise,router_ms,internet_ms,jitter_ms,loss_pct,down_mbps,up_mbps,rpm,score\n" +
		"2026-12-14 13:00:00,darwin,arm64,5GHz,36,80,-58,-90,3.2,14.5,1.1,0.0,180.0,45.0,620,287.0\n" +
		"2026-12-14 13:05:00,darwin,arm64,2GHz,6,20,-70,-88,24.0,32.0,12.5,0.0,40.0,12.0,150,67.0\n"
	if err := os.WriteFile(csvPath, []byte(csvBody), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := NewCtx(cfg, store, NewEventBus(store))
	srv := NewHandler(ctx)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/wifi-tune", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /api/wifi-tune = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Rows            []WifiTuneRow `json:"rows"`
		Best            *WifiTuneRow  `json:"best"`
		Recommendations []string      `json:"recommendations"`
		Running         bool          `json:"running"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.Rows) != 2 {
		t.Fatalf("rows len = %d, want 2", len(payload.Rows))
	}
	// newest row first
	if payload.Rows[0].Band != "2GHz" {
		t.Fatalf("rows[0].Band = %q, want 2GHz", payload.Rows[0].Band)
	}
	if payload.Best == nil || payload.Best.Score != 287.0 {
		t.Fatalf("best = %+v, want score 287.0", payload.Best)
	}
	if len(payload.Recommendations) == 0 {
		t.Fatalf("expected recommendations, got none")
	}

	// Delete 1 row
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/wifi-tune/delete",
		strings.NewReader(`{"time":"2026-12-14 13:05:00"}`)))
	if rec.Code != 200 {
		t.Fatalf("delete row = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Rows) != 1 || payload.Rows[0].Band != "5GHz" {
		t.Fatalf("after 1-row delete, rows = %+v", payload.Rows)
	}

	// Clear all
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/wifi-tune/delete",
		strings.NewReader(`{"all":true}`)))
	if rec.Code != 200 {
		t.Fatalf("delete all = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Rows) != 0 {
		t.Fatalf("after delete all, rows = %+v, want 0", payload.Rows)
	}
}
