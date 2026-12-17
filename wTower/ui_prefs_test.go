package wtower

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestUIPrefsValidationAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfg := NewConfig(filepath.Join(dir, "config.json"))
	store, err := NewStore(filepath.Join(dir, "monitor.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	srv := NewHandler(NewCtx(cfg, store, NewEventBus(store)))

	// 1. Reject tab name > 18 chars
	tooLongTab := strings.Repeat("a", maxTabLabelLen+1)
	body, _ := json.Marshal(map[string]any{
		"prefs": map[string]any{
			"tab_names": map[string]string{"recon": tooLongTab},
		},
	})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ui-prefs", bytes.NewReader(body)))
	if rec.Code != 400 {
		t.Fatalf("expected 400 for long tab name, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Reject panel name > 36 chars
	tooLongPanel := strings.Repeat("b", maxPanelLabelLen+1)
	body, _ = json.Marshal(map[string]any{
		"prefs": map[string]any{
			"panel_names": map[string]string{"wifi-tune-panel": tooLongPanel},
		},
	})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ui-prefs", bytes.NewReader(body)))
	if rec.Code != 400 {
		t.Fatalf("expected 400 for long panel name, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Valid save + GET round-trip
	body, _ = json.Marshal(map[string]any{
		"prefs": map[string]any{
			"tab_names":   map[string]string{"recon": "Local Recon"},
			"panel_names": map[string]string{"wifi-tune-panel": "Wi-Fi Benchmark"},
			"panel_tabs":  map[string]string{"wifi-tune-panel": "network"},
			"tab_order":   []string{"recon", "dashboard", "network"},
			"hidden_tabs": map[string]bool{"heatmaps": true},
		},
	})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ui-prefs", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("POST /api/ui-prefs = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui-prefs", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /api/ui-prefs = %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Prefs struct {
			TabNames   map[string]string `json:"tab_names"`
			PanelNames map[string]string `json:"panel_names"`
			PanelTabs  map[string]string `json:"panel_tabs"`
		} `json:"prefs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Prefs.TabNames["recon"] != "Local Recon" ||
		got.Prefs.PanelNames["wifi-tune-panel"] != "Wi-Fi Benchmark" ||
		got.Prefs.PanelTabs["wifi-tune-panel"] != "network" {
		t.Fatalf("unexpected prefs round-trip: %+v", got.Prefs)
	}

	// 4. Reset clears all overrides
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ui-prefs", strings.NewReader(`{"reset":true}`)))
	if rec.Code != 200 {
		t.Fatalf("reset = %d: %s", rec.Code, rec.Body.String())
	}
	var afterReset struct {
		Prefs struct {
			TabNames   map[string]string `json:"tab_names"`
			PanelNames map[string]string `json:"panel_names"`
			PanelTabs  map[string]string `json:"panel_tabs"`
		} `json:"prefs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &afterReset); err != nil {
		t.Fatal(err)
	}
	if len(afterReset.Prefs.TabNames) != 0 || len(afterReset.Prefs.PanelNames) != 0 || len(afterReset.Prefs.PanelTabs) != 0 {
		t.Fatalf("expected empty prefs after reset, got %+v", afterReset.Prefs)
	}
}
