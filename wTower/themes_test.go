package wtower

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestThemeAPIListsAndSelectsTheme(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	handler := NewHandler(&Ctx{Cfg: cfg})

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/themes", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"id":"red"`) {
		t.Fatalf("theme list response = %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/theme",
		strings.NewReader(`{"theme":"red"}`))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || cfg.ActiveTheme() != "red" {
		t.Fatalf("theme selection response = %d %s", response.Code, response.Body.String())
	}
	if blue, ok := cfg.ThemeByID("netwatch"); !ok || blue.Name != "Blue" {
		t.Fatal("Blue palette must remain available alongside Red")
	}
}

func TestTableVisibilityPersists(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	handler := NewHandler(&Ctx{Cfg: cfg})
	request := httptest.NewRequest(http.MethodPost, "/api/table-visibility",
		strings.NewReader(`{"visibility":{"network-panel":false}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || tableVisibility(cfg)["network-panel"] {
		t.Fatalf("visibility update response = %d %s", response.Code, response.Body.String())
	}
	reloaded := NewConfig(cfg.Path)
	if tableVisibility(reloaded)["network-panel"] {
		t.Fatal("hidden network panel was not persisted")
	}
}

func TestTableVisibilityRejectsUnknownPanels(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	_, err := saveTableVisibility(cfg, map[string]any{"not-a-panel": false})
	if err == nil {
		t.Fatal("unknown panel should be rejected")
	}
}

func TestDashboardLayoutPersistsAndValidates(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	layout := map[string]any{
		"order":   []any{"connections-panel", "traffic-panel"},
		"widths":  map[string]any{"connections-panel": 12, "top-apps-panel": 4},
		"heights": map[string]any{"top-apps-panel": float64(360)},
	}
	if _, err := saveDashboardLayout(cfg, layout); err != nil {
		t.Fatalf("save dashboard layout: %v", err)
	}
	current := dashboardLayout(cfg)
	if current["order"].([]string)[0] != "connections-panel" {
		t.Fatalf("in-memory dashboard order = %#v", current["order"])
	}
	reloaded := NewConfig(cfg.Path)
	got := dashboardLayout(reloaded)
	widths := got["widths"].(map[string]any)
	heights := got["heights"].(map[string]any)
	if widths["top-apps-panel"] != 4 || heights["top-apps-panel"] != float64(360) {
		t.Fatalf("dashboard layout did not persist: %#v", got)
	}
	order := got["order"].([]string)
	if order[0] != "connections-panel" {
		t.Fatalf("dashboard order = %#v", order)
	}
	if _, err := saveDashboardLayout(cfg, map[string]any{
		"widths": map[string]any{"traffic-panel": "giant"},
	}); err == nil {
		t.Fatal("invalid panel width should be rejected")
	}
}

func TestDashboardLayoutAPI(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	handler := NewHandler(&Ctx{Cfg: cfg})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/dashboard-layout", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"connections-panel":12`) {
		t.Fatalf("layout GET response = %d %s", response.Code, response.Body.String())
	}

	request := httptest.NewRequest(http.MethodPost, "/api/dashboard-layout",
		strings.NewReader(`{"layout":{"widths":{"connections-panel":6}}}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"connections-panel":6`) {
		t.Fatalf("layout POST response = %d %s", response.Code, response.Body.String())
	}
}

func TestDashboardLayoutLocksPersist(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	_, err := saveDashboardLayout(cfg, map[string]any{
		"locked":      true,
		"panel_locks": map[string]any{"traffic-panel": true},
	})
	if err != nil {
		t.Fatalf("save dashboard locks: %v", err)
	}
	layout := dashboardLayout(NewConfig(cfg.Path))
	if layout["locked"] != true || layout["panel_locks"].(map[string]any)["traffic-panel"] != true {
		t.Fatalf("dashboard locks did not persist: %#v", layout)
	}
	if _, err := saveDashboardLayout(cfg, map[string]any{
		"panel_locks": map[string]any{"traffic-panel": "locked"},
	}); err == nil {
		t.Fatal("non-boolean panel lock should be rejected")
	}
}
