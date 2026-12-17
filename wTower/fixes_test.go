package wtower

// Regression tests for the audit fixes: config mutations under the mutex,
// the atomic config save, imported-rule validation, and the enforcer probe
// accessors. Run under -race to exercise the reader/writer paths.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	return NewConfig(filepath.Join(t.TempDir(), "config.json"))
}

// Update persists atomically: the file on disk is always complete JSON, and
// concurrent readers never see a torn map.
func TestConfigUpdateAtomicAndConcurrent(t *testing.T) {
	cfg := testConfig(t)
	cfg.Update(func(data map[string]any) { data["retention_days"] = 30 })

	raw, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]any
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("config.json torn or invalid: %v\n%s", err, raw)
	}
	if onDisk["retention_days"] != float64(30) {
		t.Errorf("retention_days on disk = %v, want 30", onDisk["retention_days"])
	}
	if got := cfg.RetentionDays(); got != 30 {
		t.Errorf("RetentionDays() = %d, want 30", got)
	}

	// readers in parallel with writers: -race validates the locking
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				_ = cfg.RetentionDays()
				_ = cfg.GetString("view", "")
				_ = cfg.WatchedDirs()
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := cfg.Update(func(data map[string]any) {
					data["gauge_style"] = "gauges-solid"
				}); err != nil {
					t.Errorf("update: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	entries, _ := os.ReadDir(filepath.Dir(cfg.Path))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

// A failing save must not leave the in-memory map mutated: Update restores
// the previous values, so the caller that checks the error stays consistent.
func TestConfigUpdateRestoresOnSaveFailure(t *testing.T) {
	cfg := testConfig(t)
	// make the save fail: the config path is a directory now
	if err := os.MkdirAll(cfg.Path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Update(func(data map[string]any) { data["view"] = "report" }); err == nil {
		t.Fatal("Update succeeded although the config path is a directory")
	}
	if got := cfg.GetString("view", ""); got != "" {
		t.Errorf("view = %q after a failed update, want the previous value", got)
	}
}

// Imported rules are data, not trusted: the same guardrails the add form
// enforces apply — no loopback targets, sane ports, normalized countries.
func TestValidateImportedBlock(t *testing.T) {
	bad := []Block{
		{Type: "ip", Value: "127.0.0.1", Action: "block"},
		{Type: "ip", Value: "::1", Action: "block"},
		{Type: "ip", Value: "not-an-ip", Action: "block"},
		{Type: "connection", Value: "10.0.0.1:99999", Action: "block"},
		{Type: "connection", Value: "10.0.0.1", Action: "block"},
		{Type: "connection", Value: "nohost:22", Action: "block"},
		{Type: "country", Value: "c n", Action: "block"},
		{Type: "provider", Value: "", Action: "block"},
		{Type: "app", Value: "app", Action: "block"}, // no AppPath
		{Type: "list", Value: "x", Action: "block"},  // no AppPath
	}
	for i := range bad {
		if err := validateImportedBlock(&bad[i]); err == nil {
			t.Errorf("validateImportedBlock(%+v) accepted", bad[i])
		}
	}
	cc := Block{Type: "country", Value: " cn ", Action: "block"}
	if err := validateImportedBlock(&cc); err != nil {
		t.Fatalf("valid country refused: %v", err)
	}
	if cc.Value != "CN" {
		t.Errorf("country value = %q, want normalized CN", cc.Value)
	}
	good := []Block{
		{Type: "ip", Value: "203.0.113.9", Action: "block"},
		{Type: "connection", Value: "203.0.113.9:443", Action: "block"},
		{Type: "ip", Value: "127.0.0.1", Action: "allow"}, // allows may touch loopback
	}
	for i := range good {
		if err := validateImportedBlock(&good[i]); err != nil {
			t.Errorf("validateImportedBlock(%+v) refused: %v", good[i], err)
		}
	}
}

// The layout saves persist through Update and refuse unknown panels; the
// report and dashboard families stay independent.
func TestPanelLayoutSaveAndLoad(t *testing.T) {
	cfg := testConfig(t)
	if _, err := saveDashboardLayout(cfg, map[string]any{
		"order": []any{"dns-panel", "traffic-panel", "not-a-panel"},
	}); err == nil {
		t.Error("unknown panel accepted in the order")
	}
	layout, err := saveDashboardLayout(cfg, map[string]any{
		"order":  []any{"dns-panel", "traffic-panel", "top-apps-panel"},
		"widths": map[string]any{"dns-panel": 6},
	})
	if err != nil {
		t.Fatal(err)
	}
	if layout["order"].([]string)[0] != "dns-panel" {
		t.Errorf("order = %v, want dns-panel first", layout["order"])
	}
	// the rest of the panels follow in their default order
	if len(layout["order"].([]string)) != len(dashboardLayoutOrder) {
		t.Errorf("order length %d, want every panel kept", len(layout["order"].([]string)))
	}
	if widths := layout["widths"].(map[string]any); widths["dns-panel"] != 6 {
		t.Errorf("dns-panel width = %v, want 6", widths["dns-panel"])
	}
	// persisted through Update: a fresh Config sees it
	reloaded := testConfigAt(t, cfg.Path)
	got := dashboardLayout(reloaded)
	if got["order"].([]string)[0] != "dns-panel" || got["widths"].(map[string]any)["dns-panel"] != 6 {
		t.Errorf("reloaded layout = order %v widths %v", got["order"], got["widths"])
	}
	// the report family is unaffected and has its own whitelist
	if _, err := saveReportLayout(cfg, map[string]any{
		"order": []any{"traffic-panel"}, // a dashboard panel, not a report one
	}); err == nil {
		t.Error("report layout accepted a dashboard-only panel")
	}
	rep, err := saveReportLayout(cfg, map[string]any{
		"widths": map[string]any{"report-sites-panel": 12},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep["widths"].(map[string]any)["report-sites-panel"] != 12 {
		t.Errorf("report width = %v, want 12", rep["widths"])
	}
}

func testConfigAt(t *testing.T, path string) *Config {
	t.Helper()
	return NewConfig(path)
}

// The probe accessors agree, and probing twice is stable (the fields are
// shared state across scans and API calls).
func TestEnforcerProbeAccessors(t *testing.T) {
	e := NewEnforcer(nil)
	mode := e.Probe()
	gotMode, gotReason := e.modeReason()
	if gotMode != mode {
		t.Errorf("modeReason() = %q, Probe() = %q", gotMode, mode)
	}
	onceMode, _ := e.probeOnce()
	if onceMode != mode {
		t.Errorf("probeOnce() = %q, Probe() = %q", onceMode, mode)
	}
	if mode == "" && gotReason == "" {
		t.Error("an empty mode must carry a reason")
	}
	// concurrent probes/readers: -race validates the probe lock
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.probeOnce()
			e.modeReason()
		}()
	}
	wg.Wait()
}
