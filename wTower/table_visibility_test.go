package wtower

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDashboardLayoutDefaults(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))

	layout := dashboardLayout(cfg)
	// The watchdog panels (watchdog/intel/appaccess) moved to the wHawk app
	// with the split; wTower's book is the 20 monitoring panels.
	wantOrder := []string{
		"traffic-totals-panel", "traffic-panel", "live-connections-panel",
		"geo-countries-panel", "sites-panel", "lan-devices-panel", "wifi-tune-panel",
		"connections-panel", "top-apps-panel", "connection-summary-panel",
		"heatmap-panel", "data-heatmap-panel", "energy-apps-heatmap-panel",
		"events-heatmap-panel", "domains-heatmap-panel", "visits-panel",
		"energy-panel", "battery-panel", "energy-apps-panel", "energy-heatmap-panel",
		"privacy-panel", "files-panel",
		"network-panel", "system-panel", "blocks-panel", "dns-panel",
	}
	if len(layout["order"].([]string)) != len(wantOrder) {
		t.Fatalf("default order length = %d, want %d",
			len(layout["order"].([]string)), len(wantOrder))
	}
	for i, id := range wantOrder {
		if layout["order"].([]string)[i] != id {
			t.Fatalf("default order[%d] = %q, want %q", i,
				layout["order"].([]string)[i], id)
		}
	}
	widths := layout["widths"].(map[string]any)
	if widths["top-apps-panel"] != 6 ||
		widths["connection-summary-panel"] != 6 ||
		widths["sites-panel"] != 12 {
		t.Fatalf("default widths = %v", widths)
	}
	heights := layout["heights"].(map[string]any)
	if len(heights) != 0 {
		t.Fatalf("default heights = %v, want empty", heights)
	}
	if layout["locked"] != false {
		t.Fatalf("default locked = %v, want false", layout["locked"])
	}
}

// TestSaveLayoutWidthSpans pins the width contract: integer column spans
// 1–12 round-trip, legacy named widths from configs saved by older builds
// map to their spans, and anything else is rejected.
func TestSaveLayoutWidthSpans(t *testing.T) {
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))

	// legacy names map: "half" (the old default) becomes span 6
	layout, err := saveDashboardLayout(cfg, map[string]any{
		"widths": map[string]any{"sites-panel": "half"},
	})
	if err != nil {
		t.Fatalf("legacy width save: %v", err)
	}
	if got := layout["widths"].(map[string]any)["sites-panel"]; got != 6 {
		t.Fatalf(`legacy "half" = %v, want 6`, got)
	}

	// integer spans round-trip
	layout, err = saveDashboardLayout(cfg, map[string]any{
		"widths": map[string]any{"sites-panel": float64(9)},
	})
	if err != nil {
		t.Fatalf("span save: %v", err)
	}
	if got := layout["widths"].(map[string]any)["sites-panel"]; got != 9 {
		t.Fatalf("span 9 = %v, want 9", got)
	}

	// out-of-range, fractional and unknown values are rejected
	for _, bad := range []any{float64(0), float64(13), float64(6.5), "wide", true} {
		if _, err := saveDashboardLayout(cfg, map[string]any{
			"widths": map[string]any{"sites-panel": bad},
		}); err == nil {
			t.Fatalf("invalid width %v accepted", bad)
		}
	}
}

// TestLayoutKnowsEveryPanelInDOM pins the contract that bit users: every
// <section class="panel"> inside the dashboard layout container must be
// registered in the backend's panel registry, in DOM order. The layout
// save sends the full panel list from the DOM — one unregistered panel
// ("unknown panel \"dns-panel\"") rejected EVERY layout save.
func TestLayoutKnowsEveryPanelInDOM(t *testing.T) {
	raw, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(raw)
	mainIdx := strings.Index(html, `id="dashboard-layout"`)
	if mainIdx < 0 {
		t.Fatal("index.html has no dashboard-layout container")
	}
	// only the dashboard container: the report view lives in its own <main>
	// after it and is deliberately not part of the layout/visibility system
	main := html[mainIdx:]
	if end := strings.Index(main, "</main>"); end >= 0 {
		main = main[:end]
	}
	re := regexp.MustCompile(`class="panel" id="([a-z0-9-]+)"`)
	var domOrder []string
	for _, m := range re.FindAllStringSubmatch(main, -1) {
		domOrder = append(domOrder, m[1])
	}
	if len(domOrder) == 0 {
		t.Fatal("no panels found inside the dashboard layout container")
	}
	for _, id := range domOrder {
		if _, ok := tableVisibilityDefaults[id]; !ok {
			t.Errorf("panel %q is in index.html but not in tableVisibilityDefaults — "+
				"layout saves will fail with \"unknown panel\"", id)
		}
	}
	if strings.Join(domOrder, ",") != strings.Join(dashboardLayoutOrder, ",") {
		t.Errorf("dashboardLayoutOrder %v does not match the DOM order %v — "+
			"the Default arrangement button would reshuffle panels",
			dashboardLayoutOrder, domOrder)
	}
}
