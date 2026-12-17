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

func get(t *testing.T, handler http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func postJSON(t *testing.T, handler http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// the dashboard runs on the same machine — loopback, like every real client
	req.RemoteAddr = "127.0.0.1:54123"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func testCtx(t *testing.T) (*Ctx, *Store) {
	t.Helper()
	cfg := NewConfig(filepath.Join(t.TempDir(), "config.json"))
	store, err := NewStore(filepath.Join(cfg.DataDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx := NewCtx(cfg, store, NewEventBus(store))
	return ctx, store
}

// TestThemeBootCSSInjection pins the no-flash theme behaviour: the served
// index.html carries the active palette inline (color-scheme included), and
// the auto theme emits both palettes behind prefers-color-scheme.
func TestThemeBootCSSInjection(t *testing.T) {
	ctx, _ := testCtx(t)
	handler := NewHandler(ctx)

	body := get(t, handler, "/").Body.String()
	if !strings.Contains(body, "--accent:#4da3ff") ||
		!strings.Contains(body, "color-scheme:dark") {
		t.Fatalf("default dark theme was not injected into index.html")
	}

	if rec := postJSON(t, handler, "/api/theme", `{"theme":"light"}`); rec.Code != 200 {
		t.Fatalf("theme POST = %d %s", rec.Code, rec.Body.String())
	}
	body = get(t, handler, "/").Body.String()
	if !strings.Contains(body, "color-scheme:light") ||
		!strings.Contains(body, "--bg:#f2f4f8") {
		t.Fatalf("light theme was not injected after selection")
	}

	ctx.Cfg.Data["theme"] = "auto"
	body = get(t, handler, "/").Body.String()
	if !strings.Contains(body, "@media (prefers-color-scheme:light)") ||
		!strings.Contains(body, "--bg:#0d1117") {
		t.Fatalf("auto theme must inject dark defaults plus a light media query")
	}
	if rec := postJSON(t, handler, "/api/theme", `{"theme":"auto"}`); rec.Code != 200 {
		t.Fatalf("auto theme POST = %d %s", rec.Code, rec.Body.String())
	}
	if ctx.Cfg.ActiveTheme() != "auto" {
		t.Fatal("auto theme selection did not persist")
	}
	if rec := postJSON(t, handler, "/api/theme", `{"theme":"nope"}`); rec.Code != 400 {
		t.Fatalf("unknown theme POST = %d, want 400", rec.Code)
	}
}

// TestThemeListIncludesAuto keeps the selector contract: auto first, every
// palette carrying its color scheme.
func TestThemeListIncludesAuto(t *testing.T) {
	ctx, _ := testCtx(t)
	handler := NewHandler(ctx)
	rec := get(t, handler, "/api/themes")
	if rec.Code != 200 {
		t.Fatalf("themes GET = %d", rec.Code)
	}
	var payload struct {
		Themes []Theme `json:"themes"`
		Active string  `json:"active"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Themes) == 0 || payload.Themes[0].ID != "auto" || !payload.Themes[0].Auto {
		t.Fatalf("auto theme missing or not first: %+v", payload.Themes)
	}
	for _, th := range payload.Themes[1:] {
		if th.ColorScheme != "dark" && th.ColorScheme != "light" {
			t.Errorf("theme %s has no color scheme (native controls would mismatch)", th.ID)
		}
	}
}

// TestDNSBlockDomainAPI covers the one-click domain block: appended to
// custom.txt, surfaced in /api/dns, removable again; allowlisted domains
// are refused.
func TestDNSBlockDomainAPI(t *testing.T) {
	ctx, _ := testCtx(t)
	ctx.DNSShield = NewDNSShield(ctx)
	handler := NewHandler(ctx)

	rec := postJSON(t, handler, "/api/dns", `{"action":"block_domain","domain":"Ads.Example.com"}`)
	if rec.Code != 200 {
		t.Fatalf("block_domain = %d %s", rec.Code, rec.Body.String())
	}
	custom := func() []*DNSRule {
		t.Helper()
		rules, err := ctx.Store.ListDNSRules()
		if err != nil {
			t.Fatal(err)
		}
		return rules
	}
	if rules := custom(); len(rules) != 1 ||
		rules[0].Type != "domain" || rules[0].Value != "ads.example.com" {
		t.Fatalf("block rule not stored: %+v", rules)
	}
	// a second block appends instead of overwriting the first entry
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"block_domain","domain":"tracker.example.net"}`); rec.Code != 200 {
		t.Fatalf("second block_domain = %d %s", rec.Code, rec.Body.String())
	}
	rec = get(t, handler, "/api/dns")
	var status struct {
		CustomDomains []string `json:"custom_domains"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.CustomDomains) != 2 {
		t.Fatalf("custom_domains = %v, want both entries", status.CustomDomains)
	}

	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"unblock_domain","domain":"ads.example.com"}`); rec.Code != 200 {
		t.Fatalf("unblock_domain = %d %s", rec.Code, rec.Body.String())
	}
	if rules := custom(); len(rules) != 1 || rules[0].Value != "tracker.example.net" {
		t.Fatalf("rules after unblock = %+v, want only the second entry", rules)
	}
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"unblock_domain","domain":"tracker.example.net"}`); rec.Code != 200 {
		t.Fatalf("final unblock_domain = %d %s", rec.Code, rec.Body.String())
	}
	if rules := custom(); len(rules) != 0 {
		t.Fatalf("rules after unblocks = %+v, want empty", rules)
	}

	// garbage refused
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"block_domain","domain":"not a domain"}`); rec.Code != 400 {
		t.Fatalf("invalid domain = %d, want 400", rec.Code)
	}

	// allowlist wins: blocking something allow-* covers is a silent no-op
	allowDir := filepath.Join(ctx.Cfg.DataDir(), "dnsblocklists")
	if err := os.MkdirAll(allowDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowDir, "allow-mine.txt"),
		[]byte("example.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx.DNSShield.Reload()
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"block_domain","domain":"example.net"}`); rec.Code != 400 ||
		!strings.Contains(rec.Body.String(), "allowlist") {
		t.Fatalf("allowlisted domain = %d %s, want 400 allowlist hint",
			rec.Code, rec.Body.String())
	}
}

// TestPauseResumeBlocking covers the global pause: enforced rules lift,
// statuses go "paused", the flag persists, and Apply queues while paused.
func TestPauseResumeBlocking(t *testing.T) {
	ctx, store := testCtx(t)
	ctx.Country = NewCountrySource(t.TempDir())
	ctx.Country.discover = false // keep tests off the real WGrid/launcher
	ctx.Enforcer = NewEnforcer(ctx)
	handler := NewHandler(ctx)

	bid, err := store.AddBlock("country", "block", "CN", nil, nil, RuleMeta{})
	if err != nil {
		t.Fatal(err)
	}
	// pretend it was enforced (the firewall side is exercised on
	// helper-less machines only; the status flow is what we pin here)
	store.UpdateBlockStatus(bid, "enforced", "test")

	rec := postJSON(t, handler, "/api/blocks", `{"action":"pause"}`)
	if rec.Code != 200 {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body.String())
	}
	rule, _ := store.GetBlock(bid)
	if rule.Status == nil || *rule.Status != "paused" {
		t.Fatalf("rule status after pause = %v, want paused", rule.Status)
	}
	if !ctx.Enforcer.Paused() {
		t.Fatal("enforcer not paused")
	}
	if NewConfig(ctx.Cfg.Path).GetBool("blocking_paused", false) != true {
		t.Fatal("pause flag did not persist to config")
	}
	// adds while paused stay unenforced
	status, _ := ctx.Enforcer.Apply(&Block{ID: 999, Type: "ip", Value: "203.0.113.99"})
	if status != "paused" {
		t.Fatalf("Apply while paused = %q, want paused", status)
	}

	rec = postJSON(t, handler, "/api/blocks", `{"action":"resume"}`)
	if rec.Code != 200 {
		t.Fatalf("resume = %d %s", rec.Code, rec.Body.String())
	}
	if ctx.Enforcer.Paused() {
		t.Fatal("enforcer still paused after resume")
	}
	if NewConfig(ctx.Cfg.Path).GetBool("blocking_paused", false) {
		t.Fatal("pause flag did not clear in config")
	}
}

// TestPauseSurvivesStartup pins the restart contract: a monitor starting up
// with blocking paused must not re-arm the firewall.
func TestPauseSurvivesStartup(t *testing.T) {
	ctx, store := testCtx(t)
	ctx.Country = NewCountrySource(t.TempDir())
	ctx.Country.discover = false // keep tests off the real WGrid/launcher
	ctx.Cfg.Data["blocking_paused"] = true
	enf := NewEnforcer(ctx)
	ctx.Enforcer = enf
	if !enf.Paused() {
		t.Fatal("paused flag not read from config")
	}
	bid, _ := store.AddBlock("ip", "block", "203.0.113.50", nil, nil, RuleMeta{})
	store.UpdateBlockStatus(bid, "enforced", "from last run")
	applied, err := enf.StartupReconcile()
	if err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("StartupReconcile touched %d rules, want 1", applied)
	}
	rule, _ := store.GetBlock(bid)
	if rule.Status == nil || *rule.Status != "paused" {
		t.Fatalf("rule status after paused startup = %v, want paused", rule.Status)
	}
}

// TestRetentionEndpoint keeps the auto-purge window configurable.
func TestRetentionEndpoint(t *testing.T) {
	ctx, _ := testCtx(t)
	handler := NewHandler(ctx)
	if rec := postJSON(t, handler, "/api/retention", `{"days":30}`); rec.Code != 200 {
		t.Fatalf("retention POST = %d %s", rec.Code, rec.Body.String())
	}
	if ctx.Cfg.RetentionDays() != 30 {
		t.Fatalf("retention_days = %d, want 30", ctx.Cfg.RetentionDays())
	}
	if NewConfig(ctx.Cfg.Path).RetentionDays() != 30 {
		t.Fatal("retention did not persist")
	}
	if ctx.Store.DBPath() == "" || ctx.Cfg.RetentionDays() != 30 {
		t.Fatal("store retention out of sync")
	}
	if rec := postJSON(t, handler, "/api/retention", `{"days":-1}`); rec.Code != 400 {
		t.Fatalf("negative retention = %d, want 400", rec.Code)
	}
}

// TestHeatmapEndpoint walks activity data from a recorded connection
// snapshot through the /api/heatmap aggregation.
func TestHeatmapEndpoint(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)
	snapshot := []map[string]any{
		{"app": "HeatTest", "pid": "42", "proto": "tcp",
			"local_ip": "192.168.1.2", "local_port": "51000",
			"remote_ip": "203.0.113.9", "remote_port": "443",
			"state": "ESTABLISHED"},
		{"app": "HeatTest", "pid": "42", "proto": "udp",
			"local_ip": "192.168.1.2", "local_port": "51001",
			"remote_ip": "203.0.113.10", "remote_port": "53",
			"state": ""},
		{"app": "HeatTest", "pid": "42", "proto": "tcp",
			"local_ip": "192.168.1.2", "local_port": "51002",
			"remote_ip": "192.168.1.1", "remote_port": "80",
			"state": "ESTABLISHED"}, // internal: must not count
	}
	if err := store.RecordConnectionSnapshot(Now(), snapshot); err != nil {
		t.Fatal(err)
	}
	rec := get(t, handler, "/api/heatmap?hours=24")
	if rec.Code != 200 {
		t.Fatalf("heatmap GET = %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Buckets []ActivityBucket `json:"buckets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	total := int64(0)
	for _, b := range payload.Buckets {
		if b.App != "HeatTest" {
			t.Fatalf("unexpected app %q", b.App)
		}
		if b.Hour < 0 || b.Hour > 23 {
			t.Fatalf("hour out of range: %d", b.Hour)
		}
		total += b.Count
	}
	if total != 2 {
		t.Fatalf("heatmap counted %d external connections, want 2", total)
	}
}

// TestFirstSeenEnrichment pins the "new this week" data path: the oldest
// destination_traffic recording reaches live rows and the destination views.
func TestFirstSeenEnrichment(t *testing.T) {
	ctx, store := testCtx(t)
	ts := Now() - 3600
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "FirstTest", RemoteIP: "203.0.113.77", BytesIn: 10, BytesOut: 5},
	}, ts); err != nil {
		t.Fatal(err)
	}

	conns := []map[string]any{{
		"app": "FirstTest", "pid": "7", "proto": "tcp",
		"local_ip": "192.168.1.2", "local_port": "51000",
		"remote_ip": "203.0.113.77", "remote_port": "443",
	}}
	enrichConnections(ctx, conns)
	if first, ok := conns[0]["dest_first_seen"].(float64); !ok || first <= 0 {
		t.Fatalf("dest_first_seen missing from live row: %v", conns[0]["dest_first_seen"])
	}

	ipRows, sites, apps, err := destinationSummary(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ipRows) != 1 || ipRows[0].FirstSeen == 0 {
		t.Fatalf("ip row first_seen = %+v", ipRows)
	}
	foundSite := false
	for _, s := range sites {
		if s.Host != "" && s.FirstSeen > 0 {
			foundSite = true
		}
	}
	if !foundSite {
		t.Fatal("no site group carried first_seen")
	}
	for _, a := range apps {
		for _, s := range a.Sites {
			if s.FirstSeen == 0 {
				t.Fatalf("app site row missing first_seen: %+v", s)
			}
		}
	}
}
