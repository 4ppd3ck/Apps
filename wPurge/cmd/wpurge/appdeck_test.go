package main

/* AppDeck bridge tests: the Uninstall tab's AppDeck sub-list is AppDeck's
 * own registry (live /api/apps query, manifest fallback when the launcher
 * is down) and uninstalling delegates to the launcher's /api/uninstall.
 */

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func appDeckFixture(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	return home
}

// fakeAppDeck stands in for the launcher: serves /api/apps and records
// /api/uninstall calls.
type fakeAppDeck struct {
	apps      []appDeckApp
	refuse    string // non-empty → uninstall answers this error
	uninstall []map[string]any
}

func (f *fakeAppDeck) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/apps":
		_ = json.NewEncoder(w).Encode(f.apps)
	case "/api/uninstall":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.uninstall = append(f.uninstall, body)
		if f.refuse != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": f.refuse})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "note": "gone"})
	default:
		http.NotFound(w, r)
	}
}

func TestAppDeckListLive(t *testing.T) {
	appDeckFixture(t)
	fake := &fakeAppDeck{apps: []appDeckApp{
		{ID: "sentinel", Name: "Sentinel", Source: "manifest", Running: true},
		{ID: "wpurge", Name: "WPurge", Source: "registry"},
	}}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	old := appDeckAPIBase
	appDeckAPIBase = srv.URL
	defer func() { appDeckAPIBase = old }()

	apps := listAppDeckApps()
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2", len(apps))
	}
	sentinel := apps[0]
	if sentinel.Path != filepath.Join(appDeckAppsDir(), "sentinel") ||
		sentinel.Kind != "appdeck" || sentinel.Scope != "appdeck" ||
		!sentinel.Running || sentinel.Source != "manifest" {
		t.Fatalf("mapped app unexpected: %+v", sentinel)
	}

	// The bridge list flows through listAppsMac's AppDeck section.
	all := listAppsMac()
	found := false
	for _, a := range all {
		if a.ID == "wpurge" && a.Kind == "appdeck" {
			found = true
		}
	}
	if !found {
		t.Fatal("listAppsMac did not include the AppDeck apps")
	}
}

func TestAppDeckUninstallDelegation(t *testing.T) {
	appDeckFixture(t)
	fake := &fakeAppDeck{}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	old := appDeckAPIBase
	appDeckAPIBase = srv.URL
	defer func() { appDeckAPIBase = old }()

	note, err := appDeckUninstall("sentinel")
	if err != nil || note != "gone" {
		t.Fatalf("note=%q err=%v", note, err)
	}
	if len(fake.uninstall) != 1 || fake.uninstall[0]["id"] != "sentinel" {
		t.Fatalf("uninstall body: %+v", fake.uninstall)
	}

	fake.refuse = "sentinel is registered in apps.json — remove its entry there first"
	if _, err := appDeckUninstall("sentinel"); err == nil ||
		!strings.Contains(err.Error(), "registered in apps.json") {
		t.Fatalf("refusal not surfaced: %v", err)
	}
}

func TestAppDeckDownFallback(t *testing.T) {
	appDeckFixture(t)

	// Unreachable launcher → manifest scan.
	old := appDeckAPIBase
	appDeckAPIBase = "http://127.0.0.1:1"
	defer func() { appDeckAPIBase = old }()

	appsDir := appDeckAppsDir()
	mk := func(id, name string, manifest string) {
		dir := filepath.Join(appsDir, id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "app.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("widgetpro", "WidgetPro", `{"id":"widgetpro","name":"WidgetPro","version":"2.0"}`)
	mk("goneapp", "Gone", `{"id":"goneapp","name":"Gone"}`)
	mk("hiddenapp", "Hidden", `{"name":"Hidden","hidden":true}`)
	// already uninstalled from this install: stays gone
	if err := os.WriteFile(filepath.Join(appDeckDataRoot(), "uninstalled.json"),
		[]byte(`["goneapp"]`), 0o644); err != nil {
		t.Fatal(err)
	}

	apps := listAppDeckApps()
	if len(apps) != 1 || apps[0].ID != "widgetpro" || apps[0].Name != "WidgetPro" || apps[0].Version != "2.0" {
		t.Fatalf("fallback list: %+v", apps)
	}

	// Recording an uninstall keeps existing ids and adds the new one.
	recordAppDeckUninstalled("widgetpro")
	raw, err := os.ReadFile(filepath.Join(appDeckDataRoot(), "uninstalled.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, id := range ids {
		has[id] = true
	}
	if !has["goneapp"] || !has["widgetpro"] {
		t.Fatalf("uninstalled.json ids: %v", ids)
	}
}

func TestAppDeckBundleIDSniff(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS .app bundle Info.plist sniffing is darwin-only")
	}
	home := appDeckFixture(t)
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
	<key>CFBundleIdentifier</key><string>com.appdeck.sentinel</string>
</dict></plist>`
	folder := filepath.Join(appDeckAppsDir(), "sentinel")
	if err := os.MkdirAll(filepath.Join(folder, "sentinel.app", "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "sentinel.app", "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := appDeckBundleID(folder); got != "com.appdeck.sentinel" {
		t.Fatalf("bundle id = %q", got)
	}

	// The leftover hunt keys off the sniffed bundle id for wrapped apps.
	app := AppInfo{Path: folder, ID: "sentinel", Scope: "appdeck", Kind: "appdeck"}
	if err := os.MkdirAll(filepath.Join(home, "Library", "Preferences"), 0o755); err != nil {
		t.Fatal(err)
	}
	pref := filepath.Join(home, "Library", "Preferences", "com.appdeck.sentinel.plist")
	if err := os.WriteFile(pref, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	left := appLeftovers(app)
	found := false
	for _, l := range left {
		if l.Path == pref {
			found = true
		}
	}
	if !found {
		t.Fatalf("bundle-id preference not hunted: %+v", left)
	}
}

func TestUninstallBundlePath(t *testing.T) {
	appDeckFixture(t)

	// A bridge entry's Path is already the AppDeck-managed folder.
	folder := filepath.Join(appDeckAppsDir(), "sentinel")
	if got := uninstallBundlePath(AppInfo{Path: folder, Scope: "appdeck", Kind: "appdeck"}); got != folder {
		t.Fatalf("appdeck uninstall path = %s", got)
	}
	sys := "/Applications/Foo.app"
	if got := uninstallBundlePath(AppInfo{Path: sys, Scope: "system"}); got != sys {
		t.Fatalf("system uninstall path = %s", got)
	}
}
