package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The AnyTrans incident: an app with no bundle id had its id-keyed
// candidates collapse onto the Library roots themselves — the whole of
// Application Support proposed as one app's "leftover". These are the
// paths that must never be deletable.
func TestCriticalReasonBlocksSharedRoots(t *testing.T) {
	home := homeDir()
	blocked := []string{
		home,
		filepath.Dir(home), // /Users, or the fixture's parent
		"/",
		trashDirPath(),
	}
	if runtime.GOOS == "darwin" {
		lib := filepath.Join(home, "Library")
		blocked = append(blocked,
			lib,
			filepath.Join(lib, "Application Support"),
			filepath.Join(lib, "Caches"),
			filepath.Join(lib, "Containers"),
			filepath.Join(lib, "HTTPStorages"),
			filepath.Join(lib, "WebKit"),
			filepath.Join(lib, "Application Scripts"),
			filepath.Join(lib, "Logs"),
			filepath.Join(lib, "Preferences"),
			// case-insensitive volumes: a different spelling is the same dir
			strings.ToUpper(filepath.Join(lib, "Application Support")),
		)
	}
	for _, p := range blocked {
		if reason := criticalReason(p); reason == "" {
			t.Errorf("criticalReason(%q) = \"\", want a refusal", p)
		}
	}
}

func TestCriticalReasonAllowsRealLeftovers(t *testing.T) {
	home := homeDir()
	lib := filepath.Join(home, "Library")
	allowed := []string{
		filepath.Join(lib, "Application Support", "SomeOrphanApp"),
		filepath.Join(lib, "Caches", "com.vendor.product"),
		filepath.Join(lib, "Preferences", "com.vendor.product.plist"),
		filepath.Join(lib, "Logs", "AnyTrans"),
		filepath.Join(home, ".config", "orphanapp"),
	}
	// Browser data folders are the deliberate exception: even when no
	// installed app claims them (mid-update, portable install), they hold
	// passwords/history/bookmarks and must never be deletable. Regression
	// guard for the BraveSoftware traces incident of 2026-10-21.
	protected := []string{
		filepath.Join(lib, "Application Support", "Google", "Chrome"),
		filepath.Join(lib, "Application Support", "BraveSoftware"),
		filepath.Join(lib, "Caches", "BraveSoftware", "Brave-Browser"),
		filepath.Join(lib, "Application Support", "Firefox"),
	}
	for _, p := range protected {
		if reason := criticalReason(p); reason == "" {
			t.Errorf("criticalReason(%q) = \"\", want a browser-data refusal", p)
		}
	}
	for _, p := range allowed {
		if reason := criticalReason(p); reason != "" {
			t.Errorf("criticalReason(%q) = %q, want \"\" (a genuine leftover)", p, reason)
		}
	}
}

// appLeftoverCandidatesMac must degrade to "propose nothing" (or name-keyed
// locations) when the bundle id is missing — never to the shared roots.
func TestAppLeftoverCandidatesWithoutBundleIDProposeNoRoots(t *testing.T) {
	app := AppInfo{Path: "/Applications/AnyTrans.app", Name: "AnyTrans"} // no ID
	for _, c := range appLeftoverCandidatesMac(app) {
		if reason := criticalReason(c.path); reason != "" {
			t.Errorf("candidate %q (%s) is protected: %s", c.path, c.kind, reason)
		}
	}
}

func TestAppLeftoverCandidatesWithBundleIDProposeIDKeyedPaths(t *testing.T) {
	home := homeDir()
	app := AppInfo{Path: "/Applications/Foo.app", Name: "Foo", ID: "com.foo.app"}
	paths := map[string]bool{}
	for _, c := range appLeftoverCandidatesMac(app) {
		paths[c.path] = true
	}
	for _, want := range []string{
		filepath.Join(home, "Library", "Application Support", "com.foo.app"),
		filepath.Join(home, "Library", "Caches", "com.foo.app"),
		filepath.Join(home, "Library", "Preferences", "com.foo.app.plist"),
	} {
		if !paths[want] {
			t.Errorf("expected candidate %q, got %v", want, paths)
		}
	}
}

func TestLeftoversFromDropsProtectedPaths(t *testing.T) {
	home := homeDir()
	out := leftoversFrom([]leftoverCand{
		{filepath.Join(home, "Library"), "data"},
		{filepath.Join(home, "Library", "Application Support"), "data"},
		{home, "data"},
	})
	if len(out) != 0 {
		t.Fatalf("protected candidates must be dropped, got %v", out)
	}
	dir := t.TempDir() // a real, unprotected path still passes
	if out := leftoversFrom([]leftoverCand{{dir, "data"}}); len(out) != 1 {
		t.Fatalf("expected the real candidate to survive, got %v", out)
	}
}

// System-owned children of the scanned roots must not be proposed as
// orphans even though the scan walks right past them.
func TestAddDirOrphansSkipsSystemChildren(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := filepath.Join(home, "Library", "Application Support")
	for _, name := range []string{"Microsoft", "MobileSync", "OrphanApp"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := addDirOrphans(nil, root, "data", map[string]bool{})
	got := map[string]bool{}
	for _, tr := range out {
		got[filepath.Base(tr.Path)] = true
	}
	for _, name := range []string{"Microsoft", "MobileSync"} {
		if got[name] {
			t.Errorf("%s must never be proposed as an orphan", name)
		}
	}
	if !got["OrphanApp"] {
		t.Errorf("a genuine orphan must still be proposed, got %v", got)
	}
}

// A rule may not clean a protected root either — collect is the single
// source of truth for both the report and the clean plan.
func TestCollectSkipsProtectedRoots(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("~/Library protection rule is darwin-only")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(filepath.Join(root, "OrphanApp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "OrphanApp", "data.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := collect(&Rule{ID: "t", Paths: []string{"~/Library/Application Support"}}, map[string]string{}, home)
	if err != nil {
		t.Fatal(err)
	}
	if c.count != 0 || c.bytes != 0 || len(c.files) != 0 {
		t.Fatalf("protected root collected: %d files, %d bytes", c.count, c.bytes)
	}
	if !strings.Contains(strings.Join(c.notes, "\n"), "protected system location") {
		t.Errorf("expected a protected-location note, got %v", c.notes)
	}

	c2, err := collect(&Rule{ID: "t2", Paths: []string{"~/Library/Application Support/OrphanApp/*"}}, map[string]string{}, home)
	if err != nil {
		t.Fatal(err)
	}
	if c2.count != 1 || c2.bytes != 1 {
		t.Fatalf("a child of a protected root must still collect, got %d files/%d bytes", c2.count, c2.bytes)
	}
}

func resetGuardrailCache() {
	guardMu.Lock()
	guardLoaded = false
	guardMu.Unlock()
}

func TestGuardrailSettingDefaultsAndPersists(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	resetGuardrailCache()
	defer func() {
		guardMu.Lock()
		guardLoaded = false
		guardOn = true
		guardMu.Unlock()
	}()

	if !guardrailsEnabled() {
		t.Fatal("a fresh install must default to guardrails on")
	}
	setGuardrailsEnabled(false)
	if guardrailsEnabled() {
		t.Fatal("the toggle must take effect immediately")
	}
	resetGuardrailCache() // simulate a restart: reload from settings.json
	if guardrailsEnabled() {
		t.Fatal("guardrails-off must persist across a restart")
	}
	if err := os.WriteFile(settingsPath(), []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	resetGuardrailCache()
	if !guardrailsEnabled() {
		t.Fatal("a corrupt settings file must fall back to guardrails on")
	}
}

// Expert mode lifts the protection table but never the structural floor.
func TestExpertModeLiftsTableButNotStructuralFloor(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("~/Library protection rule is darwin-only")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	resetGuardrailCache()
	defer resetGuardrailCache()

	lib := filepath.Join(home, "Library", "Application Support")
	if criticalReason(lib) == "" {
		t.Fatal("the Library root must be blocked while guardrails are on")
	}
	setGuardrailsEnabled(false)
	if criticalReason(lib) != "" {
		t.Fatal("expert mode must lift the protection table")
	}
	for _, p := range []string{home, filepath.Dir(home), "/", "relative/path"} {
		if criticalReason(p) == "" {
			t.Errorf("structural floor must hold in expert mode: %q", p)
		}
	}
}
