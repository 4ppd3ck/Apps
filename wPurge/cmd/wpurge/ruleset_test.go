package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

/* ---------- rules loading ---------- */

// resetFoldersCache drops the process-wide custom-folder cache so a test
// sees its own WPURGE_HOME state, not whichever home loaded first (the
// developer's real ~/.wpurge settings leak in otherwise).
func resetFoldersCache() {
	foldersMu.Lock()
	defer foldersMu.Unlock()
	foldersLoaded = false
	foldersCached = nil
}

// The loader reads the per-OS pair: the main file is required, the extras
// file optional, vars merge across both.
func TestLoadRulesPerOSPair(t *testing.T) {
	root := t.TempDir()
	t.Setenv("WPURGE_HOME", t.TempDir()) // never read the real user settings
	resetFoldersCache()
	s := &server{root: root}
	if _, _, err := s.loadRules(); err == nil {
		t.Fatal("a missing per-OS main rules file must be a loud error")
	}
	writeTestRules(t, root, `{"version":1,"vars":[{"name":"home2","env":"WPURGE_HOME"}],
		"rules":[{"id":"m1","title":"Main","category":"Caches","os":["`+runtimeOS()+`"],"safety":"safe","paths":["~/.cache/go-build/*"]}]}`)
	if err := os.WriteFile(filepath.Join(root, "rules", "wpurge-"+runtimeOS()+"-extra-rules.json"),
		[]byte(`{"version":1,"vars":[{"name":"extra1","env":"WPURGE_HOME"}],
		"rules":[{"id":"x1","title":"Extra","category":"AI","os":["`+runtimeOS()+`"],"safety":"review","paths":["~/.ollama/models"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	db, signed, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 2 {
		t.Fatalf("expected main+extra rules merged, got %d", len(db.Rules))
	}
	if len(db.Vars) != 2 {
		t.Fatalf("expected vars merged from both files, got %d", len(db.Vars))
	}
	if signed {
		t.Fatal("unsigned fixtures must report signed=false")
	}
}

func runtimeOS() string { return runtime.GOOS }

/* ---------- duplicates ---------- */

func TestLoadRulesRejectsDuplicateAcrossFiles(t *testing.T) {
	root := t.TempDir()
	t.Setenv("WPURGE_HOME", t.TempDir()) // never read the real user settings
	resetFoldersCache()
	s := &server{root: root}
	writeTestRules(t, root, `{"version":1,"rules":[{"id":"m1","title":"Main","category":"Caches","safety":"safe","paths":["~/.cache/go-build/*"]}]}`)
	if err := os.WriteFile(filepath.Join(root, "rules", "wpurge-"+runtimeOS()+"-extra-rules.json"),
		[]byte(`{"version":1,"rules":[{"id":"m1","title":"Extra","category":"AI","safety":"review","paths":["~/.ollama/models"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.loadRules(); err == nil || !strings.Contains(err.Error(), "duplicate rule id") {
		t.Fatalf("duplicate id across built-in files must fail loudly, got: %v", err)
	}
}

func TestValidateRuleSetRejectsInFileDuplicate(t *testing.T) {
	db := &RulesDB{Rules: []Rule{{ID: "a"}, {ID: "a"}}}
	if err := validateRuleSet(db, "test"); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("in-file duplicate ids must be rejected, got: %v", err)
	}
}

func TestValidateTrashRootsRequiresUnfilteredTrashTarget(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
	}{
		{name: "glob", rule: Rule{ID: "r", Paths: []string{"~/cache/*"}, TrashRoots: true}},
		{name: "multiple paths", rule: Rule{ID: "r", Paths: []string{"~/cache/a", "~/cache/b"}, TrashRoots: true}},
		{name: "exclude", rule: Rule{ID: "r", Paths: []string{"~/cache"}, Exclude: []string{"~/cache/keep"}, TrashRoots: true}},
		{name: "age filter", rule: Rule{ID: "r", Paths: []string{"~/cache"}, MinAgeDays: 2, TrashRoots: true}},
		{name: "permanent action", rule: Rule{ID: "r", Paths: []string{"~/cache"}, Action: "delete", TrashRoots: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := &RulesDB{Rules: []Rule{tt.rule}}
			if err := validateRuleSet(db, "test"); err == nil {
				t.Fatal("invalid whole-root Trash rule must be rejected")
			}
		})
	}
	if err := validateRuleSet(&RulesDB{Rules: []Rule{{ID: "r", Paths: []string{"~/cache"}, TrashRoots: true}}}, "test"); err != nil {
		t.Fatalf("an exact, unfiltered Trash target should be valid: %v", err)
	}
}

/* ---------- user ruleset: override + toggle fall-back ---------- */

func TestUserRulesOverrideAndToggleFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	resetFoldersCache() // rule counts include the synthetic folder rules
	root := t.TempDir()
	s := &server{root: root}
	// built-in main rule "m1"; user file overrides "m1" and adds "u1"
	writeTestRules(t, root, `{"version":1,"rules":[{"id":"m1","title":"Main","category":"Caches","os":["`+runtimeOS()+`"],"safety":"safe","paths":["~/.cache/go-build/*"]}]}`)
	userRules := `{"version":1,"rules":[
		{"id":"m1","title":"Main (tuned)","category":"Caches","os":["` + runtimeOS() + `"],"safety":"safe","paths":["~/.cache/go-build/*"],"minAgeDays":99},
		{"id":"u1","title":"User rule","category":"AI","os":["` + runtimeOS() + `"],"safety":"review","paths":["~/.ollama/models"]},
		{"id":"u1","title":"dup","category":"AI","os":["` + runtimeOS() + `"],"safety":"review","paths":["~/.x"]}]}`
	if err := os.MkdirAll(filepath.Join(home, ".wpurge"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".wpurge", "rules-user.json"), []byte(userRules), 0o600); err != nil {
		t.Fatal(err)
	}
	// the user file itself carries a duplicate id — the import validator
	// rejects it, and the loader refuses it too
	if _, _, err := s.loadRules(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate ids inside the user file must fail loudly, got: %v", err)
	}

	// fix the user file; the override must take effect
	userRules = `{"version":1,"rules":[
		{"id":"m1","title":"Main (tuned)","category":"Caches","os":["` + runtimeOS() + `"],"safety":"safe","paths":["~/.cache/go-build/*"],"minAgeDays":99},
		{"id":"u1","title":"User rule","category":"AI","os":["` + runtimeOS() + `"],"safety":"review","paths":["~/.ollama/models"]}]}`
	if err := os.WriteFile(filepath.Join(home, ".wpurge", "rules-user.json"), []byte(userRules), 0o600); err != nil {
		t.Fatal(err)
	}
	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 2 {
		t.Fatalf("override must replace in place (no duplicate), got %d rules", len(db.Rules))
	}
	for _, r := range db.Rules {
		if r.ID == "m1" && r.Title != "Main (tuned)" {
			t.Fatal("the user override must replace the built-in")
		}
	}

	// toggling OFF both extra/user ids: the override falls back to the
	// built-in default, the pure user rule disappears
	setDisabledExtras([]string{"m1", "u1"})
	t.Cleanup(func() { setDisabledExtras(nil) })
	db, _, err = s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 1 {
		t.Fatalf("disabled override falls back to built-in, disabled user rule disappears; got %d rules", len(db.Rules))
	}
	if db.Rules[0].ID != "m1" || db.Rules[0].Title != "Main" {
		t.Fatalf("expected the default built-in restored, got %q (%s)", db.Rules[0].ID, db.Rules[0].Title)
	}
}

/* ---------- the Downloads-age setting ---------- */

func TestDownloadsAgeSettingChangesCutoff(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	writeTestRules(t, root, `{"version":1,"vars":[],"rules":[{"id":"dl","title":"Old installers",
		"category":"Downloads","os":["`+runtimeOS()+`"],"safety":"review","minAgeDays":30,"minAgeSetting":"downloads",
		"paths":["~/Downloads/*.dmg"]}]}`)

	old := filepath.Join(home, "Downloads", "old.dmg")
	recent := filepath.Join(home, "Downloads", "new.dmg")
	if err := os.MkdirAll(filepath.Join(home, "Downloads"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{old, recent} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().AddDate(0, 0, -90)
	recentTime := time.Now().AddDate(0, 0, -3)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(recent, recentTime, recentTime); err != nil {
		t.Fatal(err)
	}

	// default: 30 days — only the 90-day-old file is listed
	setDownloadsMinAge(30)
	t.Cleanup(func() { saveSettings(func(s *descaleSettings) { s.DownloadsMinAgeDays = nil }) })
	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	home2 := homeDir()
	vars := resolveVars(db)
	res := scanRule(&db.Rules[0], vars, home2)
	if res.FileCount != 1 {
		t.Fatalf("default 30-day cutoff must list only the old installer, got %d files", res.FileCount)
	}

	// a 15-day cutoff keeps the 3-day-old file hidden; dropping the setting
	// to 1 day makes it old enough to appear — the setting really drives
	// the cutoff
	setDownloadsMinAge(15)
	db, _, err = s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if res := scanRule(&db.Rules[0], resolveVars(db), home2); res.FileCount != 1 {
		t.Fatalf("15-day cutoff must still hide the 3-day-old installer, got %d files", res.FileCount)
	}
	setDownloadsMinAge(1)
	db, _, err = s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if res := scanRule(&db.Rules[0], resolveVars(db), home2); res.FileCount != 2 {
		t.Fatalf("1-day cutoff must list both installers, got %d files", res.FileCount)
	}
}

func TestDownloadsAgeValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	setDownloadsMinAge(7)
	t.Cleanup(func() { saveSettings(func(s *descaleSettings) { s.DownloadsMinAgeDays = nil }) })
	if got := downloadsMinAge(); got != 7 {
		t.Fatalf("setting should persist through the cache, got %d", got)
	}
}

/* ---------- journal checkpoint ---------- */

// saveJournal is the checkpoint primitive: repeated saves of the same
// entry must upsert (never duplicate) — that is what makes the per-rule
// journal saves during a clean safe.
func TestSaveJournalUpsertsBySession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	s := &server{root: t.TempDir()}
	entry := JournalEntry{ID: "e1", At: time.Now().UTC().Format(time.RFC3339), Action: "clean"}
	entry.Items = []JournalItem{{Path: "/a", Trash: "a"}}
	s.saveJournal(entry)
	entry.Items = append(entry.Items, JournalItem{Path: "/b", Trash: "b"})
	entry.Complete = true
	s.saveJournal(entry)
	entries := s.readJournal()
	if len(entries) != 1 {
		t.Fatalf("repeated saves must upsert one entry, got %d", len(entries))
	}
	if len(entries[0].Items) != 2 || !entries[0].Complete {
		t.Fatalf("the upsert must keep the newest state, got %+v", entries[0])
	}
}

// A clean whose second rule is refused must still have saved the first
// rule's items — the per-rule checkpoint, not a save at the very end.
func TestCleanCheckpointSurvivesRefusedRule(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	writeTestRules(t, root, `{"version":1,"vars":[],"rules":[
		{"id":"r1","title":"First","category":"Caches","os":["`+runtimeOS()+`"],"safety":"safe","paths":["`+filepath.Join(home, "stuff1")+`/*"]},
		{"id":"r2","title":"Second","category":"Caches","os":["`+runtimeOS()+`"],"safety":"safe","paths":["`+filepath.Join(home, "locked")+`/*"]}]}`)
	if err := os.MkdirAll(filepath.Join(home, "stuff1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "stuff1", "f1"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "locked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "locked", "f2"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// the second rule's target becomes unreadable → the rule is refused
	// (scan-blind clean refusal), but rule 1 must already be journalled
	if err := os.Chmod(filepath.Join(home, "locked"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, "locked"), 0o755) })

	res, err := s.cleanRules([]string{"r1", "r2"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res["failed"].([]map[string]string)) == 0 {
		t.Fatal("the second rule must be reported as a failure")
	}
	entries := s.readJournal()
	if len(entries) != 1 {
		t.Fatalf("the checkpoint must have journalled the session, got %d entries", len(entries))
	}
	if len(entries[0].Items) != 1 || entries[0].Items[0].Path != filepath.Join(home, "stuff1", "f1") {
		t.Fatalf("rule 1's item must be in the journal, got %+v", entries[0].Items)
	}
	// a clean that ran to completion (rule 2 refused, not crashed) ends complete
	if !entries[0].Complete {
		t.Fatal("a finished clean must be marked complete")
	}
}

/* ---------- XDG trash (Linux behavior, tested everywhere) ---------- */

func TestTrashDirsLinux(t *testing.T) {
	home := "/home/tester"
	trash := trashDirPathFor("linux", home)
	if trash != filepath.Join(home, ".local", "share", "Trash") {
		t.Fatalf("linux trash must be the freedesktop location, got %s", trash)
	}
	if files := trashFilesDirFor("linux", trash); files != filepath.Join(trash, "files") {
		t.Fatalf("linux trash files live under files/, got %s", files)
	}
	if info := trashInfoPathFor("linux", trash, "x"); info != filepath.Join(trash, "info", "x.trashinfo") {
		t.Fatalf("trashinfo sidecar path wrong: %s", info)
	}
	if info := trashInfoPathFor("darwin", trash, "x"); info != "" {
		t.Fatalf("non-linux must have no trashinfo sidecar, got %s", info)
	}
	if other := trashDirPathFor("darwin", home); other != filepath.Join(home, ".Trash") {
		t.Fatalf("darwin trash must stay ~/.Trash, got %s", other)
	}
	if other := trashDirPathFor("windows", home); other != filepath.Join(home, ".wpurge", "trash") {
		t.Fatalf("windows trash must stay the private folder, got %s", other)
	}
	content := trashInfoContent("/home/tester/f", time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	if !strings.Contains(content, "Path=/home/tester/f") || !strings.Contains(content, "DeletionDate=2026-01-02") {
		t.Fatalf("trashinfo content wrong: %q", content)
	}
}

/* ---------- linux autostart (XDG) ---------- */

func TestListStartupLinuxAndToggle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	auto := filepath.Join(home, ".config", "autostart")
	if err := os.MkdirAll(auto, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(auto, "myapp.desktop")
	if err := os.WriteFile(entry, []byte("[Desktop Entry]\nType=Application\nName=My App\nExec=/usr/bin/myapp --flag %u\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	items := listStartupLinux()
	var found *StartupItem
	for i := range items {
		if items[i].Path == entry {
			found = &items[i]
			break
		}
	}
	if found == nil || found.Label != "My App" || found.Program != "/usr/bin/myapp" || !found.Active {
		t.Fatalf("autostart listing missing or wrong for %s: %+v", entry, items)
	}

	s := &server{root: t.TempDir()}
	w := httptest.NewRecorder()
	s.startupToggleLinux(w, entry, false)
	if w.Code != 200 {
		t.Fatalf("deactivate failed: %s", w.Body.String())
	}
	if _, err := os.Lstat(entry + ".disabled"); err != nil {
		t.Fatalf("deactivate must rename to .desktop.disabled: %v", err)
	}
	items = listStartupLinux()
	var disabled *StartupItem
	for i := range items {
		if items[i].Path == entry+".disabled" {
			disabled = &items[i]
			break
		}
	}
	if disabled == nil || disabled.Active {
		t.Fatalf("deactivated entry must list inactive, got %+v", items)
	}

	w = httptest.NewRecorder()
	s.startupToggleLinux(w, entry+".disabled", true)
	if w.Code != 200 {
		t.Fatalf("activate failed: %s", w.Body.String())
	}
	if _, err := os.Lstat(entry); err != nil {
		t.Fatalf("activate must restore the .desktop name: %v", err)
	}
	entries := s.readJournal()
	if len(entries) != 2 || entries[1].Action != "startup" {
		t.Fatalf("toggles must be journalled, got %+v", entries)
	}
}

/* ---------- presence (dormant rules) ---------- */

// A rule whose every target folder is absent is dormant: it reports
// "not present" instead of a hollow "0 B · 0 files", and a rule with at
// least one existing target stays scannable.
func TestRuleTargetsPresent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	osName := runtime.GOOS

	absent := &Rule{ID: "ghost", Paths: []string{"~/tool-that-never-existed/models"}}
	if ruleTargetsPresent(absent, map[string]string{}, home) {
		t.Fatal("a rule with no targets on disk must be dormant")
	}
	if err := os.MkdirAll(filepath.Join(home, "existing-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "existing-dir", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	present := &Rule{ID: "real", Paths: []string{"~/existing-dir/file"}}
	if !ruleTargetsPresent(present, map[string]string{}, home) {
		t.Fatal("a rule with an existing target must be present")
	}
	// a glob is present when its literal directory exists, even with no
	// matches inside
	glob := &Rule{ID: "glob", Paths: []string{"~/existing-dir/*.json"}}
	if !ruleTargetsPresent(glob, map[string]string{}, home) {
		t.Fatal("an existing glob directory must count as present")
	}
	// any one of several paths present keeps the rule alive
	multi := &Rule{ID: "multi", Paths: []string{"~/missing-a/*", "~/missing-b/*", "~/existing-dir/*"}}
	if !ruleTargetsPresent(multi, map[string]string{}, home) {
		t.Fatal("one existing target among several must keep the rule present")
	}
	// unresolvable vars cannot count
	unresolvable := &Rule{ID: "var", Paths: []string{"{no_such_var}/x"}}
	if ruleTargetsPresent(unresolvable, map[string]string{}, home) {
		t.Fatal("an unresolvable var target must not count as present")
	}

	// end to end: a dormant rule scans as "not present", not "ok 0 files"
	root := t.TempDir()
	s := &server{root: root}
	writeTestRules(t, root, `{"version":1,"vars":[],"rules":[
		{"id":"ghost","title":"Ghost","category":"AI","os":["`+osName+`"],"safety":"review","paths":["~/tool-that-never-existed/models"]}]}`)
	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	res := scanRule(&db.Rules[0], resolveVars(db), home)
	if res.Status != "unavailable" || !strings.Contains(res.Reason, "not present") {
		t.Fatalf("dormant rule must report unavailable/not present, got %s (%s)", res.Status, res.Reason)
	}
}

/* ---------- custom folders (folders to scan) ---------- */

// An added folder becomes a stable review-tier rule whose id is derived
// from the path; removing it takes the rule away. Scan + clean flow
// through the same guarded engine as every other rule.
func TestCustomFoldersScanAndClean(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	writeTestRules(t, root, `{"version":1,"vars":[],"rules":[]}`)

	folder := filepath.Join(home, "project", "builds")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "old.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	setCustomFolders([]string{folder})
	t.Cleanup(func() { setCustomFolders(nil) })

	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 1 {
		t.Fatalf("the custom folder must surface as exactly one rule, got %d", len(db.Rules))
	}
	r := db.Rules[0]
	if !strings.HasPrefix(r.ID, "custom-") || r.Safety != "review" || r.Category != "Custom" {
		t.Fatalf("custom rule shape wrong: %+v", r)
	}
	// stability: a reload (clean re-loads rules) must resolve the same id
	db2, _, err := s.loadRules()
	if err != nil || db2.Rules[0].ID != r.ID {
		t.Fatalf("custom rule id must be stable across loads: %s vs %s (%v)", r.ID, db2.Rules[0].ID, err)
	}

	res := scanRule(&r, resolveVars(db), home)
	if res.Status != "ok" || res.FileCount != 1 {
		t.Fatalf("the folder's contents must be scanned, got %s %d files", res.Status, res.FileCount)
	}

	// clean: the file moves to the Trash and the journal records it
	cleanRes, err := s.cleanRules([]string{r.ID}, true)
	if err != nil {
		t.Fatal(err)
	}
	if cleanRes["files"].(int) != 1 {
		t.Fatalf("expected 1 file cleaned, got %v", cleanRes["files"])
	}
	if _, err := os.Lstat(filepath.Join(folder, "old.bin")); !os.IsNotExist(err) {
		t.Fatal("the file must be gone from the folder")
	}
	entries := s.readJournal()
	if len(entries) != 1 || len(entries[0].Items) != 1 || !entries[0].Complete {
		t.Fatalf("the clean must be journalled restorable, got %+v", entries)
	}

	// removing the folder from the list takes the rule away (the deleted
	// folder itself never reappears as a rule)
	setCustomFolders(nil)
	db, _, err = s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 0 {
		t.Fatalf("no custom folder, no custom rule; got %d", len(db.Rules))
	}
}

// The add path validates like the engine does — with the one override:
// the standard user folders (Desktop, Documents, Downloads, …) are
// addable via an explicit pick, while home, Library roots, browser data
// and non-folders all bounce with the reason.
func TestCustomFolderValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "Library", "Caches", "Google", "Chrome"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "Downloads"), 0o755); err != nil {
		t.Fatal(err)
	}

	add := func(path string) (int, string) { return tryAddCustomFolder(path) }

	t.Cleanup(func() { setCustomFolders(nil) })
	refused := []struct{ name, path string }{
		{"relative path", "some/relative/path"},
		{"missing folder", filepath.Join(home, "nope")},
		{"home itself", home},
		{"browser data", filepath.Join(home, "Library", "Caches", "Google", "Chrome")},
	}
	if runtime.GOOS == "darwin" {
		refused = append(refused, struct{ name, path string }{"protected location", filepath.Join(home, "Library")})
	}
	for _, tc := range refused {
		code, msg := add(tc.path)
		if code != http.StatusBadRequest && code != http.StatusForbidden {
			t.Errorf("%s: unexpected code %d (%s)", tc.name, code, msg)
		}
	}

	// the explicit-pick override: a standard user folder lands even though
	// the table protects it from the implicit scanners
	if code, msg := add(filepath.Join(home, "Downloads")); code != 0 {
		t.Fatalf("Downloads must be addable via the explicit pick, got %d (%s)", code, msg)
	}
	// …but a descendant of one needs no override at all (not on the table),
	// and the stored list stays exact
	proj := filepath.Join(home, "Downloads", "project")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _ := add(proj); code != 0 {
		t.Fatalf("a folder below Downloads needs no override, got %d", code)
	}
	if got := len(customFoldersList()); got != 2 {
		t.Fatalf("expected exactly 2 stored folders, got %d", got)
	}

	// duplicates are refused regardless of the override
	if code, _ := add(filepath.Join(home, "Downloads")); code != http.StatusConflict {
		t.Fatalf("duplicate add must conflict, got %d", code)
	}

	// delete round-trip
	setCustomFolders(nil)
	if got := len(customFoldersList()); got != 0 {
		t.Fatalf("delete failed; list holds %d", got)
	}
}

/* ---------- native folder picker ---------- */

// The pick endpoint runs the OS dialog through pickFolderFunc (stubbed
// here) and feeds the picked path through the same validation as the
// manual input: valid folders land, refused ones bounce with the reason,
// a cancelled dialog is a quiet no-op, and only one dialog can be open.
func TestCustomFolderPickEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	s := &server{root: t.TempDir()}
	good := filepath.Join(home, "chosen", "folder")
	if err := os.MkdirAll(good, 0o755); err != nil {
		t.Fatal(err)
	}
	post := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleCustomFolderPick(w, httptest.NewRequest("POST", "/api/folders/pick", nil))
		return w
	}

	// cancel: a quiet ok, nothing stored
	pickFolderFunc = func() (string, error) { return "", nil }
	t.Cleanup(func() { pickFolderFunc = pickFolder })
	if w := post(); w.Code != 200 || !strings.Contains(w.Body.String(), `"cancelled":true`) {
		t.Fatalf("cancel handling wrong: %d %s", w.Code, w.Body.String())
	}
	if got := len(customFoldersList()); got != 0 {
		t.Fatalf("a cancelled pick must store nothing; list holds %d", got)
	}

	// picked a guardrailed location: refused with the reason
	pickFolderFunc = func() (string, error) { return home, nil }
	if w := post(); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "refused") {
		t.Fatalf("picking home must be refused: %d %s", w.Code, w.Body.String())
	}

	// picked a good folder: stored
	pickFolderFunc = func() (string, error) { return good, nil }
	if w := post(); w.Code != 200 {
		t.Fatalf("good pick refused: %d %s", w.Code, w.Body.String())
	}
	if got := customFoldersList(); len(got) != 1 || got[0] != good {
		t.Fatalf("the picked folder must be stored, got %v", got)
	}

	// picker error surfaces as a 500
	pickFolderFunc = func() (string, error) { return "", errors.New("no folder picker on this desktop") }
	if w := post(); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "no folder picker") {
		t.Fatalf("picker error handling wrong: %d %s", w.Code, w.Body.String())
	}
	// ...and the stored folder survives a failed pick
	if got := len(customFoldersList()); got != 1 {
		t.Fatalf("a failed pick must not touch the list; holds %d", got)
	}
}

/* ---------- the shipped rule files decode ---------- */

// Every bundled per-OS rules file must decode cleanly and carry no
// duplicate ids — this is the guard against JSON typos in the six data
// files the loader trusts.
func TestBundledRuleFilesDecode(t *testing.T) {
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, kind := range []string{"", "-extra"} {
			name := fmt.Sprintf("wpurge-%s%s-rules.json", osName, kind)
			raw, err := os.ReadFile(filepath.Join("..", "..", "rules", name))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var db RulesDB
			if err := json.Unmarshal(raw, &db); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := validateRuleSet(&db, name); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if len(db.Rules) == 0 {
				t.Fatalf("%s: no rules?", name)
			}
			// a rule that classifies its verdict must use a known kind
			for _, r := range db.Rules {
				if r.Regen != "" && r.Regen != "rebuild" && r.Regen != "redownload" {
					t.Fatalf("%s: rule %s has regen %q (want rebuild|redownload or none)", name, r.ID, r.Regen)
				}
			}
		}
	}
}

// The verdict split of the safe tier: rebuilds locally vs re-downloads,
// summed over cleanable rules only.
func TestBuildReportVerdictSplit(t *testing.T) {
	s := &server{root: t.TempDir()}
	results := []RuleResult{
		{ID: "a", Status: "ok", Safety: "safe", Regen: "rebuild", SizeBytes: 300},
		{ID: "b", Status: "ok", Safety: "safe", Regen: "redownload", SizeBytes: 200},
		{ID: "c", Status: "ok", Safety: "safe", SizeBytes: 50},                         // no verdict → umbrella only
		{ID: "d", Status: "ok", Safety: "review", Regen: "rebuild", SizeBytes: 400},    // review stays out of the verdict split
		{ID: "e", Status: "skipped", Safety: "safe", Regen: "rebuild", SizeBytes: 999}, // not cleanable → not counted
	}
	rep := s.buildReport(results, time.Now(), 0)
	if rep.SafeBytes != 550 || rep.ReviewBytes != 400 || rep.TotalBytes != 950 {
		t.Fatalf("umbrella totals wrong: safe=%d review=%d total=%d", rep.SafeBytes, rep.ReviewBytes, rep.TotalBytes)
	}
	if rep.RebuildBytes != 300 || rep.DownloadBytes != 200 {
		t.Fatalf("verdict split wrong: rebuild=%d download=%d", rep.RebuildBytes, rep.DownloadBytes)
	}
}

func TestCustomFolderScansContents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	downloads := filepath.Join(home, "Downloads")
	if err := os.MkdirAll(downloads, 0o755); err != nil {
		t.Fatal(err)
	}
	sample := filepath.Join(downloads, "installer.dmg")
	if err := os.WriteFile(sample, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	rule := customFolderRule(downloads)
	res := scanRule(&rule, nil, home)
	if res.Status != "ok" || res.SizeBytes != 7 || res.FileCount != 1 {
		t.Fatalf("expected custom folder contents to scan (7B, 1 file), got %+v", res)
	}
}
