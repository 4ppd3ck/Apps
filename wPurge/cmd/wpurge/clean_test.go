package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRemoveTreeIfEmpty(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(deep, "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if removeTreeIfEmpty(root) {
		t.Fatal("a tree holding a file must survive")
	}
	if _, err := os.Lstat(file); err != nil {
		t.Fatalf("the anchoring file must be untouched: %v", err)
	}
	// an empty branch is still pruned even while a sibling holds data
	other := filepath.Join(root, "empty-branch")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if !removeTreeIfEmpty(other) {
		t.Fatal("an empty branch must be removed")
	}
	if _, err := os.Lstat(root); err != nil {
		t.Fatalf("root with surviving data must stay: %v", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if !removeTreeIfEmpty(root) {
		t.Fatal("a fully emptied tree must be removed")
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("root must be gone once everything under it is empty")
	}
}

// writeTestRules seeds a fixture rules file with the per-OS name the
// loader expects on the machine running the test.
func writeTestRules(t *testing.T, root, rules string) {
	t.Helper()
	rulesDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("wpurge-%s-rules.json", runtime.GOOS)
	if err := os.WriteFile(filepath.Join(rulesDir, name), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The Empty-the-Trash incident: cleaning removed every file inside
// ~/.Trash/* but left hollow directory shells (an .app with an emptied
// Contents/, .d-collision copies), which the next scan still listed at
// 0 B with nothing left to clean. A clean must take the husks with it.
func TestCleanRemovesTrashHusks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	rules := `{"version":1,"vars":[],"rules":[{"id":"trash-empty","title":"Empty the Trash",
		"category":"Trash","os":["` + runtime.GOOS + `"],"safety":"review","action":"delete",
		"paths":["~/.Trash/*"]}]}`
	writeTestRules(t, root, rules)

	// the husk shape from the report: files gone, empty directory shells left
	trash := filepath.Join(home, ".Trash")
	for _, dirs := range [][]string{
		{"Antigravity.app", "Contents", "MacOS"},     // pruned inner, shell left
		{"Antigravity.app", "Contents", "Resources"}, // holds the last file
		{"Antigravity.d1792432027547658000"},         // collision copy, empty
		{"Hexnest", "sub"},                           // empty data folder
	} {
		if err := os.MkdirAll(filepath.Join(append([]string{trash}, dirs...)...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	last := filepath.Join(trash, "Antigravity.app", "Contents", "Resources", "empty.rtf")
	if err := os.WriteFile(last, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := s.cleanRules([]string{"trash-empty"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if husks, _ := res["husks"].(int); husks != 3 {
		t.Errorf("expected 3 husks removed (app bundle, collision copy, Hexnest), got %v", res["husks"])
	}
	entries, err := os.ReadDir(trash)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		b, _ := json.Marshal(names)
		t.Fatalf("trash must be empty after the clean, still holds %s", b)
	}
	if _, err := os.Lstat(last); !os.IsNotExist(err) {
		t.Fatal("the file inside the husk must be gone")
	}
}

func TestCleanTrashesReadOnlyRootAsSingleRestorableItem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	modCache := filepath.Join(home, "go", "pkg", "mod")
	moduleDir := filepath.Join(modCache, "example.com", "module@v1.0.0")
	if err := os.MkdirAll(moduleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	moduleFile := filepath.Join(moduleDir, "go.mod")
	if err := os.WriteFile(moduleFile, []byte("module example.com/module\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				_ = os.Chmod(path, 0o755)
			} else {
				_ = os.Chmod(path, 0o644)
			}
			return nil
		})
	})
	if runtime.GOOS != "windows" {
		if err := os.Chmod(moduleDir, 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(moduleFile, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	rules := fmt.Sprintf(`{"version":1,"vars":[],"rules":[{"id":"go-mod","title":"Go module cache",
		"category":"Development","os":[%q],"safety":"safe","trashRoots":true,
		"paths":["~/go/pkg/mod"]}]}`, runtime.GOOS)
	writeTestRules(t, root, rules)

	result, err := s.cleanRules([]string{"go-mod"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := result["failed"]; got == nil || len(got.([]map[string]string)) != 0 {
		t.Fatalf("expected no failed moves, got %v", got)
	}
	if got := result["files"]; got != 1 {
		t.Fatalf("expected one cached file, got %v", got)
	}
	entries := s.readJournal()
	if len(entries) != 1 || len(entries[0].Items) != 1 || entries[0].Items[0].Path != modCache {
		t.Fatalf("expected one journal item for the module-cache root, got %+v", entries)
	}
	trashedFile := filepath.Join(trashFilesDir(), entries[0].Items[0].Trash, "example.com", "module@v1.0.0", "go.mod")
	if _, err := os.Stat(trashedFile); err != nil {
		t.Fatalf("module contents should be in the Trash: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/restore", strings.NewReader(`{"id":"`+entries[0].ID+`"}`))
	rec := httptest.NewRecorder()
	s.handleRestore(rec, req)
	if rec.Code != 200 {
		t.Fatalf("restore failed: status %d, body %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(moduleFile); err != nil {
		t.Fatalf("module cache should be restored at its original path: %v", err)
	}
}

// Husk pruning must never take a protected location, even when a rule
// matched it directly and its tree is empty.
func TestCleanNeverPrunesProtectedRoot(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("~/Library protection rule is darwin-only")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	rules := `{"version":1,"vars":[],"rules":[{"id":"lib","title":"Library","category":"System",
		"os":["darwin"],"safety":"review","action":"delete","paths":["~/Library"]}]}`
	writeTestRules(t, root, rules)
	if err := os.MkdirAll(filepath.Join(home, "Library", "Caches", "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.cleanRules([]string{"lib"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(home, "Library")); err != nil {
		t.Fatal("a protected location must survive husk pruning")
	}
}

// Emptying the Trash must delete read-only Go module cache trees (0555 dirs +
// 0444 files) without failing with permission denied.
func TestCleanDeletesReadOnlyTrashTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory 0555 permissions test")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	rules := `{"version":1,"vars":[],"rules":[{"id":"trash-empty","title":"Empty the Trash",
		"category":"Trash","os":["` + runtime.GOOS + `"],"safety":"review","action":"delete",
		"paths":["~/.Trash/*"]}]}`
	writeTestRules(t, root, rules)

	modDir := filepath.Join(home, ".Trash", "mod", "example.com", "pkg@v1.0.0")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	modFile := filepath.Join(modDir, "go.mod")
	if err := os.WriteFile(modFile, []byte("module example.com/pkg\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(home, func(p string, d os.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	for _, d := range []string{
		modDir,
		filepath.Dir(modDir),
		filepath.Dir(filepath.Dir(modDir)),
		filepath.Join(home, ".Trash", "mod"),
	} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	res, err := s.cleanRules([]string{"trash-empty"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if failed, _ := res["failed"].([]map[string]string); len(failed) != 0 {
		t.Fatalf("expected 0 failures deleting read-only trash tree, got %v", failed)
	}
	entries, err := os.ReadDir(filepath.Join(home, ".Trash"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected ~/.Trash to be empty, still contains %d entry(s)", len(entries))
	}
}

func TestOpLogsRetentionAndClear(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	logRetentionMu.Lock()
	logRetentionLoaded = false
	logRetentionMu.Unlock()

	root := t.TempDir()
	s := &server{root: root}
	logsDir := s.logsDir()
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	oldLog := filepath.Join(logsDir, "clean-20200101-000000.log")
	newLog := filepath.Join(logsDir, "clean-20261201-100000.log")
	if err := os.WriteFile(oldLog, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newLog, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(oldLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Set retention to 7 days via POST /api/settings -> prunes oldLog, keeps newLog.
	req := httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"logRetentionDays":7}`))
	rec := httptest.NewRecorder()
	s.handleSettingsSet(rec, req)
	if rec.Code != 200 {
		t.Fatalf("settings set failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatal("expected 10-day-old log to be pruned with 7-day retention")
	}
	if _, err := os.Stat(newLog); err != nil {
		t.Fatalf("expected fresh log to remain: %v", err)
	}

	// DELETE /api/logs clears all remaining logs.
	delReq := httptest.NewRequest("DELETE", "/api/logs", nil)
	delRec := httptest.NewRecorder()
	s.handleLogsClear(delRec, delReq)
	if delRec.Code != 200 {
		t.Fatalf("logs clear failed: %d %s", delRec.Code, delRec.Body.String())
	}
	if got := s.opLogCount(); got != 0 {
		t.Fatalf("expected 0 logs after clear, got %d", got)
	}
}

func TestJournalRetentionAndClear(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	journalRetentionMu.Lock()
	journalRetentionLoaded = false
	journalRetentionMu.Unlock()

	s := &server{root: t.TempDir()}
	now := time.Now().UTC()
	oldAt := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	newAt := now.Add(-1 * 24 * time.Hour).Format(time.RFC3339)
	oldID := fmt.Sprintf("e%d", now.Add(-12*24*time.Hour).UnixNano())
	newID := fmt.Sprintf("e%d", now.Add(-2*24*time.Hour).UnixNano())

	entries := []JournalEntry{
		{ID: "old-at", At: oldAt, Action: "clean"},
		{ID: oldID, Action: "clean"},               // missing At, old ID
		{ID: "legacy-no-date", Action: "clean"},    // missing both, uses ModTime
		{ID: "new-at", At: newAt, Action: "clean"}, // fresh At
		{ID: newID, Action: "clean"},               // missing At, fresh ID
	}
	if err := writeJSONFile(s.journalPath(), entries, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMod := now.Add(-15 * 24 * time.Hour)
	if err := os.Chtimes(s.journalPath(), oldMod, oldMod); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"journalRetentionDays":7}`))
	rec := httptest.NewRecorder()
	s.handleSettingsSet(rec, req)
	if rec.Code != 200 {
		t.Fatalf("settings set failed: %d %s", rec.Code, rec.Body.String())
	}

	s.journalMu.Lock()
	kept := s.readJournal()
	s.journalMu.Unlock()
	if len(kept) != 2 {
		t.Fatalf("expected 2 fresh entries after 7-day prune, got %d: %+v", len(kept), kept)
	}
	if kept[0].ID != "new-at" || kept[1].ID != newID {
		t.Fatalf("unexpected kept entries: %+v", kept)
	}

	delReq := httptest.NewRequest("DELETE", "/api/journal", nil)
	delRec := httptest.NewRecorder()
	s.handleJournalClear(delRec, delReq)
	if delRec.Code != 200 {
		t.Fatalf("journal clear failed: %d %s", delRec.Code, delRec.Body.String())
	}
	if got := s.journalCount(); got != 0 {
		t.Fatalf("expected 0 journal entries after clear, got %d", got)
	}
	if _, err := os.Stat(s.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("expected journal.json to be removed after clear, got %v", err)
	}
}
