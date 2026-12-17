package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriteJSONFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "state.json")
	if err := writeJSONFile(path, map[string]int{"a": 1}, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), `"a": 1`) {
		t.Fatalf("read back %q (%v)", raw, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v, want 0600", fi.Mode().Perm())
	}
	// concurrent writers leave a valid file and no .tmp litter
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := writeJSONFile(filepath.Join(dir, "shared.json"), map[string]int{"i": i}, 0o600); err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	raw, err = os.ReadFile(filepath.Join(dir, "shared.json"))
	if err != nil || len(raw) == 0 || raw[0] != '{' {
		t.Fatalf("shared.json torn: %q (%v)", raw, err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

// movePath is rename in the normal case, copy+delete across devices, and an
// error when the source is gone.
func TestMovePath(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "b.txt")
	if err := movePath(src, dst); err != nil {
		t.Fatalf("same-volume move: %v", err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Error("source still exists after the move")
	}
	if raw, err := os.ReadFile(dst); err != nil || string(raw) != "payload" {
		t.Fatalf("destination: %q (%v)", raw, err)
	}
	// a whole directory tree moves intact
	tree := filepath.Join(dir, "tree")
	if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "sub", "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := movePath(tree, filepath.Join(dir, "tree2")); err != nil {
		t.Fatalf("tree move: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tree2", "sub", "f")); err != nil {
		t.Errorf("moved tree incomplete: %v", err)
	}
	if err := movePath(filepath.Join(dir, "gone"), filepath.Join(dir, "x")); err == nil {
		t.Error("moving a missing source must fail")
	}
}

// The .disabled rename refuses directions that make no sense for the item's
// current state.
func TestDisabledToggle(t *testing.T) {
	if from, to, err := disabledToggle("/h/autostart/app.desktop", false); err != nil ||
		from != "/h/autostart/app.desktop" || to != "/h/autostart/app.desktop.disabled" {
		t.Errorf("deactivate = %q -> %q (%v)", from, to, err)
	}
	if from, to, err := disabledToggle("/h/autostart/app.desktop.disabled", true); err != nil ||
		from != "/h/autostart/app.desktop.disabled" || to != "/h/autostart/app.desktop" {
		t.Errorf("activate = %q -> %q (%v)", from, to, err)
	}
	if _, _, err := disabledToggle("/h/autostart/app.desktop", true); err == nil {
		t.Error("activating an active item must be refused")
	}
	if _, _, err := disabledToggle("/h/autostart/app.desktop.disabled", false); err == nil {
		t.Error("deactivating a disabled item must be refused")
	}
}

func TestFmtBytes(t *testing.T) {
	tests := []struct {
		n    int64
		want string
	}{
		{0, "0 B"}, {-5, "0 B"},
		{42, "42 B"},
		{1536, "1.5 KB"},
		{5 * 1024 * 1024, "5.0 MB"},
		{3 * 1024 * 1024 * 1024 * 1024, "3.0 TB"},
	}
	for _, tc := range tests {
		if got := fmtBytes(tc.n); got != tc.want {
			t.Errorf("fmtBytes(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

// The Origin header is attacker-chosen: a bare LAN IP must not pass it the
// way an IP-literal Host does.
func TestHostGuardRejectsLANIPOrigin(t *testing.T) {
	h := hostGuard("127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, tt := range []struct {
		origin string
		want   int
	}{
		{"http://192.168.1.50", 403},
		{"null", 403},
		{"http://evil.example:8212", 403},
		{"http://127.0.0.1:9123", 200}, // sibling app on another loopback port
		{"http://localhost:9123", 200},
	} {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8212/api/scan", nil)
		req.Header.Set("Origin", tt.origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("Origin %q: got %d, want %d", tt.origin, rec.Code, tt.want)
		}
	}
}

// A restore whose moves all fail must not be marked Restored in the journal
// — a partial restore stays restorable.
func TestHandleRestoreMarksRestoredOnlyOnSuccess(t *testing.T) {
	t.Setenv("WPURGE_HOME", t.TempDir())
	s := &server{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/restore", s.handleRestore)

	journal := []JournalEntry{{
		ID:    "e1",
		Items: []JournalItem{{Path: filepath.Join(t.TempDir(), "a.txt"), Trash: "a.txt"}},
	}}
	if err := writeJSONFile(s.journalPath(), journal, 0o600); err != nil {
		t.Fatal(err)
	}
	// the trash file behind item.Trash does not exist: every move fails
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/restore", strings.NewReader(`{"id":"e1"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: got %d: %s", rec.Code, rec.Body.String())
	}
	entries := s.readJournal()
	if entries[0].Restored {
		t.Error("a restore whose every move failed was marked Restored")
	}
	if !strings.Contains(rec.Body.String(), `"failed":1`) {
		t.Errorf("body = %s, want failed:1", rec.Body.String())
	}

	// with the trash file in place the restore succeeds and is recorded
	trash := trashFilesDir()
	if err := os.MkdirAll(trash, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trash, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/restore", strings.NewReader(`{"id":"e1"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"restored":1`) {
		t.Fatalf("second restore: %d: %s", rec.Code, rec.Body.String())
	}
	if entries = s.readJournal(); !entries[0].Restored {
		t.Error("a fully successful restore was not marked Restored")
	}
}

// resolveVars must not hang forever on a var whose exec blocks.
func TestResolveVarsExecTimeout(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not available")
	}
	db := &RulesDB{Vars: []Var{{Name: "x", Exec: "sleep 60"}}}
	start := time.Now()
	vars := resolveVars(db)
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("resolveVars blocked %s on a wedged exec var", elapsed)
	}
	if vars["x"] != "" {
		t.Errorf("vars = %v, want the blocked var skipped", vars)
	}
}
