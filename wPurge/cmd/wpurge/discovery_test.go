package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Discovery finds project artifacts (node_modules, a cargo target/, a
// venv) wherever they live under the start directories, skips decoys
// without their marker, never descends into a matched artifact — and each
// match moves to the Trash as one restorable unit, journalled with its own
// size and file count.
func TestDiscoveryScanAndClean(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}

	write := func(rel, body string) {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// three real artifacts…
	write("projects/karta/node_modules/dep/index.js", "x")
	write("projects/karta/package.json", "{}")
	write("projects/karta/node_modules/inner/node_modules/nested.js", "x") // never descended into
	write("projects/rust/target/debug/blob.o", "x")
	write("projects/rust/Cargo.toml", "[package]")
	write("projects/tools/venv/pyvenv.cfg", "home = /usr")
	write("projects/tools/venv/lib/pkg.py", "x")
	write("projects/tools/requirements.txt", "# nothing pinned")
	// …and two decoys the markers must reject
	write("projects/plain/target/out.txt", "x") // a target/ with no Cargo.toml beside it
	write("projects/fake/venv/nothing.py", "x") // a venv without pyvenv.cfg inside

	goos := runtime.GOOS
	rules := fmt.Sprintf(`{"version":1,"vars":[],"rules":[
		{"id":"proj-node-modules","title":"node_modules","category":"Development","os":[%q],"safety":"safe","regen":"redownload","discover":["node_modules"],"discoverFrom":["~"]},
		{"id":"proj-cargo-target","title":"cargo target","category":"Development","os":[%q],"safety":"safe","regen":"rebuild","discover":["target"],"discoverFrom":["~"],"marker":["Cargo.toml"]},
		{"id":"proj-python-venv","title":"venv","category":"Development","os":[%q],"safety":"review","discover":["venv",".venv"],"discoverFrom":["~"],"marker":["pyvenv.cfg"],"markerIn":"self"}
	]}`, goos, goos, goos)
	writeTestRules(t, root, rules)

	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	vars := resolveVars(db)
	byID := map[string]*Rule{}
	for i := range db.Rules {
		byID[db.Rules[i].ID] = &db.Rules[i]
	}

	nodeRes := scanRule(byID["proj-node-modules"], vars, home)
	if nodeRes.Status != "ok" {
		t.Fatalf("node_modules rule: %s — %s", nodeRes.Status, nodeRes.Reason)
	}
	// the whole matched tree counts (nested node_modules belong to the
	// outer artifact) — but the nested one is never a separate root
	if nodeRes.FileCount != 2 {
		t.Fatalf("expected dep/index.js + the nested file as one unit, got %d files", nodeRes.FileCount)
	}
	if nodeRes.SizeBytes != 2 {
		t.Fatalf("expected 2 bytes, got %d", nodeRes.SizeBytes)
	}

	cargoRes := scanRule(byID["proj-cargo-target"], vars, home)
	if cargoRes.Status != "ok" {
		t.Fatalf("cargo rule: %s — %s", cargoRes.Status, cargoRes.Reason)
	}
	if cargoRes.FileCount != 1 {
		t.Fatalf("expected the marked target/ only, got %d files", cargoRes.FileCount)
	}
	for _, smp := range cargoRes.Samples {
		if smp.Name == "out.txt" {
			t.Fatal("the decoy target/ (no Cargo.toml beside it) must not be proposed")
		}
	}

	venvRes := scanRule(byID["proj-python-venv"], vars, home)
	if venvRes.Status != "ok" {
		t.Fatalf("venv rule: %s — %s", venvRes.Status, venvRes.Reason)
	}
	// pkg.py + pyvenv.cfg itself — the marker file is part of the tree
	if venvRes.FileCount != 2 {
		t.Fatalf("expected the marked venv only, got %d files", venvRes.FileCount)
	}

	res, err := s.cleanRules([]string{"proj-node-modules", "proj-cargo-target", "proj-python-venv"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if failed := res["failed"].([]map[string]string); len(failed) != 0 {
		t.Fatalf("expected no failed moves, got %v", failed)
	}
	if got := res["files"]; got != 5 {
		t.Fatalf("expected 5 files (one per artifact), got %v", got)
	}
	// node_modules 1+1, target 1, venv 1+11 (pyvenv.cfg's body)
	if got := res["bytes"]; got != int64(15) {
		t.Fatalf("expected 15 bytes total, got %v", got)
	}

	// the projects themselves — and both decoys — survive
	for _, p := range []string{
		"projects/plain/target/out.txt",
		"projects/fake/venv/nothing.py",
		"projects/karta/package.json",
		"projects/rust/Cargo.toml",
		"projects/tools/requirements.txt",
	} {
		if _, err := os.Lstat(filepath.Join(home, p)); err != nil {
			t.Fatalf("%s must survive the clean: %v", p, err)
		}
	}

	// every match is one restorable Trash unit
	entries := s.readJournal()
	var items int
	for _, e := range entries {
		items += len(e.Items)
	}
	if items != 3 {
		t.Fatalf("expected 3 journal items (one per matched root), got %d", items)
	}
	for _, e := range entries {
		for _, item := range e.Items {
			if _, err := os.Lstat(item.Path); !os.IsNotExist(err) {
				t.Fatalf("matched root %s must be gone", item.Path)
			}
			if _, err := os.Stat(filepath.Join(trashFilesDir(), item.Trash)); err != nil {
				t.Fatalf("matched root must be in the Trash: %v", err)
			}
		}
	}
}

// A discovery rule that finds nothing reports unavailable (dormant), never
// a hollow "0 B · 0 files" card.
func TestDiscoveryDormantWhenNothingMatches(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	goos := runtime.GOOS
	rules := fmt.Sprintf(`{"version":1,"vars":[],"rules":[
		{"id":"proj-node-modules","title":"node_modules","category":"Development","os":[%q],"safety":"safe","discover":["node_modules"],"discoverFrom":["~"]}
	]}`, goos)
	writeTestRules(t, root, rules)

	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	res := scanRule(&db.Rules[0], resolveVars(db), home)
	if res.Status != "unavailable" {
		t.Fatalf("expected dormant (unavailable), got %s — %s", res.Status, res.Reason)
	}
}

// An unreadable start directory reports blocked, never a fake zero — and
// unreadable folders passed on the way (TCC-walled TV/Music/Photos) do not
// block a walk that found readable artifacts elsewhere.
func TestDiscoveryBlockedOnlyWhenNothingReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions are not the Windows ACL model")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	root := t.TempDir()
	s := &server{root: root}
	goos := runtime.GOOS

	mk := func(rel string) string {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	matched := mk("proj/node_modules")
	if err := os.WriteFile(filepath.Join(matched, "index.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	walled := mk("walled") // unreadable sibling: noted, never blocking
	rules := fmt.Sprintf(`{"version":1,"vars":[],"rules":[
		{"id":"proj-node-modules","title":"node_modules","category":"Development","os":[%q],"safety":"safe","discover":["node_modules"],"discoverFrom":["~"]}
	]}`, goos)
	writeTestRules(t, root, rules)

	t.Cleanup(func() { _ = os.Chmod(walled, 0o755) })
	if err := os.Chmod(walled, 0o000); err != nil {
		t.Fatal(err)
	}

	db, _, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	res := scanRule(&db.Rules[0], resolveVars(db), home)
	if res.Status != "ok" {
		t.Fatalf("a readable artifact beside an unreadable folder must scan ok, got %s — %s", res.Status, res.Reason)
	}
	if res.FileCount != 1 {
		t.Fatalf("expected the artifact's file, got %d", res.FileCount)
	}
	if !strings.Contains(res.Reason, "unreadable") {
		t.Fatalf("the unreadable folder must surface in the reason, got %q", res.Reason)
	}

	// a fully unreadable result stays blocked: nothing readable anywhere
	if err := os.Chmod(matched, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(matched, 0o755) })
	res = scanRule(&db.Rules[0], resolveVars(db), home)
	if res.Status != "blocked" {
		t.Fatalf("an unreadable matched root with nothing readable must block, got %s — %s", res.Status, res.Reason)
	}
}
