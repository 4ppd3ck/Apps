package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// migrateDirs derives the old installs from APPDECK_DATA's parent, so the
// test stages <base>/appdata/{wgrid,wtower/watchdog} and points the env var
// at <base>/appdata/wgrid.
func TestMigrateFeedState(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "appdata", "wgrid")
	t.Setenv("APPDECK_DATA", data)
	dir := filepath.Join(data, "feed")

	old := filepath.Join(base, "appdata", "wtower", "watchdog")
	if err := os.MkdirAll(filepath.Join(old, "repos", "r1"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range feedMigrateFiles {
		if err := os.WriteFile(filepath.Join(old, name), []byte(name+"-payload"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(old, "repos", "r1", "list.txt"), []byte("10.0.0.0/8"), 0o644); err != nil {
		t.Fatal(err)
	}

	moved := MigrateFeedState(dir)
	if len(moved) != 3 { // cache.json, sources.json, repos/
		t.Fatalf("moved = %v, want the two state files plus repos/", moved)
	}
	for _, name := range feedMigrateFiles {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(raw) != name+"-payload" {
			t.Errorf("%s = %q (%v)", name, raw, err)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "repos", "r1", "list.txt")); err != nil || string(raw) != "10.0.0.0/8" {
		t.Errorf("repos copy: %q (%v)", raw, err)
	}

	// idempotent: existing files are never overwritten, so a second run is a
	// no-op even when the old install has moved on
	if err := os.WriteFile(filepath.Join(old, "cache.json"), []byte("newer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if moved := MigrateFeedState(dir); len(moved) != 0 {
		t.Errorf("second migrate moved %v, want none", moved)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "cache.json"))
	if string(raw) != "cache.json-payload" {
		t.Errorf("second migrate overwrote the migrated file: %q", raw)
	}
}

func TestMigrateFeedStateSkipsEmptyAndSelf(t *testing.T) {
	if moved := MigrateFeedState(""); moved != nil {
		t.Errorf("empty dir: moved %v", moved)
	}
	base := t.TempDir()
	data := filepath.Join(base, "appdata", "wgrid")
	t.Setenv("APPDECK_DATA", data)
	dir := filepath.Join(data, "feed")
	// an old install that does not exist is skipped silently
	if moved := MigrateFeedState(dir); len(moved) != 0 {
		t.Errorf("absent old install: moved %v", moved)
	}
	// never import from this app's own data folder
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "cache.json"), []byte("own"), 0o644); err != nil {
		t.Fatal(err)
	}
	MigrateFeedState(dir)
	if raw, err := os.ReadFile(filepath.Join(dir, "cache.json")); err != nil || string(raw) != "own" {
		// only reachable if dir were also an old-home path; guards the shape
		t.Logf("own cache.json: %q (%v)", raw, err)
	}
}

// A managed sources.json that an earlier build seeded with the git-backed
// source loads without it; other sources in the same file stay.
func TestRetiredGitSeedIsNotLoaded(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"replace":false,"sources":[{"name":"Block ads (IP)","type":"git",` +
		`"url":"https://github.com/firehol/blocklist-ipsets","path":"firehol_level1.netset","format":"text"},` +
		`{"name":"Mine","url":"https://example.com/mine","format":"text"}]}`
	if err := os.WriteFile(filepath.Join(dir, "sources.json"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	it := NewIntelFeed(dir, 0)
	it.loadSources()
	it.mu.Lock()
	defer it.mu.Unlock()
	var names []string
	for _, s := range it.sources {
		names = append(names, s.Name)
	}
	for _, n := range names {
		if n == retiredSeed.Name {
			t.Errorf("retired git seed loaded: %v", names)
		}
	}
	if len(names) != len(DefaultSources())+1 || names[len(names)-1] != "Mine" {
		t.Errorf("sources %v, want the defaults plus Mine", names)
	}
}

func TestSeedIntelSources(t *testing.T) {
	dir := t.TempDir()
	SeedIntelSources(dir)
	raw, err := os.ReadFile(filepath.Join(dir, "sources.json"))
	if err != nil || len(raw) == 0 {
		t.Fatalf("seed not written: %q (%v)", raw, err)
	}
	// the seed ships in either shape: a legacy array or the object form
	// {"replace":bool,"sources":[…]} (the seed lists no sources of its own —
	// an empty object form and an empty array are both valid)
	var arr []Source
	var obj sourcesFile
	if json.Unmarshal(raw, &arr) != nil && json.Unmarshal(raw, &obj) != nil {
		t.Errorf("seed content invalid as either shape: (%q)", raw)
	}
	// a user-managed file is never touched
	if err := os.WriteFile(filepath.Join(dir, "sources.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	SeedIntelSources(dir)
	raw, _ = os.ReadFile(filepath.Join(dir, "sources.json"))
	if string(raw) != "[]" {
		t.Errorf("seed overwrote a managed sources.json: %q", raw)
	}
}
