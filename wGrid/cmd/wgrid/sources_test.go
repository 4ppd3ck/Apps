package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func testSource(name, url string) Source {
	return Source{Name: name, URL: url, Format: "text"}
}

func TestAddSourceValidatesAndTrims(t *testing.T) {
	it := NewIntelFeed(t.TempDir(), 0)
	it.sources = nil // test the added source alone, not the defaults
	cases := []struct {
		src Source
		sub string // expected error substring ("" = must succeed)
	}{
		{Source{Name: "  ", Format: "text"}, "name is required"},
		{Source{Name: "X", Format: "rss"}, "unknown format"},
		{Source{Name: "X", Format: "text", Type: "file"}, "path"},
		{Source{Name: "X", Format: "text", Type: "git", URL: "http://example.com/r.git", Path: "a"}, "https://"},
		{Source{Name: "X", Format: "text", Type: "git", URL: "https://example.com/r.git"}, "path"},
		{Source{Name: "X", Format: "text"}, "http(s) url"},
	}
	for _, tc := range cases {
		err := it.AddSource(tc.src)
		if err == nil || !strings.Contains(err.Error(), tc.sub) {
			t.Errorf("AddSource(%+v) = %v, want %q", tc.src, err, tc.sub)
		}
	}

	// a successful add trims every field before validating, persisting, storing
	if err := it.AddSource(Source{Name: "  Trimmed  ", URL: " https://example.com/ips-v4 ", Format: "text"}); err != nil {
		t.Fatalf("trimmed add: %v", err)
	}
	it.mu.Lock()
	stored := it.sources[0]
	it.mu.Unlock()
	if stored.Name != "Trimmed" || stored.URL != "https://example.com/ips-v4" {
		t.Errorf("stored = %+v, want trimmed fields", stored)
	}
	raw, err := os.ReadFile(it.sourcesPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"https://example.com/ips-v4"`) {
		t.Errorf("sources.json kept the untrimmed url: %s", raw)
	}

	// duplicate rejection (same name+url+path+kind)
	err = it.AddSource(Source{Name: "Trimmed", URL: "https://example.com/ips-v4", Format: "text"})
	if err == nil || !strings.Contains(err.Error(), "already configured") {
		t.Errorf("duplicate add = %v, want already-configured", err)
	}
}

// Concurrent adds must not lose updates: every success lands in
// sources.json, and the file is always a valid JSON object.
func TestAddSourceConcurrentPersistence(t *testing.T) {
	it := NewIntelFeed(t.TempDir(), 0)
	it.sources = nil
	const n = 16
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = it.AddSource(testSource(fmt.Sprintf("P%02d", i), fmt.Sprintf("https://example.com/%d", i)))
		}(i)
	}
	wg.Wait()
	it.mu.Lock()
	got := len(it.sources)
	it.mu.Unlock()
	if got != n {
		t.Errorf("%d sources in memory, want %d", got, n)
	}
	raw, err := os.ReadFile(it.sourcesPath())
	if err != nil {
		t.Fatal(err)
	}
	var obj sourcesFile
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("sources.json torn or invalid: %v\n%s", err, raw)
	}
	if len(obj.Sources) != n {
		t.Errorf("sources.json holds %d sources, want %d (a lost update)", len(obj.Sources), n)
	}
	for _, e := range errs {
		if e != nil {
			t.Errorf("concurrent add failed: %v", e)
		}
	}
}

func TestRemoveSourceLifecycle(t *testing.T) {
	dir := t.TempDir()
	it := NewIntelFeed(dir, 0)
	it.sources = nil
	src := testSource("Gone", "https://example.com/gone")
	if err := it.AddSource(src); err != nil {
		t.Fatal(err)
	}
	// a fetched provider that no remaining source feeds is dropped from the cache
	it.mu.Lock()
	it.cache.Providers = []Provider{{Name: "Gone", Origin: "fetch", Cidrs: []string{"9.9.9.0/24"}}}
	it.cache.Errors = map[string]string{"Gone https://example.com/gone": "x"}
	it.mu.Unlock()

	if err := it.RemoveSource(src); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := it.Lookup("9.9.9.9"); ok {
		t.Error("provider still served after its last source was removed")
	}
	it.mu.Lock()
	n := len(it.sources)
	it.mu.Unlock()
	if n != 0 {
		t.Errorf("%d sources left in memory, want 0", n)
	}
	raw, _ := os.ReadFile(it.sourcesPath())
	if strings.Contains(string(raw), "https://example.com/gone") {
		t.Errorf("sources.json still lists the removed source: %s", raw)
	}
	// removing an unknown source is an error, not a silent success
	if err := it.RemoveSource(src); err == nil {
		t.Error("second remove: want no-such-source")
	}
}

// Removing a default source is remembered, so a restart does not resurrect it.
func TestRemoveDefaultSourceStaysRemoved(t *testing.T) {
	it := NewIntelFeed(t.TempDir(), 0)
	def := DefaultSources()[0]
	if err := it.RemoveSource(def); err != nil {
		t.Fatalf("remove default: %v", err)
	}
	it.mu.Lock()
	n := len(it.sources)
	it.mu.Unlock()
	if n != len(DefaultSources())-1 {
		t.Errorf("%d sources in memory, want %d", n, len(DefaultSources())-1)
	}
	// reload from disk: the "removed" list must filter it back out
	it2 := NewIntelFeed(it.dataDir, 0)
	it2.loadSources()
	it2.mu.Lock()
	n2 := len(it2.sources)
	it2.mu.Unlock()
	if n2 != len(DefaultSources())-1 {
		t.Errorf("after reload %d sources, want %d — the default came back", n2, len(DefaultSources())-1)
	}
}

// A legacy hand-written array file is migrated once into the object form on
// the first managed change: {replace:true, sources:<full effective list>},
// which loadSources treats as "exactly these sources".
func TestPersistMigratesLegacyArrayShape(t *testing.T) {
	dir := t.TempDir()
	legacy := `[{"name":"Old","url":"https://example.com/old","format":"text"}]`
	if err := os.WriteFile(filepath.Join(dir, "sources.json"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	it := NewIntelFeed(dir, 0)
	it.loadSources() // legacy array replaces the defaults
	it.mu.Lock()
	before := len(it.sources)
	it.mu.Unlock()
	if before != 1 {
		t.Fatalf("legacy load: %d sources, want 1", before)
	}

	if err := it.AddSource(testSource("New", "https://example.com/new")); err != nil {
		t.Fatalf("add to legacy file: %v", err)
	}
	raw, _ := os.ReadFile(it.sourcesPath())
	var obj sourcesFile
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj.Sources) != 2 {
		t.Fatalf("legacy file after add: err=%v sources=%d\n%s", err, len(obj.Sources), raw)
	}
	if !obj.Replace {
		t.Errorf("migrated file lost replace=true:\n%s", raw)
	}
	// the migrated file reloads to exactly the two sources (no defaults added)
	it2 := NewIntelFeed(dir, 0)
	it2.loadSources()
	it2.mu.Lock()
	n := len(it2.sources)
	it2.mu.Unlock()
	if n != 2 {
		t.Errorf("reloaded %d sources, want exactly the 2 written (replace flag lost?)", n)
	}
}
