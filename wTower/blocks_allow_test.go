package wtower

import (
	"database/sql"
	"net/http/httptest"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite" // same driver NewStore registers
)

// TestBlockActionRoundTrip covers the action column on a fresh store: each
// action inserts and reads back, and the empty action defaults to block.
func TestBlockActionRoundTrip(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, action := range []string{"block", "allow", ""} {
		id, err := store.AddBlock("ip", action, "203.0.113.1", nil, nil, RuleMeta{})
		if err != nil {
			t.Fatal(err)
		}
		got, err := store.GetBlock(id)
		if err != nil {
			t.Fatal(err)
		}
		want := action
		if want == "" {
			want = "block"
		}
		if got.Action != want {
			t.Errorf("AddBlock(action=%q) reads back %q, want %q", action, got.Action, want)
		}
	}
	rules, err := store.ListBlocks()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("ListBlocks = %d rules, want 3", len(rules))
	}
}

// TestBlockActionMigration opens a database whose blocks table predates the
// action column and checks the migration adds it, defaulting legacy rows to
// "block", and that the migrated table accepts allow rows.
func TestBlockActionMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "monitor.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `CREATE TABLE blocks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts REAL NOT NULL,
		type TEXT NOT NULL,
		value TEXT NOT NULL,
		app_path TEXT,
		detail TEXT,
		status TEXT,
		status_detail TEXT
	);`
	if _, err := db.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO blocks (ts, type, value, status)` +
		` VALUES (1, 'ip', '203.0.113.5', 'queued')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("open with migration: %v", err)
	}
	defer store.Close()
	rules, err := store.ListBlocks()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 {
		t.Fatalf("ListBlocks = %d rules, want 1", len(rules))
	}
	if rules[0].Action != "block" {
		t.Errorf("legacy row action = %q, want block", rules[0].Action)
	}
	id, err := store.AddBlock("ip", "allow", "203.0.113.6", nil, nil, RuleMeta{})
	if err != nil {
		t.Fatalf("insert into migrated table: %v", err)
	}
	got, err := store.GetBlock(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "allow" {
		t.Errorf("migrated table action = %q, want allow", got.Action)
	}
}

// TestBlockAddAllowValidation pins the API guardrails that return before
// any enforcement is attempted (so the test never touches a real firewall).
func TestBlockAddAllowValidation(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}
	enf := NewEnforcer(ctx)
	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"app allow refused", map[string]any{"rule_action": "allow", "type": "app",
			"app": "/bin/ls"}, 400},
		{"unknown rule action", map[string]any{"rule_action": "passthrough",
			"type": "ip", "ip": "203.0.113.7"}, 400},
		{"allow action shorthand accepted shape", map[string]any{"action": "allow",
			"type": "ip", "ip": "203.0.113.7"}, 200},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		blockAdd(ctx, enf, tc.body, w)
		if w.Code != tc.want {
			t.Errorf("%s: status = %d (%s), want %d",
				tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
}

// TestAllowListLabel checks the helper-side label mapping for CIDR allow
// rules (type-prefixed, sanitized, capped).
func TestAllowListLabel(t *testing.T) {
	got := allowListLabel(&Block{Type: "country", Value: "CN"})
	if got != "country-cn" {
		t.Errorf("allowListLabel(country CN) = %q, want country-cn", got)
	}
	got = allowListLabel(&Block{Type: "provider", Value: "My Provider #1"})
	if got != "provider-my-provider--1" {
		t.Errorf("allowListLabel(provider) = %q, want provider-my-provider--1", got)
	}
	long := allowListLabel(&Block{Type: "list", Value: "a-very-long-blocklist-name-that-exceeds-the-cap"})
	if len(long) > 32 {
		t.Errorf("allowListLabel long = %q (%d chars), want ≤32", long, len(long))
	}
}
