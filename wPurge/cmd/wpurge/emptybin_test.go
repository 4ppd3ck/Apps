package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The Empty-bin button must resolve to exactly one shipped permanent rule —
// the per-OS Empty-the-Trash / Recycle-Bin one — and refuse anything else.
func TestEmptyBinRuleLookup(t *testing.T) {
	permanent := func(id, title, category, origin string) Rule {
		return Rule{ID: id, Title: title, Category: category, Action: "delete", origin: origin}
	}
	ordinary := Rule{ID: "caches", Title: "Caches", Category: "System", Action: "trash", origin: originBuiltin}

	db := &RulesDB{Rules: []Rule{ordinary, permanent("trash-empty", "Empty the Trash", "Trash", originBuiltin)}}
	r, err := emptyBinRule(db)
	if err != nil || r.ID != "trash-empty" {
		t.Fatalf("expected trash-empty, got %v (err %v)", r, err)
	}

	// an imported rule that merely calls itself a Trash rule cannot stand
	// behind the button
	db = &RulesDB{Rules: []Rule{permanent("mine", "Mine", "Trash", originUser)}}
	if _, err := emptyBinRule(db); err == nil {
		t.Fatal("expected refusal without a built-in rule")
	}

	db = &RulesDB{Rules: []Rule{
		permanent("a", "A", "Trash", originBuiltin),
		permanent("b", "B", "Trash", originBuiltin),
	}}
	if _, err := emptyBinRule(db); err == nil {
		t.Fatal("expected refusal with two matching rules")
	}
}

// The plan reports what a confirm would delete, the confirm deletes it, and
// nothing is deleted before the confirm.
func TestEmptyBinPlanThenConfirm(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	s := &server{root: t.TempDir()}
	writeTestRules(t, s.root, `{"version":1,"vars":[],"rules":[
		{"id":"trash-empty","title":"Empty the Trash","category":"Trash","os":["`+runtime.GOOS+`"],
		 "safety":"review","action":"delete","paths":["~/.Trash/*"]}]}`)

	trash := filepath.Join(home, ".Trash")
	if err := os.MkdirAll(filepath.Join(trash, "old.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trash, "old.app", "x"), []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trash, "note.txt"), []byte("123"), 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := s.emptyBin(false)
	if err != nil {
		t.Fatal(err)
	}
	p := plan["plan"].(RuleResult)
	if p.ID != "trash-empty" || p.FileCount != 2 || p.SizeBytes != 8 {
		t.Fatalf("unexpected plan: %+v", p)
	}
	if entries, _ := os.ReadDir(trash); len(entries) != 2 {
		t.Fatalf("the plan must not delete anything, %d entries left", len(entries))
	}

	res, err := s.emptyBin(true)
	if err != nil {
		t.Fatal(err)
	}
	if res["files"].(int) != 2 {
		t.Fatalf("expected 2 files emptied, got %v", res["files"])
	}
	if entries, _ := os.ReadDir(trash); len(entries) != 0 {
		t.Fatalf("expected an empty Trash, %d entries left", len(entries))
	}
}

// The bin is the bar's business, not the review pile: its size is reported
// separately and never counted as reclaimable review bytes.
func TestReportKeepsBinOutOfReview(t *testing.T) {
	results := []RuleResult{
		{ID: "trash-empty", Title: "Empty the Trash", Category: "Trash", Action: "delete",
			Safety: "review", Status: "ok", SizeBytes: 500, FileCount: 3},
		{ID: "backups", Title: "Backups", Category: "System",
			Safety: "review", Status: "ok", SizeBytes: 70},
	}
	rep := (&server{}).buildReport(results, time.Now(), 0)
	if rep.ReviewBytes != 70 || rep.TotalBytes != 70 || rep.TotalFiles != 0 {
		t.Fatalf("bin counted in the totals: %+v", rep)
	}
	if rep.Bin.Noun != binNounFor(runtime.GOOS) || !rep.Bin.Readable || rep.Bin.Bytes != 500 || rep.Bin.Items != 3 {
		t.Fatalf("unexpected bin info: %+v", rep.Bin)
	}

	// a bin the scan could not list is unknown, not empty
	blocked := binInfo([]RuleResult{{Category: "Trash", Action: "delete", Status: "blocked", Reason: "no access"}}, "Trash")
	if blocked.Readable || blocked.Bytes != 0 || blocked.Reason != "no access" {
		t.Fatalf("unexpected blocked bin info: %+v", blocked)
	}
	if none := binInfo(nil, "Trash"); none.Readable || none.Bytes != 0 {
		t.Fatalf("a missing rule result must not read as an empty bin: %+v", none)
	}
}

// Without a built-in rule there is no button action: both the plan and the
// confirm refuse, and the bin is left alone.
func TestEmptyBinRefusesWithoutRule(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	s := &server{root: t.TempDir()}
	writeTestRules(t, s.root, `{"version":1,"vars":[],"rules":[
		{"id":"caches","title":"Caches","category":"System","os":["`+runtime.GOOS+`"],
		 "safety":"safe","action":"trash","paths":["~/.cache/*"]}]}`)

	for _, confirm := range []bool{false, true} {
		if _, err := s.emptyBin(confirm); err == nil {
			t.Fatalf("expected refusal (confirm=%v)", confirm)
		}
	}
}
