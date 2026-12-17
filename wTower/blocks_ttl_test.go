package wtower

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite" // same driver NewStore registers
)

// TestResolveRuleMeta pins the temporary-rule field parsing: the three TTL
// spellings, expires_at precedence, the 30-day cap, and the metadata caps.
func TestResolveRuleMeta(t *testing.T) {
	now := Now()
	future := now + 12345
	cases := []struct {
		name    string
		body    map[string]any
		wantTTL float64 // seconds from now; -1 = exact future, -2 = error
		source  string
	}{
		{"ttl 5m", map[string]any{"ttl": "5m"}, 300, "manual"},
		{"ttl 24h", map[string]any{"ttl": "24h"}, 86400, "manual"},
		{"ttl_seconds", map[string]any{"ttl_seconds": 3600.0}, 3600, "manual"},
		{"ttl_seconds as string", map[string]any{"ttl_seconds": "90"}, 90, "manual"},
		{"expires_at wins", map[string]any{"expires_at": future, "ttl": "5m"}, -1, "manual"},
		{"expires_at in the past", map[string]any{"expires_at": 12345.0}, -2, ""},
		{"expires_at over cap", map[string]any{"expires_at": now + 31*86400}, -2, ""},
		{"whawk source", map[string]any{"ttl": "1h", "source": "whawk"}, 3600, "whawk"},
		{"no ttl fields", map[string]any{}, 0, "manual"},
		{"ttl over cap", map[string]any{"ttl": "5000h"}, -2, "manual"},
		{"ttl_seconds negative", map[string]any{"ttl_seconds": -5.0}, -2, "manual"},
		{"ttl unparseable", map[string]any{"ttl": "bogus"}, -2, "manual"},
		{"ttl zero duration", map[string]any{"ttl": "0s"}, -2, "manual"},
		{"source too long", map[string]any{"source": string(make([]byte, 33))}, -2, ""},
		{"reason too long", map[string]any{"reason": string(make([]byte, 201))}, -2, ""},
		{"alert_id too long", map[string]any{"alert_id": string(make([]byte, 65))}, -2, ""},
	}
	for _, tc := range cases {
		meta, err := resolveRuleMeta(tc.body)
		if tc.wantTTL == -2 {
			if err == nil {
				t.Errorf("%s: resolveRuleMeta(%v) = %+v, want an error",
					tc.name, tc.body, meta)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: resolveRuleMeta(%v) = %v, want nil", tc.name, tc.body, err)
			continue
		}
		if meta.Source != tc.source {
			t.Errorf("%s: source = %q, want %q", tc.name, meta.Source, tc.source)
		}
		if tc.wantTTL == -1 {
			if meta.ExpiresAt != future {
				t.Errorf("%s: expires_at = %v, want %v (exact)", tc.name, meta.ExpiresAt, future)
			}
			continue
		}
		if tc.wantTTL == 0 {
			if meta.ExpiresAt != 0 {
				t.Errorf("%s: expires_at = %v, want 0 (permanent)", tc.name, meta.ExpiresAt)
			}
			continue
		}
		got := meta.ExpiresAt - now
		if got < tc.wantTTL-2 || got > tc.wantTTL+2 {
			t.Errorf("%s: expires_at-now = %v, want ~%v", tc.name, got, tc.wantTTL)
		}
	}
}

// TestBlockAddTTLViaAPI drives blockAdd with a TTL and checks the response
// and the stored row carry the expiry and provenance. The enforcer is paused
// so Apply short-circuits before the privilege probe — the test never
// touches a real firewall (this machine may have the helper installed).
func TestBlockAddTTLViaAPI(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}
	enf := NewEnforcer(ctx)
	enf.pauseState = true // hermetic: Apply returns "paused" without probing

	w := httptest.NewRecorder()
	blockAdd(ctx, enf, map[string]any{"type": "ip", "ip": "203.0.113.9",
		"ttl": "5m", "reason": "wHawk alert #42", "alert_id": "a-42"}, w)
	if w.Code != 200 {
		t.Fatalf("blockAdd = %d %s, want 200", w.Code, w.Body.String())
	}
	var resp struct {
		OK        bool    `json:"ok"`
		ID        int64   `json:"id"`
		Status    string  `json:"status"`
		ExpiresAt float64 `json:"expires_at"`
		Source    string  `json:"source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ID == 0 {
		t.Fatalf("response %v — want ok with an id", resp)
	}
	if resp.Status != "paused" {
		t.Errorf("status = %q, want paused (paused enforcer is hermetic)", resp.Status)
	}
	if d := resp.ExpiresAt - Now(); d < 298 || d > 302 {
		t.Errorf("response expires_at-now = %v, want ~300", d)
	}
	if resp.Source != "manual" {
		t.Errorf("response source = %q, want manual", resp.Source)
	}
	rule, err := store.GetBlock(resp.ID)
	if err != nil || rule == nil {
		t.Fatalf("GetBlock: %v, %v", err, rule)
	}
	if rule.ExpiresAt != resp.ExpiresAt {
		t.Errorf("stored expires_at = %v, want %v", rule.ExpiresAt, resp.ExpiresAt)
	}
	if rule.Source != "manual" || rule.Reason == nil || *rule.Reason != "wHawk alert #42" ||
		rule.AlertID == nil || *rule.AlertID != "a-42" {
		t.Errorf("stored meta = source %q reason %v alert %v — wrong",
			rule.Source, rule.Reason, rule.AlertID)
	}

	// a bad TTL is refused up front with 400 and stores nothing
	w = httptest.NewRecorder()
	blockAdd(ctx, enf, map[string]any{"type": "ip", "ip": "203.0.113.10",
		"ttl": "bogus"}, w)
	if w.Code != 400 {
		t.Errorf("bad ttl = %d %s, want 400", w.Code, w.Body.String())
	}
	rules, err := store.ListBlocks()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListBlocks after bad ttl = %d rules (%v), want 1", len(rules), err)
	}
}

// TestWhawkForwardMeta covers the wHawk relay: ttl/reason/alert_id pass
// through and source defaults to "whawk" (an explicit source still wins).
// The enforcer is paused so no real firewall is touched.
func TestWhawkForwardMeta(t *testing.T) {
	ctx, store := testCtx(t)
	ctx.Enforcer = NewEnforcer(ctx)
	ctx.Enforcer.pauseState = true
	handler := NewHandler(ctx)

	if rec := postJSON(t, handler, "/api/wtower/block",
		`{"ip":"203.0.113.11","ttl":"1h","reason":"C2 beacon","alert_id":"al-7"}`); rec.Code != 200 {
		t.Fatalf("wtower/block POST = %d %s", rec.Code, rec.Body.String())
	}
	rules, err := store.ListBlocks()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListBlocks = %d rules (%v), want 1", len(rules), err)
	}
	r := rules[0]
	if r.Source != "whawk" {
		t.Errorf("source = %q, want whawk", r.Source)
	}
	if r.Reason == nil || *r.Reason != "C2 beacon" || r.AlertID == nil || *r.AlertID != "al-7" {
		t.Errorf("reason/alert_id = %v/%v — not stored", r.Reason, r.AlertID)
	}
	if d := r.ExpiresAt - Now(); d < 3598 || d > 3602 {
		t.Errorf("expires_at-now = %v, want ~3600", d)
	}

	// the legacy no-TTL shape keeps working and still reads back as whawk
	if rec := postJSON(t, handler, "/api/watchdog/block",
		`{"ip":"203.0.113.12"}`); rec.Code != 200 {
		t.Fatalf("watchdog/block POST = %d %s", rec.Code, rec.Body.String())
	}
	rules, _ = store.ListBlocks()
	if len(rules) != 2 {
		t.Fatalf("ListBlocks = %d rules, want 2", len(rules))
	}
	legacy := rules[0] // newest first
	if legacy.Value != "203.0.113.12" || legacy.Source != "whawk" ||
		legacy.ExpiresAt != 0 {
		t.Errorf("legacy forward row = value %q source %q expires %v — wrong",
			legacy.Value, legacy.Source, legacy.ExpiresAt)
	}
}

// TestRuleExpiryMigration opens a database whose blocks/dns_rules tables
// predate the expiry columns and checks the migration adds them, legacy rows
// read back as manual/permanent, and the migrated tables accept TTL rows.
func TestRuleExpiryMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "monitor.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `CREATE TABLE blocks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts REAL NOT NULL,
		type TEXT NOT NULL,
		action TEXT NOT NULL DEFAULT 'block',
		value TEXT NOT NULL,
		app_path TEXT,
		detail TEXT,
		status TEXT,
		status_detail TEXT
	);
	CREATE TABLE dns_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts REAL NOT NULL,
		type TEXT NOT NULL,
		action TEXT NOT NULL DEFAULT 'block',
		value TEXT NOT NULL,
		detail TEXT
	);`
	if _, err := db.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO blocks (ts, type, value, status)` +
		` VALUES (1, 'ip', '203.0.113.5', 'queued')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO dns_rules (ts, type, value)` +
		` VALUES (1, 'domain', 'ads.example.com')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("open with migration: %v", err)
	}
	defer store.Close()
	blocks, err := store.ListBlocks()
	if err != nil || len(blocks) != 1 {
		t.Fatalf("ListBlocks = %d rules (%v), want 1", len(blocks), err)
	}
	if blocks[0].Source != "manual" || blocks[0].ExpiresAt != 0 {
		t.Errorf("legacy block meta = source %q expires %v, want manual/0",
			blocks[0].Source, blocks[0].ExpiresAt)
	}
	dns, err := store.ListDNSRules()
	if err != nil || len(dns) != 1 {
		t.Fatalf("ListDNSRules = %d rules (%v), want 1", len(dns), err)
	}
	if dns[0].Source != "manual" || dns[0].ExpiresAt != 0 {
		t.Errorf("legacy dns meta = source %q expires %v, want manual/0",
			dns[0].Source, dns[0].ExpiresAt)
	}
	id, err := store.AddBlock("ip", "block", "203.0.113.6", nil, nil,
		RuleMeta{ExpiresAt: Now() + 60, Source: "whawk", Reason: "scan", AlertID: "x1"})
	if err != nil {
		t.Fatalf("insert into migrated blocks: %v", err)
	}
	got, err := store.GetBlock(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == 0 || got.Source != "whawk" {
		t.Errorf("migrated table meta = source %q expires %v — wrong",
			got.Source, got.ExpiresAt)
	}
	if _, err := store.AddDNSRule("domain", "block", "tracker.io", nil,
		RuleMeta{ExpiresAt: Now() + 60}); err != nil {
		t.Fatalf("insert into migrated dns_rules: %v", err)
	}
}

// TestReaperSweepBlocks covers the reaper's block pass: expired rows are
// lifted and deleted, permanent and future-dated rows stay.
func TestReaperSweepBlocks(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}
	ctx.Enforcer = NewEnforcer(ctx) // unprobed → queued, no firewall touched
	rp := NewReaper(ctx)

	expiredID, err := store.AddBlock("ip", "block", "203.0.113.20", nil, nil,
		RuleMeta{ExpiresAt: Now() - 30, Source: "whawk"})
	if err != nil {
		t.Fatal(err)
	}
	permanentID, _ := store.AddBlock("ip", "block", "203.0.113.21", nil, nil, RuleMeta{})
	futureID, _ := store.AddBlock("ip", "block", "203.0.113.22", nil, nil,
		RuleMeta{ExpiresAt: Now() + 3600})

	if lifted := rp.Sweep(); lifted != 1 {
		t.Errorf("Sweep lifted %d rules, want 1", lifted)
	}
	if got, _ := store.GetBlock(expiredID); got != nil {
		t.Error("expired rule survived the sweep")
	}
	for _, id := range []int64{permanentID, futureID} {
		if got, _ := store.GetBlock(id); got == nil {
			t.Errorf("rule #%d must survive the sweep", id)
		}
	}
	if lifted := rp.Sweep(); lifted != 0 {
		t.Errorf("second Sweep lifted %d rules, want 0", lifted)
	}
}

// TestReaperSweepDNSRules covers the DNS pass end to end: an expired rule is
// removed and stops classifying, a live one keeps blocking.
func TestReaperSweepDNSRules(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	rp := NewReaper(ctx)

	expiredID, err := d.AddRule("domain", "block", "expired.example.com",
		RuleMeta{ExpiresAt: Now() - 5})
	if err != nil {
		t.Fatalf("AddRule expired: %v", err)
	}
	if _, err := d.AddRule("domain", "block", "live.example.com",
		RuleMeta{ExpiresAt: Now() + 3600}); err != nil {
		t.Fatalf("AddRule live: %v", err)
	}
	d.Reload()
	if _, blocked := d.classify("x.expired.example.com"); !blocked {
		t.Fatal("expired rule should still classify blocked before the sweep")
	}
	if _, blocked := d.classify("x.live.example.com"); !blocked {
		t.Fatal("live rule should classify blocked")
	}

	if lifted := rp.Sweep(); lifted != 1 {
		t.Errorf("Sweep lifted %d rules, want 1", lifted)
	}
	d.Reload() // RemoveRule deletes the row; Reload (in Sweep) rebuilds the map
	if _, blocked := d.classify("x.expired.example.com"); blocked {
		t.Error("expired rule still classifies blocked after the sweep")
	}
	if _, blocked := d.classify("x.live.example.com"); !blocked {
		t.Error("live rule must keep classifying blocked after the sweep")
	}
	rules, _ := ctx.Store.ListDNSRules()
	if len(rules) != 1 || rules[0].ID == expiredID {
		t.Errorf("ListDNSRules after sweep = %d rules, want the live one only", len(rules))
	}
}

// TestReaperStartStop sanity-checks the loop lifecycle: Start ticks, Stop
// returns promptly and is safe to call twice.
func TestReaperStartStop(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}
	ctx.Enforcer = NewEnforcer(ctx)
	rp := NewReaper(ctx)
	rp.Start(50 * time.Millisecond)
	if _, err := store.AddBlock("ip", "block", "203.0.113.23", nil, nil,
		RuleMeta{ExpiresAt: Now() - 1}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := store.GetBlock(1); got == nil {
			break // the loop swept it
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, _ := store.GetBlock(1); got != nil {
		t.Error("looping reaper never lifted the expired rule")
	}
	rp.Stop()
	rp.Stop() // second call is a no-op, must not block or panic
}

// TestDNSAddRuleTTLViaAPI drives /api/dns add_rule with a TTL and checks the
// response, stored row, and 400 rejection for invalid TTLs.
func TestDNSAddRuleTTLViaAPI(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	ctx.DNSShield = d
	handler := NewHandler(ctx)

	rec := postJSON(t, handler, "/api/dns",
		`{"action":"add_rule","type":"domain","rule_action":"block","value":"temp.example.com","ttl":"15m","source":"whawk","reason":"DGA","alert_id":"dns-9"}`)
	if rec.Code != 200 {
		t.Fatalf("/api/dns add_rule = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK        bool    `json:"ok"`
		ID        int64   `json:"id"`
		ExpiresAt float64 `json:"expires_at"`
		Source    string  `json:"source"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ID == 0 || resp.Source != "whawk" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if d := resp.ExpiresAt - Now(); d < 898 || d > 902 {
		t.Errorf("expires_at-now = %v, want ~900", d)
	}
	rules, err := ctx.Store.ListDNSRules()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListDNSRules = %d (%v), want 1", len(rules), err)
	}
	if rules[0].ExpiresAt != resp.ExpiresAt || rules[0].Source != "whawk" ||
		rules[0].Reason == nil || *rules[0].Reason != "DGA" ||
		rules[0].AlertID == nil || *rules[0].AlertID != "dns-9" {
		t.Errorf("stored dns rule meta = %+v", rules[0])
	}

	bad := postJSON(t, handler, "/api/dns",
		`{"action":"add_rule","type":"domain","rule_action":"block","value":"bad.example.com","ttl":"bogus"}`)
	if bad.Code != 400 {
		t.Errorf("bad ttl = %d %s, want 400", bad.Code, bad.Body.String())
	}
}

// TestRuleExportImportTTL checks that export skips already-expired rules while
// preserving live TTLs and provenance, and import skips expired rules and
// restores live TTLs/provenance without turning them permanent.
func TestRuleExportImportTTL(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	ctx.DNSShield = d
	ctx.Enforcer = NewEnforcer(ctx)
	ctx.Enforcer.pauseState = true

	if _, err := ctx.Store.AddBlock("ip", "block", "203.0.113.30", nil, nil,
		RuleMeta{ExpiresAt: Now() - 10, Source: "whawk"}); err != nil {
		t.Fatal(err)
	}
	liveBlockExp := Now() + 1800
	if _, err := ctx.Store.AddBlock("ip", "block", "203.0.113.31", nil, nil,
		RuleMeta{ExpiresAt: liveBlockExp, Source: "whawk", Reason: "scan", AlertID: "b-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.DNSShield.AddRule("domain", "block", "stale.example.com",
		RuleMeta{ExpiresAt: Now() - 10}); err != nil {
		t.Fatal(err)
	}
	liveDNSExp := Now() + 1800
	if _, err := ctx.DNSShield.AddRule("domain", "block", "live.example.com",
		RuleMeta{ExpiresAt: liveDNSExp, Source: "whawk", Reason: "c2", AlertID: "d-1"}); err != nil {
		t.Fatal(err)
	}

	doc, err := buildRuleExport(ctx)
	if err != nil {
		t.Fatalf("buildRuleExport: %v", err)
	}
	if len(doc.Blocks) != 1 || doc.Blocks[0].Value != "203.0.113.31" {
		t.Fatalf("exported blocks = %+v, want only 203.0.113.31", doc.Blocks)
	}
	if len(doc.DNS) != 1 || doc.DNS[0].Value != "live.example.com" {
		t.Fatalf("exported dns = %+v, want only live.example.com", doc.DNS)
	}

	// Import into a fresh context and verify TTL + provenance survive.
	ctx2, d2 := newDNSRuleCtx(t)
	ctx2.DNSShield = d2
	ctx2.Enforcer = NewEnforcer(ctx2)
	ctx2.Enforcer.pauseState = true
	handler2 := NewHandler(ctx2)

	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, handler2, "/api/rules/import", string(payload))
	if rec.Code != 200 {
		t.Fatalf("/api/rules/import = %d %s, want 200", rec.Code, rec.Body.String())
	}
	blocks, _ := ctx2.Store.ListBlocks()
	if len(blocks) != 1 || blocks[0].ExpiresAt != liveBlockExp || blocks[0].Source != "whawk" ||
		blocks[0].Reason == nil || *blocks[0].Reason != "scan" ||
		blocks[0].AlertID == nil || *blocks[0].AlertID != "b-1" {
		t.Errorf("imported blocks = %+v", blocks)
	}
	dns, _ := ctx2.Store.ListDNSRules()
	if len(dns) != 1 || dns[0].ExpiresAt != liveDNSExp || dns[0].Source != "whawk" ||
		dns[0].Reason == nil || *dns[0].Reason != "c2" ||
		dns[0].AlertID == nil || *dns[0].AlertID != "d-1" {
		t.Errorf("imported dns = %+v", dns)
	}
}
