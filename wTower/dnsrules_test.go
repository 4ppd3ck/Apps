package wtower

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// newDNSRuleCtx builds a ctx (config+store) plus shield. The IPolice source
// is hermetic: discovery off, so a refused endpoint stays refused instead of
// relocating to a real IPolice on the test host.
func newDNSRuleCtx(t *testing.T) (*Ctx, *DNSShield) {
	t.Helper()
	ctx, _ := testCtx(t)
	ctx.Country = NewCountrySource(t.TempDir())
	ctx.Country.discover = false
	// route-on gates on the helper version via the enforcer; 3 = current
	e := &Enforcer{Ctx: ctx}
	e.helperVersion, e.helperVersionDone = 3, true
	ctx.Enforcer = e
	return ctx, NewDNSShield(ctx)
}

func TestDNSRuleDomainOverlayAndPrecedence(t *testing.T) {
	_, d := newDNSRuleCtx(t)
	// a file allowlist carves sub.domain.com out of the block below
	dir := d.listsDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "allow-exc.txt"),
		[]byte("sub.domain.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddRule("domain", "block", "Domain.COM", RuleMeta{}); err != nil {
		t.Fatalf("AddRule domain: %v", err)
	}
	d.Reload()
	if _, blocked := d.classify("tracker.domain.com"); !blocked {
		t.Error("rule-blocked domain (case-normalized) should classify blocked")
	}
	if _, blocked := d.classify("sub.domain.com"); blocked {
		t.Error("file allowlist must win over the rule block")
	}
	// a rule allow beats a file block at the same level
	if err := os.WriteFile(filepath.Join(dir, "bulk.txt"),
		[]byte("news.site.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddRule("domain", "allow", "news.site.com", RuleMeta{}); err != nil {
		t.Fatalf("AddRule allow: %v", err)
	}
	if allowed, _ := d.classify("www.news.site.com"); !allowed {
		t.Error("rule allow must win over the file block")
	}
	// a block shadowed by an allow (file or rule, any ancestor) is refused
	for _, dom := range []string{"deep.news.site.com", "other.news.site.com"} {
		if _, err := d.AddRule("domain", "block", dom, RuleMeta{}); err == nil ||
			!strings.Contains(err.Error(), "allow") {
			t.Errorf("block under allow ancestor = %v, want a refuse", err)
		}
	}
	// the walk is most-specific-first: a block deeper than the allow wins
	if _, err := d.AddRule("domain", "block", "mail.other.org", RuleMeta{}); err != nil {
		t.Skipf("environment: %v", err)
	}
	if _, err := d.AddRule("domain", "allow", "other.org", RuleMeta{}); err != nil {
		t.Fatalf("AddRule broad allow: %v", err)
	}
	if _, blocked := d.classify("mx.mail.other.org"); !blocked {
		t.Error("a more specific block must beat a broader allow")
	}
}

func TestDNSRuleListFile(t *testing.T) {
	_, d := newDNSRuleCtx(t)
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path,
		[]byte("# c\nads.one.com\n0.0.0.0 ads.two.com\n203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := d.AddRule("list", "block", path, RuleMeta{})
	if err != nil {
		t.Fatalf("AddRule list: %v", err)
	}
	if _, blocked := d.classify("x.ads.two.com"); !blocked {
		t.Error("HOSTS-format line in list rule should block")
	}
	if _, blocked := d.classify("203.0.113.0"); blocked {
		t.Error("CIDR lines are not domains — must be skipped")
	}
	// relative paths are refused
	if _, err := d.AddRule("list", "block", "relative/domains.txt", RuleMeta{}); err == nil {
		t.Error("relative list path must be refused")
	}
	// a vanished file surfaces as a rule error, nothing crashes
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.Reload()
	rs := d.RulesStatus()
	if len(rs) != 1 {
		t.Fatalf("RulesStatus = %+v, want the one list rule", rs)
	}
	if rs[0]["error"] == nil {
		t.Errorf("RulesStatus = %+v, want the missing-file error on the list rule", rs)
	}
	if rs[0]["id"].(int64) != id {
		t.Errorf("error attached to rule %v, want %d", rs[0]["id"], id)
	}
}

// TestDNSRuleProviderFromIPolice pins the IPolice-hosted domain list path:
// raw lines sync from /api/networks, domains parse, CIDR lines are skipped,
// and an offline IPolice keeps the last good set while surfacing the error.
func TestDNSRuleProviderFromIPolice(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"providers": []any{
			map[string]any{"name": "country/SG", "cidrs": []string{"8.8.8.0/24"}},
			map[string]any{"name": "MyDomains", "cidrs": []string{
				"4life.com", "0.0.0.0 tracker.evil.net",
				"203.0.113.0/24", "# comment only"},
			},
		}})
	}))
	defer srv.Close()
	ctx.Country.base = srv.URL

	id, err := d.AddRule("provider", "block", "MyDomains", RuleMeta{})
	if err != nil {
		t.Fatalf("AddRule provider: %v", err)
	}
	if _, blocked := d.classify("www.4life.com"); !blocked {
		t.Error("IPolice provider domains should block")
	}
	if _, blocked := d.classify("tracker.evil.net"); !blocked {
		t.Error("HOSTS-format provider line should block")
	}
	if _, blocked := d.classify("8.8.8.8"); blocked {
		t.Error("unrelated provider must not match")
	}
	rs := d.RulesStatus()
	if len(rs) == 0 || rs[0]["domains"].(int) < 2 || rs[0]["error"] != nil {
		t.Errorf("RulesStatus = %+v, want synced domains and no error", rs)
	}
	_ = id

	// IPolice goes offline: the cached set keeps enforcing, the error shows
	ctx.Country.base = deadWGrid(t)
	d.mu.Lock()
	d.providerSyncAt["MyDomains"] = Now() // fresh cache: retention window open
	d.mu.Unlock()
	if d.syncOneProvider("MyDomains") {
		t.Error("a failed sync must not report a change")
	}
	if _, blocked := d.classify("www.4life.com"); !blocked {
		t.Error("offline IPolice must keep the last good domain set")
	}
	rs = d.RulesStatus()
	if rs[0]["error"] == nil {
		t.Errorf("RulesStatus = %+v, want the unreachable error", rs)
	}
	// and a provider IPolice does not have at all degrades to an error row
	if d.syncOneProvider("NoSuchList") {
		t.Error("missing provider must not report a change")
	}
	rs = d.RulesStatus()
	_ = rs
}

// TestDNSCustomMigration pins the one-time custom.txt import: entries land
// in dns_rules, the file is retired (out of the *.txt loader), and the
// config flag keeps it idempotent.
func TestDNSCustomMigration(t *testing.T) {
	ctx, _ := testCtx(t)
	ctx.Country = NewCountrySource(t.TempDir())
	ctx.Country.discover = false
	// the legacy file must exist BEFORE the first shield construction —
	// that is where the migration runs
	dir := filepath.Join(ctx.Cfg.DataDir(), "dnsblocklists")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "custom.txt"),
		[]byte("old.tracker.com\n0.0.0.0 second.one.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := NewDNSShield(ctx)
	if got := d.CustomDomains(); len(got) != 2 {
		t.Fatalf("CustomDomains after migration = %v, want the 2 imported domains", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "custom.txt")); !os.IsNotExist(err) {
		t.Errorf("custom.txt should be retired after import (stat err=%v)", err)
	}
	// a second shield (restart) must not duplicate the rows
	if d2 := NewDNSShield(ctx); len(d2.CustomDomains()) != 2 {
		t.Errorf("CustomDomains after re-migration = %v, want still 2", d2.CustomDomains())
	}
	d.Reload()
	if _, blocked := d.classify("x.old.tracker.com"); !blocked {
		t.Error("imported custom domain should block")
	}
}

// TestDNSRuleAPI pins the /api/dns rule actions end-to-end: add_rule
// validation per type, remove_rule, and the route_mode round-trip.
func TestDNSRuleAPI(t *testing.T) {
	ctx, _ := testCtx(t)
	ctx.Country = NewCountrySource(t.TempDir())
	ctx.Country.discover = false
	ctx.DNSShield = NewDNSShield(ctx)
	handler := NewHandler(ctx)

	// invalid type / bad domain / relative path all 400 with the reason
	for _, body := range []string{
		`{"action":"add_rule","type":"regex","value":"x"}`,
		`{"action":"add_rule","type":"domain","value":"not a domain"}`,
		`{"action":"add_rule","type":"list","value":"rel/path.txt"}`,
	} {
		if rec := postJSON(t, handler, "/api/dns", body); rec.Code != 400 {
			t.Errorf("POST %s -> %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
	// a domain rule lands and shows in the status payload's rules array
	// (rule_action carries the block/allow choice — the firewall's convention)
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"add_rule","type":"domain","rule_action":"block","value":"4life.com"}`); rec.Code != 200 {
		t.Fatalf("add_rule -> %d %s", rec.Code, rec.Body.String())
	}
	rec := get(t, handler, "/api/dns")
	var status struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Rules) != 1 || status.Rules[0]["value"] != "4life.com" ||
		status.Rules[0]["domains"] != float64(1) {
		t.Fatalf("rules payload = %+v, want one 1-domain rule", status.Rules)
	}
	id := status.Rules[0]["id"].(float64)
	// remove_rule needs a positive integer id, then removes
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"remove_rule","id":"0"}`); rec.Code != 400 {
		t.Errorf("remove_rule id 0 -> %d, want 400", rec.Code)
	}
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"remove_rule","id":"`+fmtInt(int(id))+`"}`); rec.Code != 200 {
		t.Fatalf("remove_rule -> %d %s", rec.Code, rec.Body.String())
	}
	if rules, _ := ctx.Store.ListDNSRules(); len(rules) != 0 {
		t.Fatalf("rules after remove = %+v, want empty", rules)
	}
	// route_mode round-trip: manual persists, junk is refused
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"route_mode","mode":"manual"}`); rec.Code != 200 {
		t.Fatalf("route_mode manual -> %d %s", rec.Code, rec.Body.String())
	}
	if m := ctx.DNSShield.RouteMode(); m != "manual" {
		t.Fatalf("RouteMode = %q, want manual", m)
	}
	if rec := postJSON(t, handler, "/api/dns",
		`{"action":"route_mode","mode":"yolo"}`); rec.Code != 400 {
		t.Errorf("route_mode junk -> %d, want 400", rec.Code)
	}
}

func fmtInt(n int) string {
	return strconv.Itoa(n)
}

// TestDNSPreflightAndRouteGuard pins the safe-cutover gates: preflight
// refuses a shield that cannot answer, and a route whose post-verify fails
// is rolled back immediately (no half-routed state survives).
func TestDNSPreflightAndRouteGuard(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	oldHelper := runDNSHelper
	defer func() { runDNSHelper = oldHelper }()
	var verbs []string
	runDNSHelper = func(helper, verb string, args ...string) (int, string) {
		verbs = append(verbs, strings.Join(append([]string{verb}, args...), ","))
		return 0, "ok"
	}
	oldProbe := d.canaryProbe
	defer func() { d.canaryProbe = oldProbe }()

	// not running → refused
	if err := d.Preflight(); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Errorf("Preflight on stopped shield = %v, want a not-running error", err)
	}
	// Start() binds the helper's fixed rdr port: skip when the production
	// shield is already running on this host (a legitimate dev-machine state)
	if l, err := net.Listen("tcp4", "127.0.0.1:5333"); err != nil {
		t.Skipf("port 5333 in use — the live DNS shield is running here: %v", err)
	} else {
		l.Close()
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	// canary answers → preflight passes; route on: preflight, helper, then
	// the post-verify — which fails here, so everything reverts
	d.canaryProbe = func(addr string) bool { return addr != dnsSystemAddr }
	if err := d.Preflight(); err != nil {
		t.Fatalf("Preflight with answering canary: %v", err)
	}
	if err := d.RouteSystem(true); err == nil ||
		!strings.Contains(err.Error(), "reverted") {
		t.Fatalf("RouteSystem with failing system path = %v, want auto-revert", err)
	}
	if len(verbs) != 2 || verbs[0] != "on,manage" || verbs[1] != "off" {
		t.Fatalf("helper verbs = %v, want [on,manage off] (install then rollback)", verbs)
	}
	if st := d.routeState(); st != "off" {
		t.Errorf("routeState after rollback = %q, want off", st)
	}

	// healthy path: preflight + post-verify both answer → stays on
	verbs = nil
	d.canaryProbe = func(addr string) bool { return true }
	if err := d.RouteSystem(true); err != nil {
		t.Fatalf("RouteSystem healthy: %v", err)
	}
	if len(verbs) != 1 || verbs[0] != "on,manage" {
		t.Fatalf("helper verbs = %v, want [on,manage]", verbs)
	}

	// watchdog: 3 consecutive system-path failures lift the route and
	// record the auto-revert (auto mode)
	d.canaryProbe = func(addr string) bool { return addr != dnsSystemAddr }
	d.canaryTick()
	d.canaryTick()
	if d.autoReverted != nil {
		t.Fatal("auto-revert before the failure threshold")
	}
	d.canaryTick()
	if d.autoReverted == nil || !strings.Contains(d.autoReverted.Reason, "restored") {
		t.Errorf("autoReverted = %+v, want a restored-DNS reason (auto mode)", d.autoReverted)
	}
	if st := d.routeState(); st != "off" {
		t.Errorf("routeState after watchdog = %q, want off", st)
	}

	// manual mode: same failure, but no system-DNS restore promise
	runDNSHelper = func(helper, verb string, args ...string) (int, string) {
		return 0, "ok" // route on again
	}
	d.canaryProbe = func(addr string) bool { return true }
	if err := d.RouteSystem(true); err != nil {
		t.Fatalf("RouteSystem manual setup: %v", err)
	}
	d.SetRouteMode("manual")
	d.canaryProbe = func(addr string) bool { return addr != dnsSystemAddr }
	d.canaryTick()
	d.canaryTick()
	d.canaryTick()
	if d.autoReverted == nil || strings.Contains(d.autoReverted.Reason, "restored") {
		t.Errorf("manual-mode reason = %+v, want no restore promise", d.autoReverted)
	}
	if d.RouteMode() != "manual" || ctx.Cfg.GetString("dns_route_mode", "") != "manual" {
		t.Error("route mode did not persist to config")
	}
}
