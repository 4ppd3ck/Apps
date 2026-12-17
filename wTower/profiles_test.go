package wtower

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestFirewallProfilesSwitchAndSave(t *testing.T) {
	ctx, d := newDNSRuleCtx(t)
	ctx.DNSShield = d
	ctx.Enforcer = NewEnforcer(ctx)
	ctx.Enforcer.pauseState = true
	handler := NewHandler(ctx)

	// Initial GET /api/profiles seeds home, public-wifi, lockdown with home active.
	req := httptest.NewRequest("GET", "/api/profiles", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/profiles = %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Active   string                   `json:"active"`
		Profiles []FirewallProfileSummary `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Active != "home" || len(listResp.Profiles) != 3 {
		t.Fatalf("initial profiles = active:%q len:%d, want home / 3",
			listResp.Active, len(listResp.Profiles))
	}

	// Add a rule on "home", then switch to "public-wifi".
	if _, err := ctx.Store.AddBlock("ip", "block", "203.0.113.50", nil, nil,
		RuleMeta{Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.DNSShield.AddRule("domain", "block", "home-only.example.com",
		RuleMeta{Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	act := postJSON(t, handler, "/api/profiles/activate", `{"name":"public-wifi"}`)
	if act.Code != 200 {
		t.Fatalf("activate public-wifi = %d %s", act.Code, act.Body.String())
	}
	if blocks, _ := ctx.Store.ListBlocks(); len(blocks) != 0 {
		t.Fatalf("public-wifi should start with 0 blocks, got %d", len(blocks))
	}
	if dns, _ := ctx.Store.ListDNSRules(); len(dns) != 0 {
		t.Fatalf("public-wifi should start with 0 dns rules, got %d", len(dns))
	}

	// Add a public-wifi rule, then switch back to "home".
	if _, err := ctx.Store.AddBlock("ip", "block", "198.51.100.77", nil, nil,
		RuleMeta{Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	act2 := postJSON(t, handler, "/api/profiles/activate", `{"name":"home"}`)
	if act2.Code != 200 {
		t.Fatalf("activate home = %d %s", act2.Code, act2.Body.String())
	}
	blocks, _ := ctx.Store.ListBlocks()
	if len(blocks) != 1 || blocks[0].Value != "203.0.113.50" {
		t.Fatalf("restored home blocks = %+v, want 203.0.113.50", blocks)
	}
	dns, _ := ctx.Store.ListDNSRules()
	if len(dns) != 1 || dns[0].Value != "home-only.example.com" {
		t.Fatalf("restored home dns = %+v, want home-only.example.com", dns)
	}

	// Save custom profile and verify built-in deletion is blocked while custom deletion works.
	save := postJSON(t, handler, "/api/profiles/save", `{"name":"Travel Mode","label":"Travel Mode"}`)
	if save.Code != 200 {
		t.Fatalf("save custom = %d %s", save.Code, save.Body.String())
	}
	delBuiltin := postJSON(t, handler, "/api/profiles/delete", `{"name":"lockdown"}`)
	if delBuiltin.Code != 400 {
		t.Errorf("delete builtin = %d, want 400", delBuiltin.Code)
	}
	delCustom := postJSON(t, handler, "/api/profiles/delete", `{"name":"travel-mode"}`)
	if delCustom.Code != 200 {
		t.Errorf("delete custom = %d %s, want 200", delCustom.Code, delCustom.Body.String())
	}
}
