package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestThreatFeedLookupAndElevation(t *testing.T) {
	_, goodNet, _ := net.ParseCIDR("198.51.100.0/24")
	_, badNet, _ := net.ParseCIDR("203.0.113.0/24")
	intel := &Intel{
		nets: map[string][]*net.IPNet{
			"Cloudflare": {goodNet},
			"EvilC2":     {badNet},
		},
		kinds: map[string]string{
			"Cloudflare": "provider",
			"EvilC2":     "threat",
		},
	}

	if p, ok := intel.Lookup("203.0.113.42"); ok || p != "" {
		t.Fatalf("Lookup on threat IP returned (%q, %v), want (\"\", false)", p, ok)
	}
	if p, ok := intel.LookupThreat("203.0.113.42"); !ok || p != "EvilC2" {
		t.Fatalf("LookupThreat = (%q, %v), want (EvilC2, true)", p, ok)
	}

	f := Finding{
		Check:    "new_endpoint",
		Severity: SevLow,
		Title:    "New endpoint",
		Evidence: map[string]any{"remote": "203.0.113.42"},
	}
	elevateThreatFinding(&f, intel)
	if f.Severity != SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.Evidence["threat_feed"] != "EvilC2" {
		t.Errorf("threat_feed = %v, want EvilC2", f.Evidence["threat_feed"])
	}
}

func TestAutoResponseGuardrailsAndRollback(t *testing.T) {
	var called []map[string]any
	mockTower := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["_path"] = r.URL.Path
		called = append(called, body)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": 77, "expires_at": 9999999999.0})
	}))
	defer mockTower.Close()

	_, goodNet, _ := net.ParseCIDR("198.51.100.0/24")
	intel := &Intel{
		nets:  map[string][]*net.IPNet{"Cloudflare": {goodNet}},
		kinds: map[string]string{"Cloudflare": "provider"},
	}
	store, err := NewStore(t.TempDir(), NewHub())
	if err != nil {
		t.Fatal(err)
	}
	mon := NewMonitor(mockTower.URL)
	rules := DefaultRules()
	rules.AutoResponse = AutoResponseConfig{
		Enabled:    false, // dry-run first
		DefaultTTL: "15m",
		ByCheck:    map[string]string{"conn_badport": "block_ip", "beacon": "block_dns"},
	}

	a1, _ := store.Record(Finding{
		Check: "conn_badport", Severity: SevHigh, Title: "Bad port",
		Evidence: map[string]any{"app": "evilbin", "remote": "203.0.113.9"},
		Fingerprint: "fp-1",
	}, 0, false)
	applyAutoResponse(rules, intel, mon, store, a1)
	if len(called) != 0 {
		t.Fatalf("dry-run should not call wTower, got %d calls", len(called))
	}
	if ar, _ := a1.Evidence["auto_response"].(map[string]any); ar["status"] != "dry_run" {
		t.Fatalf("dry-run status = %v, want dry_run", ar)
	}

	// Enable auto-response, test quiet_apps & wGrid guardrails.
	rules.AutoResponse.Enabled = true
	aQuiet, _ := store.Record(Finding{
		Check: "conn_badport", Severity: SevHigh, Title: "Quiet",
		Evidence: map[string]any{"app": "Google Chrome", "remote": "203.0.113.9"},
		Fingerprint: "fp-quiet",
	}, 0, false)
	applyAutoResponse(rules, intel, mon, store, aQuiet)
	if len(called) != 0 {
		t.Fatalf("quiet app should not trigger block")
	}

	aIntel, _ := store.Record(Finding{
		Check: "conn_badport", Severity: SevHigh, Title: "Known",
		Evidence: map[string]any{"app": "evilbin", "remote": "198.51.100.5"},
		Fingerprint: "fp-intel",
	}, 0, false)
	applyAutoResponse(rules, intel, mon, store, aIntel)
	if len(called) != 0 {
		t.Fatalf("wGrid known-good IP should not trigger block")
	}

	// Now a real block_ip on an untrusted public IP.
	applyAutoResponse(rules, intel, mon, store, a1)
	if len(called) != 1 || called[0]["_path"] != "/api/wtower/block" || called[0]["ttl"] != "15m" {
		t.Fatalf("unexpected wTower calls: %+v", called)
	}
	ar, _ := a1.Evidence["auto_response"].(map[string]any)
	if ar["status"] != "applied" || AnyInt(ar["rule_id"]) != 77 {
		t.Fatalf("auto_response after apply = %+v", ar)
	}

	// Rollback via /api/wtower/unblock.
	srv := &Server{
		store:   store,
		monitor: mon,
	}
	req := httptest.NewRequest(http.MethodPost, "/api/wtower/unblock",
		strings.NewReader(fmt.Sprintf(`{"alert_id":%d,"kind":"ip","rule_id":77}`, a1.ID)))
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("unblock = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if len(called) != 2 || called[1]["_path"] != "/api/blocks" || called[1]["action"] != "remove" {
		t.Fatalf("unexpected rollback call: %+v", called)
	}
	if ar["rolled_back"] != true {
		t.Errorf("expected rolled_back=true, got %+v", ar)
	}
}

func TestPosturePresetsEndpoint(t *testing.T) {
	dir := t.TempDir()
	srv := &Server{dataDir: dir}
	srv.rules.Store(DefaultRules())

	for _, want := range []string{"balanced", "strict", "monitor"} {
		req := httptest.NewRequest(http.MethodPost, "/api/posture",
			strings.NewReader(`{"posture":"`+want+`"}`))
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("POST /api/posture(%s) = %d %s", want, rec.Code, rec.Body.String())
		}
		if got := srv.rules.Load().PostureMode(); got != want {
			t.Errorf("PostureMode after %s = %q, want %q", want, got, want)
		}
	}
}
