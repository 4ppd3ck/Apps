package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The threshold alert: a process over the line on two consecutive scans
// alerts at Medium; one hot sample does not; indexers and wHawk itself never
// alert; the CPU and memory kinds are separate alerts.
func TestResourceAlertFindings(t *testing.T) {
	cfg := ResourceConfig{Enabled: true, CpuPct: 80, MemMB: 1024}
	state := map[string]float64{}
	row := func(name string, pid int, cpu, mem float64) ProcRow {
		return ProcRow{Name: name, Pid: pid, CpuPct: cpu, MemMB: mem}
	}
	now := NowF()

	// first scan: hot but not yet sustained
	hot := ResourceView{Procs: []ProcRow{row("VideoRenderer", 42, 145, 300)}}
	if got := resourceAlertFindings(hot, cfg, state, now); len(got) != 0 {
		t.Fatalf("the first hot scan alerted: %+v", got)
	}
	// second scan, still hot: the alert fires
	if got := resourceAlertFindings(hot, cfg, state, now+15); len(got) != 1 {
		t.Fatalf("the sustained scan did not alert: %+v", got)
	}
	f := resourceAlertFindings(hot, cfg, state, now+30)[0]
	if f.Check != "resources" || f.Severity != SevMedium ||
		!strings.Contains(f.Title, "VideoRenderer is using 145% CPU") ||
		!strings.Contains(f.Detail, "2 consecutive scans") {
		t.Fatalf("cpu finding = %+v", f)
	}
	if findingApp(f) != "VideoRenderer" || f.Evidence["kind"] != "cpu" ||
		f.Evidence["threshold"] != 80.0 || f.Evidence["pid"] != 42 {
		t.Fatalf("cpu evidence = %+v", f.Evidence)
	}
	// stays above: the same fingerprint (Record dedupes; 30-min re-notify)
	if f2 := resourceAlertFindings(hot, cfg, state, now+45)[0]; f2.Fingerprint != f.Fingerprint {
		t.Errorf("the fingerprint churned: %s vs %s", f2.Fingerprint, f.Fingerprint)
	}
	// memory is its own kind and its own alert
	bloated := ResourceView{Procs: []ProcRow{row("chrome", 7, 10, 1536)}}
	resourceAlertFindings(bloated, cfg, state, now+60)
	got := resourceAlertFindings(bloated, cfg, state, now+75)
	if len(got) != 1 || !strings.Contains(got[0].Title, "holds 1.5 GB of memory") ||
		got[0].Evidence["kind"] != "memory" || got[0].Evidence["threshold"] != 1024.0 {
		t.Fatalf("memory finding = %+v", got)
	}
	if got[0].Fingerprint == f.Fingerprint {
		t.Error("cpu and memory share a fingerprint")
	}
	// below the line on the next scan: state clears, nothing alerts
	quiet := ResourceView{Procs: []ProcRow{row("VideoRenderer", 42, 5, 10)}}
	if got := resourceAlertFindings(quiet, cfg, state, now+90); len(got) != 0 || len(state) != 0 {
		t.Fatalf("a quiet scan left findings %+v or state %+v", got, state)
	}
	// a later spike alerts again (the state was cleared)
	resourceAlertFindings(hot, cfg, state, now+105)
	if got := resourceAlertFindings(hot, cfg, state, now+120); len(got) != 1 {
		t.Fatalf("a spike after a quiet period did not alert: %+v", got)
	}

	// the exempt and the off
	for name, view := range map[string]ResourceView{
		"indexer":   {Procs: []ProcRow{row("mds_stores", 5, 96, 0)}},
		"whawk":     {Procs: []ProcRow{row("whawk", 99, 96, 0)}},
		"whawk-bin": {Procs: []ProcRow{row("whawk-bin", 99, 96, 0)}},
		"unnamed":   {Procs: []ProcRow{row("", 3, 96, 0)}},
	} {
		st := map[string]float64{}
		resourceAlertFindings(view, cfg, st, now)
		if got := resourceAlertFindings(view, cfg, st, now+15); len(got) != 0 {
			t.Errorf("%s alerted: %+v", name, got)
		}
	}
	if got := resourceAlertFindings(hot, ResourceConfig{Enabled: false, CpuPct: 80}, map[string]float64{}, now); len(got) != 0 {
		t.Errorf("alerts fired while disabled: %+v", got)
	}
	if got := resourceAlertFindings(hot, ResourceConfig{Enabled: true}, map[string]float64{}, now); len(got) != 0 {
		t.Errorf("alerts fired with no thresholds set: %+v", got)
	}
}

// CPU percent from the delta of total CPU seconds: a full core is 100,
// pid reuse reads as 0, dead pids drop out.
func TestDeltaPct(t *testing.T) {
	prev := map[int]float64{1: 10, 2: 20, 3: 30}
	cur := map[int]float64{1: 12.5, 2: 19, 4: 40}
	got := deltaPct(cur, prev, 10)
	if got[1] != 25 { // (12.5-10)/10*100
		t.Errorf("pid 1 = %v, want 25", got[1])
	}
	if got[2] != 0 { // cpu went down: pid reuse, clamped
		t.Errorf("pid 2 = %v, want 0", got[2])
	}
	if _, ok := got[3]; ok {
		t.Errorf("a dead pid produced a row: %v", got)
	}
	if _, ok := got[4]; ok {
		// a first-sampled pid has no delta — its lifetime total spread over
		// one window would be nonsense; it reads 0 until the next scan
		t.Errorf("a pid with no history produced a row: %v", got)
	}
	if got := deltaPct(cur, prev, 0); len(got) != 0 {
		t.Errorf("no elapsed time produced rows: %v", got)
	}
}

// `ps -axo pid=,pcpu=,rss=` output parses; junk lines are skipped, rss is
// in KB.
func TestParsePSResources(t *testing.T) {
	out := "  123 45.5 204800\n456 0.0 1024\nx y z\n\n789 400.25 8192\n"
	cpu, rss, err := parsePSResources(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cpu[123] != 45.5 || cpu[789] != 400.25 || len(cpu) != 3 {
		t.Errorf("cpu = %v", cpu)
	}
	if rss[123] != 204800 || rss[456] != 1024 || len(rss) != 3 {
		t.Errorf("rss = %v", rss)
	}
	if _, _, err := parsePSResources("", errNoNotifier); err == nil {
		t.Error("a failed ps was swallowed")
	}
}

// The Windows CIM JSON parses in both shapes it arrives in, and the 100-ns
// times become CPU seconds, WorkingSetSize bytes.
func TestParseWinProcs(t *testing.T) {
	array := `[{"ProcessId":11,"ParentProcessId":4,"Name":"explorer.exe","ExecutablePath":"C:\\Windows\\explorer.exe","KernelModeTime":100000000,"UserModeTime":250000000,"WorkingSetSize":268435456}]`
	procs, err := parseWinProcs(array)
	if err != nil || len(procs) != 1 {
		t.Fatalf("array parse = %v, %d procs", err, len(procs))
	}
	p := procs[0]
	if p.CpuTime != 35 || p.RssBytes != 268435456 || p.Ppid != 4 {
		t.Errorf("proc = %+v", p)
	}
	single := `{"ProcessId":12,"ParentProcessId":1,"Name":"idle","KernelModeTime":70000000,"UserModeTime":0,"WorkingSetSize":4096}`
	if procs, err = parseWinProcs(single); err != nil || len(procs) != 1 || procs[0].CpuTime != 7 {
		t.Fatalf("single-object parse = %v, %+v", err, procs)
	}
}

// The Resources tab reads one snapshot: the view plus the thresholds in
// force, with the scan's own ordering (CPU desc) preserved. The threshold
// save validates, persists into rules.user.json without touching anything
// else, and takes effect immediately.
func TestResourcesAPI(t *testing.T) {
	dir := t.TempDir()
	store := newTestStore(t)
	e := &Engine{store: store}
	e.rules.Store(DefaultRules())
	e.resPrev, e.resState = map[int]float64{}, map[string]float64{}
	e.res = ResourceView{ScannedAt: NowF(), Platform: "darwin/arm64",
		Procs: []ProcRow{
			{Name: "hot", Pid: 9, CpuPct: 150, MemMB: 20},
			{Name: "big", Pid: 8, CpuPct: 1, MemMB: 2048},
		},
		TotalMemMB: 16384, Notes: []string{"CPU percentages start on the second scan (memory is current)."}}
	s := &Server{store: store, engine: e, dataDir: dir}
	s.rules.Store(LoadRules(dir))

	call := func(method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleRoot(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	nums := func(v any) []float64 {
		out := []float64{}
		for _, x := range v.([]any) {
			out = append(out, x.(map[string]any)["cpu_pct"].(float64))
		}
		return out
	}

	rec, out := call("GET", "/api/resources", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if got := nums(out["procs"]); !slices.Equal(got, []float64{150, 1}) {
		t.Errorf("the scan's own ordering was not preserved: %v", got)
	}
	alert, _ := out["alert"].(map[string]any)
	if alert == nil || alert["enabled"] != true || alert["cpu_pct"] != 80.0 || alert["mem_mb"] != 1024.0 {
		t.Errorf("the defaults were not reported: %v", alert)
	}
	if out["total_mem_mb"] != 16384.0 || out["platform"] != "darwin/arm64" {
		t.Errorf("view fields missing: %s", rec.Body.String())
	}

	// unrelated settings already in the file survive every save
	if err := os.WriteFile(filepath.Join(dir, "rules.user.json"),
		[]byte(`{"tick_seconds": 40}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s.rules.Store(LoadRules(dir))

	rec, out = call("POST", "/api/resources/alerts", `{"enabled": false, "cpu_pct": 95, "mem_mb": 512}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST = %d %s", rec.Code, rec.Body.String())
	}
	alert, _ = out["alert"].(map[string]any)
	if alert["enabled"] != false || alert["cpu_pct"] != 95.0 || alert["mem_mb"] != 512.0 {
		t.Errorf("the save did not come back: %v", alert)
	}
	cfg := s.rules.Load().Resources
	if cfg.Enabled || cfg.CpuPct != 95 || cfg.MemMB != 512 {
		t.Errorf("the rules in force = %+v", cfg)
	}
	if s.rules.Load().TickSeconds != 40 {
		t.Errorf("the save disturbed the scan interval: %d", s.rules.Load().TickSeconds)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "rules.user.json"))
	if !strings.Contains(string(raw), `"tick_seconds": 40`) || !strings.Contains(string(raw), `"cpu_pct": 95`) {
		t.Errorf("rules.user.json = %s", raw)
	}

	// validation
	for name, body := range map[string]string{
		"cpu over 100":  `{"cpu_pct": 150}`,
		"cpu under 1":   `{"cpu_pct": 0.5}`,
		"mem too small": `{"mem_mb": 5}`,
		"mem too big":   `{"mem_mb": 2000000}`,
	} {
		if rec, _ = call("POST", "/api/resources/alerts", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: = %d, want 400", name, rec.Code)
		}
	}
	if rec, _ = call("PUT", "/api/resources", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT /api/resources = %d, want 405", rec.Code)
	}
	// re-enabled, persisted
	rec, out = call("POST", "/api/resources/alerts", `{"enabled": true}`)
	if rec.Code != http.StatusOK || out["alert"].(map[string]any)["enabled"] != true {
		t.Errorf("re-enable = %d %s", rec.Code, rec.Body.String())
	}
	if !LoadRules(dir).Resources.Enabled {
		t.Error("re-enabling did not survive a reload")
	}
}
