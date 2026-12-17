package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The timeout must actually fire: a wedged helper fails the check instead of
// stalling the scan or HTTP handler forever.
func TestRunOutTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-only timeout probe")
	}
	start := time.Now()
	if _, err := RunOut(400*time.Millisecond, "sh", "-c", "exec sleep 30"); err == nil {
		t.Fatal("RunOut returned without error for a command that ignores its timeout")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("RunOut blocked %s — the timeout is not enforced", elapsed)
	}
	if _, err := RunOut(5*time.Second, "sh", "-c", "echo ok"); err != nil {
		t.Errorf("healthy command failed: %v", err)
	}
}

// Inside the double-quoted sh -c word, a backslash escapes the closing
// quote; $ and backticks start expansion — none may survive validation.
func TestSafeShellPath(t *testing.T) {
	bad := []string{
		`/Library/LaunchDaemons/x.plist\`, // trailing backslash breaks out of the quotes
		`/Library/LaunchDaemons/a;b.plist`,
		"/Library/LaunchDaemons/a`b.plist",
		"/Library/LaunchDaemons/a$b.plist",
		"/Library/LaunchDaemons/a|b.plist",
		"/Library/LaunchDaemons/a&b.plist",
		"/Library/LaunchDaemons/a\nb.plist",
	}
	for _, p := range bad {
		if _, err := safeShellPath(p); err == nil {
			t.Errorf("safeShellPath(%q) accepted", p)
		}
	}
	good := []string{
		"/Library/LaunchDaemons/com.example.svc.plist",
		"/Library/PrivilegedHelperTools/com.example.helper",
		"/home/user/.config/autostart/app.desktop",
	}
	for _, p := range good {
		if _, err := safeShellPath(p); err != nil {
			t.Errorf("safeShellPath(%q) refused: %v", p, err)
		}
	}
	// the command builders route through the same guard
	if _, err := daemonRemoveCommand(`/Library/LaunchDaemons/x.plist\`, false); err == nil {
		t.Error("daemonRemoveCommand accepted a path with a shell breakout")
	}
	if _, err := daemonRemoveLinuxCommand(`/etc/xdg/autostart/x.desktop; rm -rf /`, false); err == nil {
		t.Error("daemonRemoveLinuxCommand accepted an embedded command")
	}
}

// Explicit false in rules.user.json must stick: a plain bool overlay cannot
// tell "absent" from "false".
func TestLoadRulesNotifyBools(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, "rules.user.json"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"notify": {"desktop": false}}`)
	r := LoadRules(dir)
	if r.Notify.Desktop {
		t.Error("desktop=false in the overlay kept desktop notifications on")
	}
	if !r.Notify.Sound {
		t.Error("an absent sound setting must keep the default (true)")
	}
	write(`{"notify": {"desktop": true, "sound": false}}`)
	r = LoadRules(dir)
	if !r.Notify.Desktop || r.Notify.Sound {
		t.Errorf("desktop=%v sound=%v, want true/false", r.Notify.Desktop, r.Notify.Sound)
	}
	write(`{}`)
	r = LoadRules(dir)
	if !r.Notify.Desktop || !r.Notify.Sound {
		t.Error("an empty overlay must keep both defaults")
	}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore(t.TempDir(), NewHub())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func finding(fp string) Finding {
	return Finding{Check: "test", Severity: SevMedium, Title: "t", Fingerprint: fp}
}

// An auto-acked alert lands acked from the very first broadcast: it is
// recorded, counted, and never beeps or flashes acked:false over SSE.
func TestStoreRecordAutoAck(t *testing.T) {
	s := newTestStore(t)
	a, reNotify := s.Record(finding("fp1"), 30*time.Minute, true)
	if a == nil || !a.Acked {
		t.Fatalf("auto-acked record: acked=%v", a != nil && a.Acked)
	}
	if reNotify {
		t.Error("auto-acked alert must never re-notify")
	}
	// bumps stay acked; the acked row suppresses re-notification even when
	// the window elapses
	a2, reNotify := s.Record(finding("fp1"), 0, false)
	if !a2.Acked || reNotify {
		t.Errorf("bump: acked=%v reNotify=%v, want true/false", a2.Acked, reNotify)
	}
	if stored := s.Alerts(0, "")[0]; stored.Count != 2 {
		t.Errorf("count = %d, want 2", stored.Count)
	}
	// a non-acked alert still notifies
	a3, reNotify := s.Record(finding("fp2"), 30*time.Minute, false)
	if a3.Acked || !reNotify {
		t.Errorf("plain record: acked=%v reNotify=%v, want false/true", a3.Acked, reNotify)
	}
}

// Alerts hands out copies: Record keeps bumping the stored row while HTTP
// handlers marshal what they received — that race must not be observable.
func TestStoreAlertsReturnCopies(t *testing.T) {
	s := newTestStore(t)
	orig, _ := s.Record(finding("fp"), 0, false)
	copies := s.Alerts(0, "")
	if len(copies) != 1 {
		t.Fatalf("%d alerts, want 1", len(copies))
	}
	copies[0].Count = 999
	copies[0].Title = "mutated"
	if orig.Count != 1 || orig.Title == "mutated" {
		t.Errorf("Alerts returned live rows: count=%d title=%q", orig.Count, orig.Title)
	}
}

// The hostguard table (shared with wGauge/wGrid) — see that app's suite for
// the full Origin/Host matrix; here just the headline regression.
func TestHostGuardRejectsLANIPOrigin(t *testing.T) {
	h := hostGuard("127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("POST", "http://127.0.0.1:8899/api/scan", nil)
	req.Header.Set("Origin", "http://192.168.1.50")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("LAN IP Origin: got %d, want 403", rec.Code)
	}
}

// The listener view comes from the ports inventory: TCP "listening" rows
// only, with wildcard binds flagged — including bracketed IPv6.
func TestSocksFromPorts(t *testing.T) {
	scan := PortScan{Ports: []LocalPort{
		{Protocol: "tcp", LocalIP: "0.0.0.0", Port: 4444, Pid: 12, Process: "ncat", State: "listening"},
		{Protocol: "tcp", LocalIP: "127.0.0.1", Port: 8080, Pid: 13, Process: "dev", State: "listening"},
		{Protocol: "tcp", LocalIP: "[::]", Port: 5900, Pid: 14, Process: "vnc", State: "listening"},
		{Protocol: "udp", LocalIP: "0.0.0.0", Port: 5353, Pid: 15, Process: "mDNSResponder", State: "bound"},
		{Protocol: "tcp", LocalIP: "10.0.0.2", Port: 22, Pid: 16, Process: "sshd", State: "established"},
	}}
	socks := socksFromPorts(scan)
	if len(socks) != 3 {
		t.Fatalf("%d socks, want the 3 tcp listeners", len(socks))
	}
	byPort := map[int]Sock{}
	for _, s := range socks {
		byPort[s.Port] = s
	}
	if !byPort[4444].Foreign || byPort[4444].ProcName != "ncat" {
		t.Errorf("4444: %+v", byPort[4444])
	}
	if byPort[8080].Foreign {
		t.Error("loopback listener flagged as foreign")
	}
	if !byPort[5900].Foreign {
		t.Error("[::] listener not recognised as wildcard (brackets must strip)")
	}
	if _, ok := byPort[5353]; ok {
		t.Error("udp bound endpoint leaked into the listener view")
	}
	if _, ok := byPort[22]; ok {
		t.Error("non-listening tcp row leaked into the listener view")
	}
}

// Snapshot hands out copies of the event ring and connection table: a later
// Poll must not mutate what an earlier Snapshot returned.
func TestMonitorSnapshotReturnsCopies(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/connections":
			if calls == 1 {
				_, _ = w.Write([]byte(`{"connections":[{"app":"a","remote_ip":"203.0.113.5"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"connections":[{"app":"b","remote_ip":"203.0.113.6"}]}`))
			}
		case "/api/events":
			_, _ = w.Write([]byte(`{"events":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	m := NewMonitor(srv.URL)
	m.Poll()
	up1, _, _, events1, conns1 := m.Snapshot()
	if !up1 || len(conns1) != 1 || conns1[0].App != "a" {
		t.Fatalf("first snapshot: up=%v conns=%v", up1, conns1)
	}
	_ = events1
	m.Poll() // replaces the monitor's internal tables
	_, _, _, _, conns2 := m.Snapshot()
	if conns2[0].App != "b" {
		t.Fatalf("second poll did not refresh: %v", conns2)
	}
	if conns1[0].App != "a" {
		t.Errorf("first snapshot was mutated by the second poll: %v", conns1)
	}
}

// rules.user.json round-trips through the API without disturbing running
// scans: the swap replaces the pointer, not the struct a scan is reading.
func TestRulesSwapIsAtomicPointer(t *testing.T) {
	dir := t.TempDir()
	first := LoadRules(dir)
	s := &Server{dataDir: dir}
	s.rules.Store(first)
	if s.rules.Load() != first {
		t.Fatal("store/load round-trip broken")
	}
	second := LoadRules(dir)
	second.TickSeconds = 99
	s.rules.Store(second)
	if got := s.rules.Load().TickSeconds; got != 99 {
		t.Errorf("after swap tick_seconds=%d, want 99", got)
	}
	if first.TickSeconds == 99 {
		t.Error("the swap mutated the old snapshot instead of replacing it")
	}
}

// The snooze: mute_until silences notifications while it is in the future,
// and LoadRules picks the field up from rules.user.json.
func TestNotifyMuteWindow(t *testing.T) {
	now := 1000.0
	n := &Notify{}
	if n.MutedAt(now) {
		t.Error("no mute_until set — must not mute")
	}
	n.MuteUntil = 1500
	if !n.MutedAt(999) || !n.MutedAt(1500-0.001) {
		t.Error("inside the window — must mute")
	}
	if n.MutedAt(1500) || n.MutedAt(1501) {
		t.Error("window elapsed — must not mute")
	}

	dir := t.TempDir()
	if err := SaveJSON(filepath.Join(dir, "rules.user.json"),
		map[string]any{"notify": map[string]any{"mute_until": now + 600}}); err != nil {
		t.Fatal(err)
	}
	r := LoadRules(dir)
	if !r.Notify.MutedAt(now) {
		t.Error("rules.user.json mute_until not applied")
	}
	if err := SaveJSON(filepath.Join(dir, "rules.user.json"),
		map[string]any{"notify": map[string]any{"mute_until": 0}}); err != nil {
		t.Fatal(err)
	}
	if r2 := LoadRules(dir); r2.Notify.MutedAt(now) {
		t.Error("mute_until 0 must clear the snooze, not keep it")
	}
}
