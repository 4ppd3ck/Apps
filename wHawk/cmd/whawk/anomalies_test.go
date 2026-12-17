package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyBinaryIdentityAndKillChain(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "samplebin")
	if err := os.WriteFile(bin, []byte("hello-binary-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	id, err := VerifyBinaryIdentity(bin)
	if err != nil {
		t.Fatalf("VerifyBinaryIdentity: %v", err)
	}
	if len(id.SHA256) != 64 {
		t.Errorf("expected 64-char sha256, got %q", id.SHA256)
	}

	now := NowF()
	findings := []Finding{
		{Check: "persistence", Evidence: map[string]any{"app": "dropper"}},
		{Check: "sensitive_file", Evidence: map[string]any{"app": "dropper"}},
		{Check: "new_endpoint", Evidence: map[string]any{"app": "dropper", "remote": "203.0.113.5"}},
	}
	kc := KillChainCorrelate(findings, nil, now)
	if len(kc) != 1 || kc[0].Check != "kill_chain" || kc[0].Severity != SevCritical {
		t.Fatalf("expected 1 critical kill_chain finding, got %+v", kc)
	}
}

func TestPhase3AnomaliesAndFileUploadCorrelation(t *testing.T) {
	now := NowF()
	lanEvs := []MonitorEvent{
		{Kind: "lan_new_device", Remote: "192.168.1.99", Detail: "New LAN device 192.168.1.99"},
	}
	if got := lanNewDeviceFindings(lanEvs); len(got) != 1 || got[0].Check != "lan_new_device" {
		t.Fatalf("lanNewDeviceFindings = %+v", got)
	}

	var conns []MonitorConn
	for p := 2000; p < 2015; p++ {
		conns = append(conns, MonitorConn{App: "nmap", RemoteIP: "203.0.113.8", RemotePort: p, Scope: "external"})
	}
	if got := portScanAndLateralFindings(conns, DefaultRules()); len(got) != 1 || got[0].Check != "port_scan" {
		t.Fatalf("portScanAndLateralFindings = %+v", got)
	}

	sens := SensitiveSnapshot{
		Access: []SensitiveAccess{{App: "stealer", Kind: "password_manager", Detail: "/Users/x/.ssh/id_rsa"}},
	}
	rates := map[string]float64{"stealer": 900 * 1024}
	corr := fileUploadCorrelationFindings(nil, sens, rates, DefaultRules(), now)
	if len(corr) != 1 || corr[0].Check != "exfil_upload_spike" || corr[0].Severity != SevCritical {
		t.Fatalf("fileUploadCorrelationFindings = %+v", corr)
	}
}

// wTower's file events carry the category "file": together with an external
// upload spike they are the event half of the exfil correlation.
func TestFileUploadCorrelationCountsFileEvents(t *testing.T) {
	now := NowF()
	events := []MonitorEvent{{Ts: now - 10, Category: "file", Kind: "file_open",
		App: "stealer", Path: "/Users/x/Documents/passwords.kdbx"}}
	got := fileUploadCorrelationFindings(events, SensitiveSnapshot{},
		map[string]float64{"stealer": 900 * 1024}, DefaultRules(), now)
	if len(got) != 1 || got[0].Check != "exfil_upload_spike" ||
		!strings.Contains(got[0].Detail, "passwords.kdbx") {
		t.Fatalf("file event + upload spike = %+v, want one critical correlation naming the file", got)
	}
}

// The kill chain counts the check names the file/credential findings really
// carry ("sensitive", "file_exfil", "watched_path").
func TestKillChainCountsFileFindings(t *testing.T) {
	findings := []Finding{
		{Check: "persistence", Evidence: map[string]any{"app": "dropper"}},
		{Check: "sensitive", Evidence: map[string]any{"app": "dropper"}},
		{Check: "new_endpoint", Evidence: map[string]any{"app": "dropper", "remote": "203.0.113.5"}},
	}
	kc := KillChainCorrelate(findings, nil, NowF())
	if len(kc) != 1 || kc[0].Check != "kill_chain" || kc[0].Severity != SevCritical {
		t.Fatalf("kill chain with a real check name = %+v, want one critical incident", kc)
	}
}
