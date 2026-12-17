package main

// Tests for the plain-English verdict layer.

import (
	"strings"
	"testing"
)

func TestVerdictFor(t *testing.T) {
	cases := []struct {
		f    Finding
		want string
	}{
		{Finding{Severity: SevHigh, Title: "Known attack tool process running: msf"},
			VerdictSuspicious},
		{Finding{Severity: SevMedium, Title: "New auto-start entry: x (LaunchAgent)"},
			VerdictSuspicious},
		{Finding{Severity: SevInfo, Title: "Firewall is disabled"},
			VerdictInfo},
		{Finding{Severity: SevLow, Title: "Learned 3 endpoints after a wTower rescan"},
			VerdictInfo},
		{Finding{Severity: SevInfo, Title: "New outbound endpoints from Safari (2) · known: Google",
			Evidence: map[string]any{"intel_known": "Google"}},
			VerdictSafe},
		{Finding{Severity: SevMedium, Title: "Clockwork callback pattern: x → y",
			Evidence: map[string]any{"intel_known": "Google, Cloudflare"}},
			VerdictSafe},
	}
	for _, c := range cases {
		if got := verdictFor(c.f); got != c.want {
			t.Errorf("verdictFor(%q) = %q, want %q", c.f.Title, got, c.want)
		}
	}
}

func TestPlainForKnownProvider(t *testing.T) {
	f := Finding{Check: "network", Severity: SevInfo,
		Title:    "New outbound endpoints from Safari (2) · known: Google",
		Evidence: map[string]any{"intel_known": "Google"}}
	got := plainFor(f)
	if want := "known provider (Google)"; !contains(got, want) {
		t.Errorf("plainFor missing %q in %q", want, got)
	}
}

func TestPlainForCheckPhrasing(t *testing.T) {
	cases := []struct {
		f    Finding
		want string
	}{
		{Finding{Check: "network", Severity: SevHigh,
			Title: "Listener on known remote-control port 5900 (VNC)"},
			"waiting for connections"},
		{Finding{Check: "network", Severity: SevMedium,
			Title: "Active connection to remote-control port 3389 (RDP)"},
			"connected to a remote-control service"},
		{Finding{Check: "processes", Severity: SevHigh,
			Title: "Known attack tool process running: meterpreter"},
			"hacking tools"},
		{Finding{Check: "processes", Severity: SevMedium,
			Title: "Process running from a temp directory: updater"},
			"temporary folder"},
		{Finding{Check: "mitm", Severity: SevHigh,
			Title: "Default gateway MAC address changed"},
			"router"},
		{Finding{Check: "mitm", Severity: SevHigh,
			Title: "DNS resolvers fully replaced"},
			"DNS"},
		{Finding{Check: "persistence", Severity: SevMedium,
			Title: "New auto-start entry: helper (LaunchAgent)"},
			"start automatically"},
		{Finding{Check: "firewall", Severity: SevHigh,
			Title: "Firewall turned off"},
			"firewall is off"},
		{Finding{Check: "exfil", Severity: SevHigh,
			Title: "Possible keystroke monitor running: logkeys"},
			"keyboard"},
		{Finding{Check: "sensitive", Severity: SevHigh,
			Title: "FaceTime is using the camera right now"},
			"camera or microphone"},
		{Finding{Check: "sensitive", Severity: SevHigh,
			Title: "Bars is reading password-manager data"},
			"password-manager"},
		// granular detector names match first
		{Finding{Check: "proc_tmp", Severity: SevMedium, Title: "anything"},
			"temporary folder"},
		{Finding{Check: "listen_backdoor", Severity: SevHigh, Title: "x"},
			"waiting for connections"},
		{Finding{Check: "beacon", Severity: SevMedium, Title: "x"},
			"fixed schedule"},
		{Finding{Check: "tcc_grant", Severity: SevMedium, Title: "New Screen Recording grant: x"},
			"granted access"},
		{Finding{Check: "keylogger_name", Severity: SevHigh, Title: "x"},
			"keyboard"},
	}
	for _, c := range cases {
		if got := plainFor(c.f); !contains(got, c.want) {
			t.Errorf("plainFor(%q):\n  got  %q\n  want substring %q", c.f.Title, got, c.want)
		}
	}
}

func TestPlainForFallback(t *testing.T) {
	f := Finding{Check: "custom", Title: "Title only"}
	if got := plainFor(f); got != "Title only" {
		t.Errorf("fallback should return the title, got %q", got)
	}
	f2 := Finding{Check: "custom", Title: "T", Detail: "the detail"}
	if got := plainFor(f2); got != "the detail" {
		t.Errorf("fallback should prefer the detail, got %q", got)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
