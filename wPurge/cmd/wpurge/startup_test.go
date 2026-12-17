package main

/* ---------- Startup tab: delete, reveal, row hints ---------- */

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestStartupDeleteRefusalFor covers every OS's rule from any OS: a user's
// own file is always deletable, Apple's own never, a Run-key value has no
// file, and only macOS has a password dialog to offer for system-wide items.
func TestStartupDeleteRefusalFor(t *testing.T) {
	user := StartupItem{Path: "/home/u/Library/LaunchAgents/a.plist", Label: "a", Scope: "user"}
	apple := StartupItem{Path: "/Library/LaunchDaemons/com.apple.x.plist", Label: "com.apple.x", Scope: "system", Protected: true}
	vendor := StartupItem{Path: "/Library/LaunchDaemons/dev.x.y.plist", Label: "dev.x.y", Scope: "system"}
	runKey := StartupItem{Path: "reg://HKCU/Run/App", Label: "App", Scope: "user"}
	cases := []struct {
		goos string
		it   StartupItem
		want string // substring; "" = deletable
	}{
		{"darwin", user, ""},
		{"linux", user, ""},
		{"windows", user, ""},
		{"darwin", apple, "Apple's own"},
		{"darwin", vendor, ""},
		{"linux", vendor, "/etc/xdg/autostart"},
		{"windows", vendor, "administrator"},
		{"windows", runKey, "Run-key"},
	}
	for _, c := range cases {
		got := startupDeleteRefusalFor(c.goos, c.it)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s %+v: refusal %q, want it to contain %q", c.goos, c.it, got, c.want)
		}
	}
}

// TestDecorateStartup checks the row hints the dashboard renders from:
// Apple's system-wide agents are protected whatever their label's case,
// every file can be revealed, a registry value can neither be revealed nor
// deleted, and the system-wide rule follows the running OS.
func TestDecorateStartup(t *testing.T) {
	items := []StartupItem{
		{Path: "/Library/LaunchDaemons/ard.plist", Label: "Com.Apple.ARD.PrivilegeProxy", Scope: "system"},
		{Path: "/Library/LaunchAgents/vend.plist.disabled", Label: "vend", Scope: "system"},
		{Path: "reg://HKLM/Run/App", Label: "App", Scope: "system"},
		{Path: "/home/u/Library/LaunchAgents/a.plist", Label: "a", Scope: "user"},
	}
	got := decorateStartup(items)
	apple, vendor, runKey, user := got[0], got[1], got[2], got[3]
	if !apple.Protected || apple.DeleteBlocked == "" || !apple.CanReveal {
		t.Fatalf("Apple's system-wide agent must be protected and revealable: %+v", apple)
	}
	if vendor.Protected || !vendor.CanReveal {
		t.Fatalf("a vendor's system-wide agent is not protected and can be revealed: %+v", vendor)
	}
	if (vendor.DeleteBlocked == "") != (runtime.GOOS == "darwin") {
		t.Fatalf("on %s a system-wide agent deletable = %v, want %v", runtime.GOOS,
			vendor.DeleteBlocked == "", runtime.GOOS == "darwin")
	}
	if runKey.CanReveal || runKey.DeleteBlocked == "" {
		t.Fatalf("a Run-key value has no file to reveal or trash: %+v", runKey)
	}
	if user.Protected || !user.CanReveal || user.DeleteBlocked != "" {
		t.Fatalf("the user's own agent must be revealable and deletable: %+v", user)
	}
}

func TestStartupProgramMissing(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "a live app")
	if err := os.WriteFile(live, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shell := "sh"
	if runtime.GOOS == "windows" {
		shell = "cmd"
	}
	cases := map[string]bool{
		"":                                   false,
		live:                                 false,
		filepath.Join(dir, "gone"):           true,
		filepath.Join(dir, "gone", "deeper"): true,
		shell:                                false,
		"no-such-command-wpurge-test":        true,
	}
	for program, want := range cases {
		if got := startupProgramMissing(program); got != want {
			t.Errorf("startupProgramMissing(%q) = %v, want %v", program, got, want)
		}
	}
}

// TestShellQuoteRoundTrip feeds the quoting through a real /bin/sh: every
// character class that could break out of a privileged line — spaces,
// quotes, dollar, backticks, backslashes — must come back verbatim.
func TestShellQuoteRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh quoting")
	}
	for _, s := range []string{`/Library/LaunchAgents/a b.plist`, `it's`, `$(echo pwned)`, "a`b`c", `back\slash`, `"double"`, "tab\tand\nnewline"} {
		out, err := exec.Command("sh", "-c", "printf '%s' "+shellQuote(s)).Output()
		if err != nil {
			t.Fatalf("sh rejected the quoting of %q: %v", s, err)
		}
		if string(out) != s {
			t.Errorf("shellQuote(%q) came back as %q", s, out)
		}
	}
}

// TestAdminTrashLine runs the privileged command's text unprivileged on a
// user-owned file: the launchctl part must never abort the line, the move
// and the hand-over to the user must both happen, and the label must reach
// launchctl as one word.
func TestAdminTrashLine(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("launchctl and the /Library layout are macOS's")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "LaunchDaemons", "it's odd.plist")
	dst := filepath.Join(dir, "Trash", "it's odd.plist")
	for _, d := range []string{filepath.Dir(src), filepath.Dir(dst)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(src, []byte("plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	line := adminTrashLine(src, dst, "dev.example job's", os.Getuid(), os.Getgid())
	if out, err := exec.Command("/bin/sh", "-c", line).CombinedOutput(); err != nil {
		t.Fatalf("the privileged line must work unprivileged on a user-owned file: %v\n%s", err, out)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "plist" {
		t.Fatalf("the file must end up in the Trash: %q, %v", data, err)
	}
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatalf("the source must be gone, got %v", err)
	}
	owner, err := exec.Command("/usr/bin/stat", "-f", "%u:%g", dst).Output()
	if err != nil || strings.TrimSpace(string(owner)) != fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()) {
		t.Fatalf("the trashed file must be handed to the user, got owner %q, %v", owner, err)
	}
	if !strings.Contains(line, `/bin/launchctl bootout 'system/dev.example job'\''s' >/dev/null 2>&1 || true; /bin/mv -f `) {
		t.Fatalf("label not quoted as one launchctl word: %s", line)
	}
}

// TestAdminRestoreLine pins the inverse command's text.
func TestAdminRestoreLine(t *testing.T) {
	got := adminRestoreLine(`/Users/a b/.Trash/x y.plist`, `/Library/LaunchDaemons/x y.plist`)
	want := `/bin/mv -f '/Users/a b/.Trash/x y.plist' '/Library/LaunchDaemons/x y.plist' && /usr/sbin/chown 0:0 '/Library/LaunchDaemons/x y.plist'`
	if got != want {
		t.Fatalf("adminRestoreLine:\n got %s\nwant %s", got, want)
	}
}

func TestAdminRestorable(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the /Library layout is macOS's")
	}
	for _, p := range []string{"/Library/LaunchDaemons/dev.x.plist", "/Library/LaunchAgents/a b.plist"} {
		if !adminRestorable(p) {
			t.Errorf("%s is a root-owned startup file: restoring it needs the prompt", p)
		}
	}
	for _, p := range []string{
		"/Library/LaunchDaemons/sub/x.plist", // only the folder itself
		"/System/Library/LaunchDaemons/x.plist",
		"/Library/LaunchDaemonsOther/x.plist",
		"/Library/LaunchDaemons/../x",
		"/Users/u/Library/LaunchAgents/x.plist",
	} {
		if adminRestorable(p) {
			t.Errorf("%s must not trigger an administrator prompt", p)
		}
	}
}

// TestRunAppleShellPassesLineVerbatim exercises the osascript plumbing
// without the password prompt (admin=false): the shell line is an argument
// of the script, so a path with a quote and a dollar sign arrives untouched.
func TestRunAppleShellPassesLineVerbatim(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("osascript")
	}
	odd := "/Library/LaunchAgents/it's odd $name.plist"
	got, err := runAppleShell("printf '%s' "+shellQuote(odd), false)
	if err != nil {
		t.Fatalf("osascript run: %v", err)
	}
	if got != odd {
		t.Fatalf("the line came back as %q, want %q", got, odd)
	}
}

// TestStartupRevealable: only a listed startup item's own file opens — not
// its folder, not a neighbour that is not listed, never an arbitrary path.
func TestStartupRevealable(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Launch Agents are macOS's")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	plist := filepath.Join(home, "Library", "LaunchAgents", "dev.example.a.plist")
	writeTestPlist(t, plist, "dev.example.a", "/nonexistent/dev.example/a")
	if !startupRevealable(plist) {
		t.Fatalf("%s is a listed startup item", plist)
	}
	for _, p := range []string{"/etc/hosts", "/Library/LaunchDaemons", plist + ".disabled", filepath.Dir(plist)} {
		if startupRevealable(p) {
			t.Errorf("%q is not a listed startup item", p)
		}
	}
}

// TestHandleStartupDeleteAndRestore drives the whole loop on a fixture home
// with an orphaned agent — the CleanMyMac case: the app is gone, its plist
// is not. The listing must flag it, the endpoint must refuse anything that
// is not listed, the delete must land in the Trash with a journal entry, and
// the restore must bring the file back.
func TestHandleStartupDeleteAndRestore(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Launch Agents are macOS's")
	}
	home := t.TempDir()
	t.Setenv("WPURGE_HOME", home)
	plist := filepath.Join(home, "Library", "LaunchAgents", "dev.example.orphan.plist.disabled")
	writeTestPlist(t, plist, "dev.example.orphan", "/nonexistent/dev.example/orphan")

	var orphan *StartupItem
	for _, it := range listStartup() {
		if it.Path == plist {
			orphan = &it
		}
	}
	if orphan == nil {
		t.Fatalf("%s is not listed", plist)
	}
	if orphan.Kind != "launchagent" {
		t.Fatalf("a macOS agent must carry its kind, got %q", orphan.Kind)
	}
	if !orphan.ProgramMissing || orphan.Protected || !orphan.CanReveal || orphan.DeleteBlocked != "" {
		t.Fatalf("an orphaned user agent must be flagged missing, revealable and deletable: %+v", *orphan)
	}

	s := &server{root: t.TempDir()}
	call := func(handler string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", handler, strings.NewReader(string(raw)))
		switch handler {
		case "/api/startup/delete":
			s.handleStartupDelete(w, req)
		case "/api/restore":
			s.handleRestore(w, req)
		}
		return w
	}

	// anything that is not a listed startup item is refused before a move
	w := call("/api/startup/delete", map[string]any{"path": "/etc/hosts"})
	if w.Code != 400 {
		t.Fatalf("an unlisted path must be refused with 400, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := os.Lstat("/etc/hosts"); err != nil {
		t.Fatalf("/etc/hosts must be untouched: %v", err)
	}

	w = call("/api/startup/delete", map[string]any{"path": plist})
	if w.Code != 200 {
		t.Fatalf("delete failed with %d: %s", w.Code, w.Body.String())
	}
	if _, err := os.Lstat(plist); !os.IsNotExist(err) {
		t.Fatalf("the plist must have left LaunchAgents, got %v", err)
	}
	trashed := filepath.Join(home, ".Trash", filepath.Base(plist))
	if data, err := os.ReadFile(trashed); err != nil || !strings.Contains(string(data), "dev.example.orphan") {
		t.Fatalf("the plist must be in the Trash: %q, %v", data, err)
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.ID == "" {
		t.Fatalf("the delete must return its journal id: %v, %s", err, w.Body.String())
	}
	entries := s.readJournal()
	var entry *JournalEntry
	for i := range entries {
		if entries[i].ID == resp.ID {
			entry = &entries[i]
		}
	}
	if entry == nil {
		t.Fatalf("journal entry %s missing", resp.ID)
	}
	if entry.Action != "startup-delete" || len(entry.Items) != 1 ||
		entry.Items[0].Path != plist || entry.Items[0].Trash != filepath.Base(trashed) {
		t.Fatalf("journal entry must point at the trashed plist: %+v", entry)
	}

	// gone from the list, a second delete has nothing to act on
	w = call("/api/startup/delete", map[string]any{"path": plist})
	if w.Code != 400 {
		t.Fatalf("a deleted item must no longer be listed, got %d", w.Code)
	}

	w = call("/api/restore", map[string]any{"id": resp.ID})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"restored":1`) {
		t.Fatalf("restore failed with %d: %s", w.Code, w.Body.String())
	}
	if data, err := os.ReadFile(plist); err != nil || !strings.Contains(string(data), "dev.example.orphan") {
		t.Fatalf("restore must bring the plist back: %q, %v", data, err)
	}
	if _, err := os.Lstat(trashed); !os.IsNotExist(err) {
		t.Fatalf("the Trash copy must be gone after a restore, got %v", err)
	}
	if !startupRevealable(plist) {
		t.Fatalf("the restored plist must be listed again")
	}
}

func writeTestPlist(t *testing.T, path, label, program string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array><string>` + program + `</string></array>
</dict></plist>
`
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
}
