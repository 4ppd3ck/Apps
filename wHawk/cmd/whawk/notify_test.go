package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The user picks the severities to be told about, one by one. A rules file
// with no pick keeps the older "this and above" threshold.
func TestNotifyNotifiesTheChosenSeverities(t *testing.T) {
	choice := Notify{Severities: []string{SevHigh, SevInfo}}
	threshold := Notify{MinSeverity: "low"}
	cases := []struct {
		name string
		n    *Notify
		sev  string
		want bool
	}{
		{"chosen", &choice, SevHigh, true},
		{"info, when chosen", &choice, SevInfo, true},
		{"not chosen", &choice, SevCritical, false},
		{"under the old threshold", &threshold, SevCritical, true},
		{"the old threshold itself", &threshold, SevLow, true},
		{"below the old threshold", &threshold, SevInfo, false},
		{"old threshold unset: medium", &Notify{}, SevMedium, true},
		{"old threshold unset: low stays out", &Notify{}, SevLow, false},
		{"no choice at all", &Notify{Severities: []string{}}, SevCritical, false},
		{"a name that is not a severity", &choice, "urgent", false},
		{"no settings", nil, SevCritical, false},
	}
	for _, c := range cases {
		if got := c.n.Notifies(c.sev); got != c.want {
			t.Errorf("%s: Notifies(%s) = %v, want %v", c.name, c.sev, got, c.want)
		}
	}
	gapped := Notify{Severities: []string{SevHigh, SevInfo}}
	if got := gapped.Notifies(SevMedium); got {
		t.Errorf("a gap in the list filled itself in: %v", got)
	}
}

// severitiesAbove / minSeverityOf are the two readings of one choice.
func TestSeverityListAndThresholdAgree(t *testing.T) {
	if got := severitiesAbove("medium"); !slices.Equal(got, []string{SevCritical, SevHigh, SevMedium}) {
		t.Errorf("severitiesAbove(medium) = %q", got)
	}
	if got := severitiesAbove("info"); !slices.Equal(got, NotifySeverities[:4]) {
		t.Errorf("severitiesAbove(info) = %q, want everything but info", got)
	}
	if got := severitiesAbove("nonsense"); len(got) != 0 {
		t.Errorf("severitiesAbove(nonsense) = %q", got)
	}
	for _, tc := range []struct {
		sevs []string
		want string
	}{
		{[]string{SevCritical, SevHigh}, "high"},
		{[]string{SevInfo}, "info"},
		{[]string{SevLow, SevCritical}, "low"},
		{nil, ""},
	} {
		if got := minSeverityOf(tc.sevs); got != tc.want {
			t.Errorf("minSeverityOf(%q) = %q, want %q", tc.sevs, got, tc.want)
		}
	}
	if got := cleanSeverities([]string{"high", "bogus", "info", "HIGH", "critical", "high"}); !slices.Equal(got, []string{SevCritical, SevHigh, SevInfo}) {
		t.Errorf("cleanSeverities = %q, want the known names once each, most urgent first", got)
	}
}

// What is stored is what is honoured: a list, an empty list (nothing), the
// older threshold on its own, and a threshold that is not a severity.
func TestLoadRulesNotifySeverities(t *testing.T) {
	write := func(t *testing.T, notify string) *Rules {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "rules.user.json"), []byte(`{"notify": `+notify+`}`), 0o644); err != nil {
			t.Fatal(err)
		}
		return LoadRules(dir)
	}
	want := DefaultRules().Notify
	if !slices.Equal(want.Severities, []string{SevCritical, SevHigh, SevMedium}) {
		t.Fatalf("default severities = %q", want.Severities)
	}

	r := write(t, `{"severities": ["high", "critical", "bogus", "high"]}`)
	if !slices.Equal(r.Notify.Severities, []string{SevCritical, SevHigh}) {
		t.Errorf("a list = %q, want critical and high once each", r.Notify.Severities)
	}
	r = write(t, `{"severities": []}`)
	if len(r.Notify.Severities) != 0 || r.Notify.Notifies(SevCritical) {
		t.Errorf("an empty list must mean none: %q", r.Notify.Severities)
	}
	r = write(t, `{"min_severity": "low"}`)
	if !slices.Equal(r.Notify.Severities, []string{SevCritical, SevHigh, SevMedium, SevLow}) {
		t.Errorf("an old threshold-only file = %q, want low and above", r.Notify.Severities)
	}
	if got := write(t, `{"min_severity": "nonsense"}`).Notify; !slices.Equal(got.Severities, want.Severities) || got.MinSeverity != want.MinSeverity {
		t.Errorf("a threshold that is not a severity = %q / %q, want the defaults kept", got.Severities, got.MinSeverity)
	}
	// a list spelled by the threshold field alone must not win over the list
	r = write(t, `{"min_severity": "low", "severities": ["critical"]}`)
	if !slices.Equal(r.Notify.Severities, []string{SevCritical}) {
		t.Errorf("the list lost to the threshold: %q", r.Notify.Severities)
	}
}

// toolsStandIn answers lookPath for the tools a fake system has.
func toolsStandIn(t *testing.T, have ...string) {
	t.Helper()
	present := map[string]bool{}
	for _, h := range have {
		present[h] = true
	}
	old := lookPath
	lookPath = func(name string) (string, error) {
		if present[name] {
			return "/usr/bin/" + name, nil
		}
		return "", exec.ErrNotFound
	}
	t.Cleanup(func() { lookPath = old })
}

func decodedPowerShell(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	i := slices.Index(cmd.Args, "-EncodedCommand")
	if i < 0 || i+1 >= len(cmd.Args) {
		t.Fatalf("no -EncodedCommand in %q", cmd.Args)
	}
	for _, flag := range []string{"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden"} {
		if !slices.Contains(cmd.Args, flag) {
			t.Errorf("the PowerShell call lacks %q: %q", flag, cmd.Args)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(cmd.Args[i+1])
	if err != nil || len(raw)%2 != 0 {
		t.Fatalf("the encoded command does not decode: %v", err)
	}
	units := make([]uint16, len(raw)/2)
	for j := range units {
		units[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
	}
	return string(utf16.Decode(units))
}

// Every platform's pop-up, built on whatever machine runs the test: the OS
// is an argument and the tool lookup a stand-in.
func TestNotifyPlansPerPlatform(t *testing.T) {
	t.Run("macOS", func(t *testing.T) {
		toolsStandIn(t)
		plan := buildNotifyPlan("darwin", "T", `it's "q" \ x`, false, true)
		if plan.name() != "Notification Center (osascript)" || len(plan.candidates) != 1 || plan.candidates[0].cmd.Args[0] != "osascript" {
			t.Fatalf("plan = %+v", plan)
		}
		script := plan.candidates[0].cmd.Args[len(plan.candidates[0].cmd.Args)-1]
		wantScript := `display notification "it's \"q\" \\ x" with title "T"`
		if script != wantScript {
			t.Errorf("silent osascript toast = %q, want %q", script, wantScript)
		}
		// terminal-notifier first where it is installed, Notification Center behind it
		toolsStandIn(t, "terminal-notifier")
		plan = buildNotifyPlan("darwin", "T", "B", true, true)
		if plan.name() != "terminal-notifier" || len(plan.candidates) != 2 ||
			plan.candidates[1].name != "Notification Center (osascript)" ||
			!slices.Equal(plan.candidates[0].cmd.Args[1:], []string{"-title", "T", "-message", "B", "-sound", "Soso"}) {
			t.Fatalf("terminal-notifier plan = %+v", plan)
		}
		if loud := plan.candidates[1].cmd.Args[len(plan.candidates[1].cmd.Args)-1]; !strings.Contains(loud, `sound name "Soso"`) {
			t.Errorf("the osascript toast behind it lost the sound: %q", loud)
		}
	})
	t.Run("Linux", func(t *testing.T) {
		toolsStandIn(t, "notify-send")
		plan := buildNotifyPlan("linux", "T", "B\next line", true, true)
		want := []string{"/usr/bin/notify-send", "-a", "wHawk", "-u", "critical", "-h", "string:sound-name:message-new-instant", "T", "B ext line"}
		if plan.name() != "notify-send" || !slices.Equal(plan.candidates[0].cmd.Args, want) {
			t.Errorf("urgent notify-send = %q, want %q", plan.candidates[0].cmd.Args, want)
		}
		if plan.sound != nil {
			t.Errorf("a sound player appeared from nowhere: %q", plan.sound.Args)
		}
		calm := buildNotifyPlan("linux", "T", "B", false, false)
		if !slices.Equal(calm.candidates[0].cmd.Args, []string{"/usr/bin/notify-send", "-a", "wHawk", "-u", "normal", "T", "B"}) {
			t.Errorf("calm notify-send = %q", calm.candidates[0].cmd.Args)
		}
		// the sound after it, by whichever player is there
		toolsStandIn(t, "notify-send", "canberra-gtk-play")
		if snd := buildNotifyPlan("linux", "T", "B", true, false).sound; snd == nil ||
			!slices.Equal(snd.Args, []string{"/usr/bin/canberra-gtk-play", "-i", "message-new-instant"}) {
			t.Errorf("sound = %v", snd)
		}
	})
	t.Run("Linux without notify-send", func(t *testing.T) {
		toolsStandIn(t, "zenity", "kdialog", "xmessage")
		plan := buildNotifyPlan("linux", "T", "it's here", false, false)
		if plan.name() != "zenity" || len(plan.candidates) != 3 {
			t.Fatalf("plan = %q with %d candidates", plan.name(), len(plan.candidates))
		}
		if !slices.Equal(plan.candidates[0].cmd.Args, []string{"/usr/bin/zenity", "--notification", "--text=T: it's here"}) ||
			!slices.Equal(plan.candidates[1].cmd.Args, []string{"/usr/bin/kdialog", "--title", "T", "--passivepopup", "it's here", "8"}) {
			t.Errorf("fallbacks = %q / %q", plan.candidates[0].cmd.Args, plan.candidates[1].cmd.Args)
		}
		toolsStandIn(t)
		none := buildNotifyPlan("linux", "T", "B", false, false)
		if res := none.show(); none.name() != "" || len(none.candidates) != 0 || res.Err != errNoNotifier {
			t.Errorf("a system with no tool = %+v, %+v", none, res)
		}
	})
	t.Run("BSD", func(t *testing.T) {
		toolsStandIn(t, "notify-send")
		if plan := buildNotifyPlan("netbsd", "T", "B", true, false); plan.name() != "notify-send" || plan.sound != nil {
			t.Errorf("BSD plan = %q with sound %v — the sound tools are Linux's", plan.name(), plan.sound)
		}
	})
	t.Run("Windows", func(t *testing.T) {
		plan := buildNotifyPlan("windows", "A 'quoted' title", "line one\nline two", true, true)
		if plan.name() != "Windows toast notification" || len(plan.candidates) != 2 ||
			plan.candidates[1].name != "Windows tray balloon" {
			t.Fatalf("plan = %+v", plan)
		}
		toast := decodedPowerShell(t, plan.candidates[0].cmd)
		for _, want := range []string{
			"ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime",
			"::ToastText02)",
			"$text.Item(0).AppendChild($xml.CreateTextNode('A ''quoted'' title'))",
			"$text.Item(1).AppendChild($xml.CreateTextNode('line one line two'))",
			"$audio.SetAttribute('src', 'ms-winsoundevent:Notification.Default')",
			"CreateToastNotifier($appId).Show($toast)",
			"$ErrorActionPreference = 'Stop'",
		} {
			if !strings.Contains(toast, want) {
				t.Errorf("the toast script lacks %q:\n%s", want, toast)
			}
		}
		if strings.Contains(toast, "silent") {
			t.Errorf("the toast was silenced though sound was asked:\n%s", toast)
		}
		balloon := decodedPowerShell(t, plan.candidates[1].cmd)
		for _, want := range []string{
			"System.Windows.Forms.NotifyIcon",
			"$n.BalloonTipTitle = 'A ''quoted'' title'",
			"$n.BalloonTipText = 'line one line two'",
			"[System.Drawing.SystemIcons]::Warning",
			"$n.ShowBalloonTip(10000)",
		} {
			if !strings.Contains(balloon, want) {
				t.Errorf("the balloon script lacks %q:\n%s", want, balloon)
			}
		}
		// silent and calm spell the other way round
		quiet := decodedPowerShell(t, buildNotifyPlan("windows", "T", "B", false, false).candidates[0].cmd)
		if !strings.Contains(quiet, "$audio.SetAttribute('silent', 'true')") || strings.Contains(quiet, "ms-winsoundevent") {
			t.Errorf("a silent toast = %s", quiet)
		}
		if calm := decodedPowerShell(t, buildNotifyPlan("windows", "T", "B", false, false).candidates[1].cmd); !strings.Contains(calm, "::Information") {
			t.Errorf("a calm balloon = %s", calm)
		}
	})
	t.Run("a system with no notifier of its own", func(t *testing.T) {
		if plan := buildNotifyPlan("plan9", "T", "B", true, true); plan.name() != "" || len(plan.candidates) != 0 {
			t.Errorf("plan = %+v, want none", plan)
		}
	})
}

// A candidate that refuses hands over to the next and says why; the sound
// follows a pop-up that was shown; a tool that never finishes is let go of.
func TestNotifyPlanShow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses the true/false/sleep tools of the Unix shells")
	}
	soundFile := filepath.Join(t.TempDir(), "sound")
	plan := notifyPlan{
		candidates: []notifyCandidate{
			{"refuses", exec.Command("sh", "-c", "echo turned off for this application >&2; exit 3")},
			{"works", exec.Command("true")},
		},
		sound: exec.Command("sh", "-c", "echo played > '"+soundFile+"'"),
	}
	res := plan.show()
	if res.Err != nil || res.Method != "works" {
		t.Fatalf("the second candidate was not used: %+v", res)
	}
	if len(res.Refused) != 1 || res.Refused[0].Method != "refuses" ||
		strings.TrimSpace(res.Refused[0].Output) != "turned off for this application" {
		t.Errorf("the refusal was not kept for the user: %+v", res.Refused)
	}
	if raw, err := os.ReadFile(soundFile); err != nil || len(raw) == 0 {
		t.Errorf("the sound did not follow the pop-up: %q %v", raw, err)
	}
	allRefuse := notifyPlan{candidates: []notifyCandidate{
		{"one", exec.Command("false")}, {"two", exec.Command("false")},
	}}
	if res := allRefuse.show(); res.Err == nil || res.Method != "" || len(res.Refused) != 2 {
		t.Errorf("every candidate refusing = %+v", res)
	}
	// a tool's output is kept only up to a bound
	noisy := notifyPlan{candidates: []notifyCandidate{
		{"noisy", exec.Command("sh", "-c", "head -c 100000 /dev/zero | tr '\\0' x; exit 1")},
	}}
	if res := noisy.show(); len(res.Refused[0].Output) != notifyOutputCap {
		t.Errorf("kept %d bytes of output, want %d", len(res.Refused[0].Output), notifyOutputCap)
	}
	old := notifyTimeout
	notifyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { notifyTimeout = old })
	start := time.Now()
	slow := notifyPlan{candidates: []notifyCandidate{{"slow", exec.Command("sleep", "5")}}}
	if res := slow.show(); res.Err != nil || res.Method != "slow" || time.Since(start) > 3*time.Second {
		t.Errorf("a tool that never finishes pinned the caller for %s (%+v)", time.Since(start), res)
	}
}

// The engine tells the user about the severities that were chosen and only
// those — once per alert, and not at all with pop-ups off.
func TestDispatchNotifiesTheChosenSeverities(t *testing.T) {
	rules := DefaultRules()
	rules.Notify = Notify{Desktop: true, Severities: []string{SevCritical, SevHigh}}
	store := newTestStore(t)
	e := &Engine{store: store}
	e.rules.Store(rules)

	var told []string
	old := notifyUser
	notifyUser = func(a *Alert, sound bool) { told = append(told, a.Severity) }
	t.Cleanup(func() { notifyUser = old })

	findings := []Finding{
		{Check: "c", Severity: SevCritical, Title: "crit", Fingerprint: "f-crit"},
		{Check: "c", Severity: SevHigh, Title: "high", Fingerprint: "f-high"},
		{Check: "c", Severity: SevMedium, Title: "med", Fingerprint: "f-med"},
		{Check: "c", Severity: SevLow, Title: "low", Fingerprint: "f-low"},
		{Check: "c", Severity: SevInfo, Title: "info", Fingerprint: "f-info"},
	}
	e.dispatch(findings)
	if !slices.Equal(told, []string{SevCritical, SevHigh}) {
		t.Fatalf("told = %q, want the critical and the high", told)
	}
	if got := len(store.Alerts(0, "")); got != 5 {
		t.Errorf("%d alerts recorded, want all 5 — the choice is about telling, not recording", got)
	}
	// the same findings again: nothing new to tell
	e.dispatch(findings)
	if len(told) != 2 {
		t.Fatalf("told again for the same alerts: %q", told)
	}
	// a fresh high, with pop-ups switched off, is recorded and not told
	rules = DefaultRules()
	rules.Notify = Notify{Desktop: false, Severities: []string{SevHigh}}
	e.rules.Store(rules)
	e.dispatch([]Finding{{Check: "c", Severity: SevHigh, Title: "high 2", Fingerprint: "f-high-2"}})
	if len(told) != 2 || len(store.Alerts(0, "")) != 6 {
		t.Fatalf("pop-ups off: told = %q, %d alerts", told, len(store.Alerts(0, "")))
	}
	// info is tellable when it is chosen
	rules.Notify = Notify{Desktop: true, Severities: []string{SevInfo}}
	e.rules.Store(rules)
	e.dispatch([]Finding{{Check: "c", Severity: SevInfo, Title: "info 2", Fingerprint: "f-info-2"}})
	if !slices.Equal(told[len(told)-1:], []string{SevInfo}) {
		t.Fatalf("chosen info was not told: %q", told)
	}
}

// A webhook is told by the same choice as the pop-ups.
func TestWebhookFollowsTheSameChoice(t *testing.T) {
	got := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Severity string `json:"severity"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- body.Severity
	}))
	t.Cleanup(srv.Close)
	rules := DefaultRules()
	rules.Notify = Notify{Desktop: false, Severities: []string{SevHigh}, WebhookURL: srv.URL}
	e := &Engine{store: newTestStore(t)}
	e.rules.Store(rules)
	e.dispatch([]Finding{
		{Check: "c", Severity: SevHigh, Title: "high", Fingerprint: "w-high"},
		{Check: "c", Severity: SevCritical, Title: "crit", Fingerprint: "w-crit"},
	})
	select {
	case sev := <-got:
		if sev != SevHigh {
			t.Errorf("the webhook carried %q, want the chosen high", sev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the webhook was not called")
	}
	select {
	case sev := <-got:
		t.Errorf("the webhook carried %q, which was not chosen", sev)
	case <-time.After(300 * time.Millisecond):
	}
}

// Settings reads and saves the switches and the choice without disturbing
// the rest of the rules file, and keeps "none" as a real choice.
func TestNotifyAPI(t *testing.T) {
	dir := t.TempDir()
	s := &Server{store: newTestStore(t), dataDir: dir}
	s.rules.Store(LoadRules(dir))
	oldSend := sendTestNotification
	t.Cleanup(func() { sendTestNotification = oldSend })

	call := func(method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleRoot(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	same := func(v any) []string {
		out := []string{}
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}

	rec, out := call("GET", "/api/notify", "")
	if rec.Code != http.StatusOK || out["desktop"] != true || out["sound"] != true ||
		!slices.Equal(same(out["severities"]), []string{SevCritical, SevHigh, SevMedium}) {
		t.Fatalf("defaults = %d %s", rec.Code, rec.Body.String())
	}
	n, _ := out["notifier"].(map[string]any)
	if n == nil {
		t.Fatalf("no notifier described: %s", rec.Body.String())
	}
	if n["available"] == true && n["name"] == "" {
		t.Errorf("available notifier has empty name: %s", rec.Body.String())
	} else if runtime.GOOS != "linux" && n["available"] != true {
		t.Errorf("no notifier described: %s", rec.Body.String())
	}
	if _, ok := out["notifier"].(map[string]any)["also"].([]any); !ok {
		t.Errorf("the tools behind the first one are not listed: %s", rec.Body.String())
	}

	// an unrelated setting already in the file must survive every save
	if err := os.WriteFile(filepath.Join(dir, "rules.user.json"),
		[]byte(`{"notify": {"webhook_url": "http://127.0.0.1:1/hook", "desktop": true}, "tick_seconds": 40}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s.rules.Store(LoadRules(dir))

	rec, out = call("POST", "/api/notify", `{"desktop": false}`)
	if rec.Code != http.StatusOK || out["desktop"] != false || out["sound"] != true {
		t.Fatalf("desktop off = %d %s", rec.Code, rec.Body.String())
	}
	rec, out = call("POST", "/api/notify", `{"sound": false}`)
	if rec.Code != http.StatusOK || out["sound"] != false || out["desktop"] != false {
		t.Fatalf("sound off = %d %s", rec.Code, rec.Body.String())
	}
	rec, out = call("POST", "/api/notify", `{"severities": ["info", "bogus", "high"]}`)
	if rec.Code != http.StatusOK || !slices.Equal(same(out["severities"]), []string{SevHigh, SevInfo}) || out["min_severity"] != SevInfo {
		t.Fatalf("a choice = %d %s", rec.Code, rec.Body.String())
	}
	if n := s.rules.Load().Notify; !n.Notifies(SevInfo) || !n.Notifies(SevHigh) || n.Notifies(SevCritical) ||
		n.Desktop || n.Sound || n.WebhookURL != "http://127.0.0.1:1/hook" {
		t.Errorf("the rules in force = %+v", n)
	}
	if s.rules.Load().TickSeconds != 40 {
		t.Errorf("the save disturbed the scan interval: %d", s.rules.Load().TickSeconds)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "rules.user.json"))
	var file struct {
		Notify map[string]any `json:"notify"`
		Tick   int            `json:"tick_seconds"`
	}
	_ = json.Unmarshal(raw, &file)
	if file.Tick != 40 || file.Notify["webhook_url"] != "http://127.0.0.1:1/hook" || file.Notify["min_severity"] != SevInfo {
		t.Errorf("rules.user.json = %s", raw)
	}

	// none chosen stays none — in the answer, in the file and after a reload
	rec, out = call("POST", "/api/notify", `{"severities": []}`)
	if rec.Code != http.StatusOK || len(same(out["severities"])) != 0 {
		t.Fatalf("none chosen = %d %s", rec.Code, rec.Body.String())
	}
	if n := LoadRules(dir).Notify; len(n.Severities) != 0 || n.Notifies(SevCritical) {
		t.Errorf("an empty choice did not survive the reload: %q", n.Severities)
	}
	if !strings.Contains(string(mustRead(t, dir)), `"severities": []`) {
		t.Errorf("the empty list was not written as a list: %s", mustRead(t, dir))
	}
	// the settings survive a restart of the rules load
	if rec, out = call("GET", "/api/notify", ""); rec.Code != http.StatusOK || out["desktop"] != false || len(same(out["severities"])) != 0 {
		t.Fatalf("read back = %d %s", rec.Code, rec.Body.String())
	}

	for _, tc := range []struct{ method, path, body string }{
		{"PUT", "/api/notify", `{}`},
		{"GET", "/api/notify/test", ""},
	} {
		if rec, _ := call(tc.method, tc.path, tc.body); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405", tc.method, tc.path, rec.Code)
		}
	}
	if rec, _ := call("POST", "/api/notify", `{not json`); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad body = %d, want 400", rec.Code)
	}

	// the test button reports the notifier that carried it, or why none did
	sendTestNotification = func(sound bool) shown {
		return shown{Method: "stand-in", Refused: []refusal{}}
	}
	if rec, out = call("POST", "/api/notify/test", ""); rec.Code != http.StatusOK || out["ok"] != true || out["method"] != "stand-in" {
		t.Fatalf("test sent = %d %s", rec.Code, rec.Body.String())
	}
	// a tool that refused is named, with what it said
	sendTestNotification = func(sound bool) shown {
		return shown{Refused: []refusal{{"terminal-notifier", "Notifications are turned off for this application"}},
			Err: errors.New("exit status 3")}
	}
	if rec, out = call("POST", "/api/notify/test", ""); rec.Code != http.StatusInternalServerError || out["ok"] != false ||
		!strings.Contains(rec.Body.String(), "exit status 3") ||
		!strings.Contains(rec.Body.String(), "Notifications are turned off") {
		t.Fatalf("test failed = %d %s", rec.Code, rec.Body.String())
	}
	// sent by the second road, the first one's refusal still comes along
	sendTestNotification = func(sound bool) shown {
		return shown{Method: "Notification Center (osascript)",
			Refused: []refusal{{"terminal-notifier", "turned off"}}}
	}
	if rec, out = call("POST", "/api/notify/test", ""); rec.Code != http.StatusOK || out["ok"] != true ||
		out["method"] != "Notification Center (osascript)" {
		t.Fatalf("test sent by the fallback = %d %s", rec.Code, rec.Body.String())
	}
}

// A posture sets a notification threshold — until the user chooses
// severities of their own; from then on the choice outlasts the posture.
func TestPostureKeepsAChosenSeverityList(t *testing.T) {
	dir := t.TempDir()
	s := &Server{store: newTestStore(t), dataDir: dir}
	s.rules.Store(LoadRules(dir))
	post := func(posture string) {
		req := httptest.NewRequest("POST", "/api/posture", strings.NewReader(`{"posture": "`+posture+`"}`))
		rec := httptest.NewRecorder()
		s.handleRoot(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("posture %s = %d %s", posture, rec.Code, rec.Body.String())
		}
	}
	sevs := func() []string { return s.rules.Load().Notify.Severities }

	post("strict")
	if !slices.Equal(sevs(), []string{SevCritical, SevHigh, SevMedium, SevLow}) {
		t.Fatalf("strict with the posture's own set = %q, want low and above", sevs())
	}
	post("balanced")
	if !slices.Equal(sevs(), []string{SevCritical, SevHigh, SevMedium}) {
		t.Fatalf("balanced with the posture's own set = %q, want medium and above", sevs())
	}
	req := httptest.NewRequest("POST", "/api/notify", strings.NewReader(`{"severities": ["critical"]}`))
	rec := httptest.NewRecorder()
	s.handleRoot(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("choice = %d %s", rec.Code, rec.Body.String())
	}
	post("strict")
	if !slices.Equal(sevs(), []string{SevCritical}) {
		t.Fatalf("the posture took the user's choice away: %q", sevs())
	}
}

// Notifications must never fire when pop-ups are off, when no severity is
// ticked (empty Severities slice), or while muted — while alerts still record.
func TestNotifyGateRespectsDesktopSeveritiesAndMute(t *testing.T) {
	future := float64(time.Now().Add(30*time.Minute).UnixNano()) / 1e9
	past := float64(time.Now().Add(-5*time.Minute).UnixNano()) / 1e9

	cases := []struct {
		name string
		n    *Notify
		sev  string
		want bool
	}{
		{"nil notify", nil, SevHigh, false},
		{"desktop off", &Notify{Desktop: false, Severities: []string{SevHigh}}, SevHigh, false},
		{"empty severities means none", &Notify{Desktop: true, Severities: []string{}}, SevCritical, false},
		{"unselected severity", &Notify{Desktop: true, Severities: []string{SevCritical}}, SevHigh, false},
		{"muted even with desktop and severity on", &Notify{Desktop: true, Severities: []string{SevHigh}, MuteUntil: future}, SevHigh, false},
		{"all three disabled together", &Notify{Desktop: false, Severities: []string{}, MuteUntil: future}, SevHigh, false},
		{"expired mute with desktop and severity on", &Notify{Desktop: true, Severities: []string{SevHigh}, MuteUntil: past}, SevHigh, true},
	}
	for _, tc := range cases {
		if got := tc.n.ShouldToast(tc.sev); got != tc.want {
			t.Errorf("%s: ShouldToast(%q) = %v, want %v", tc.name, tc.sev, got, tc.want)
		}
	}

	// Webhook gate mirrors severity + mute window.
	if (&Notify{WebhookURL: "http://127.0.0.1:1", Severities: []string{}}).ShouldWebhook(SevHigh) {
		t.Error("ShouldWebhook must be false when no severity is chosen")
	}
	if (&Notify{WebhookURL: "http://127.0.0.1:1", Severities: []string{SevHigh}, MuteUntil: future}).ShouldWebhook(SevHigh) {
		t.Error("ShouldWebhook must be false while muted")
	}

	// Engine.dispatch must record alerts without calling notifyUser when gated.
	store := newTestStore(t)
	e := &Engine{store: store}
	var toasts []string
	old := notifyUser
	notifyUser = func(a *Alert, sound bool) { toasts = append(toasts, a.Title) }
	t.Cleanup(func() { notifyUser = old })

	// 1) Empty severities, desktop off, muted (matches Settings UI "nothing sent" + muted).
	rules := DefaultRules()
	rules.Notify = Notify{Desktop: false, Sound: false, Severities: []string{}, MuteUntil: future}
	e.rules.Store(rules)
	e.dispatch([]Finding{{
		Check: "ports", Severity: SevHigh,
		Title: "Network-reachable System (SMB / NetBIOS) on tcp/445",
		Fingerprint: "gate-1",
	}})
	if len(toasts) != 0 {
		t.Fatalf("expected 0 toasts when disabled/empty/muted, got %q", toasts)
	}
	if len(store.Alerts(0, "")) != 1 {
		t.Fatalf("expected 1 recorded alert, got %d", len(store.Alerts(0, "")))
	}

	// 2) Desktop on, empty severities: must still not toast.
	rules = DefaultRules()
	rules.Notify = Notify{Desktop: true, Severities: []string{}}
	e.rules.Store(rules)
	e.dispatch([]Finding{{Check: "ports", Severity: SevCritical, Title: "crit", Fingerprint: "gate-2"}})
	if len(toasts) != 0 || len(store.Alerts(0, "")) != 2 {
		t.Fatalf("empty severities toasted=%q alerts=%d", toasts, len(store.Alerts(0, "")))
	}

	// 3) Desktop on + severity chosen, but muted: must still not toast.
	rules = DefaultRules()
	rules.Notify = Notify{Desktop: true, Severities: []string{SevHigh}, MuteUntil: future}
	e.rules.Store(rules)
	e.dispatch([]Finding{{Check: "ports", Severity: SevHigh, Title: "muted high", Fingerprint: "gate-3"}})
	if len(toasts) != 0 || len(store.Alerts(0, "")) != 3 {
		t.Fatalf("muted toasted=%q alerts=%d", toasts, len(store.Alerts(0, "")))
	}

	// 4) Unmuted + desktop on + severity chosen: must toast once.
	rules = DefaultRules()
	rules.Notify = Notify{Desktop: true, Severities: []string{SevHigh}}
	e.rules.Store(rules)
	e.dispatch([]Finding{{Check: "ports", Severity: SevHigh, Title: "allowed high", Fingerprint: "gate-4"}})
	if !slices.Equal(toasts, []string{"allowed high"}) {
		t.Fatalf("expected 1 toast for allowed high, got %q", toasts)
	}
}

// Saving desktop=false, severities=[], and mute_minutes=30 via /api/notify
// immediately stops Engine.dispatch from firing toasts while still recording alerts.
func TestNotifyAPISilencesEngineDispatch(t *testing.T) {
	dir := t.TempDir()
	store := newTestStore(t)
	e := &Engine{store: store}
	rules := LoadRules(dir)
	e.rules.Store(rules)
	s := &Server{engine: e, store: store, dataDir: dir}
	s.rules.Store(rules)

	var toasts int
	old := notifyUser
	notifyUser = func(a *Alert, sound bool) { toasts++ }
	t.Cleanup(func() { notifyUser = old })

	req := httptest.NewRequest("POST", "/api/notify",
		strings.NewReader(`{"desktop": false, "sound": false, "severities": [], "mute_minutes": 30}`))
	rec := httptest.NewRecorder()
	s.handleRoot(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/notify = %d %s", rec.Code, rec.Body.String())
	}

	e.dispatch([]Finding{{
		Check: "ports", Severity: SevHigh,
		Title: "Network-reachable System (SMB / NetBIOS) on tcp/445",
		Fingerprint: "api-gate-1",
	}})
	if toasts != 0 {
		t.Fatalf("toasts = %d, want 0 after /api/notify disabled + empty + muted", toasts)
	}
	if len(store.Alerts(0, "")) != 1 {
		t.Fatalf("alerts = %d, want 1 recorded", len(store.Alerts(0, "")))
	}
}

func mustRead(t *testing.T, dir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "rules.user.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
