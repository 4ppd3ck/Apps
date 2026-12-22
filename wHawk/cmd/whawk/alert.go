package main

// Alert delivery: SSE hub for the dashboard + OS desktop notifications.
// Every OS path is a best-effort exec of the platform's native notifier.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Hub fans out JSON payloads to SSE subscribers.
type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) Subscribe() chan []byte {
	ch := make(chan []byte, 32)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *Hub) Broadcast(payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- raw:
		default: // slow client: drop rather than block the engine
		}
	}
}

// NotifyWebhook posts an alert out-of-band. Formats:
//
//	json     — POST {"severity","title","detail","check","ts"} (generic)
//	ntfy     — POST body as plain text, Title header (ntfy.sh self-host ok)
//	telegram — bot API sendMessage to chat id (needs webhook_chat_id)
//
// Fire-and-forget with a short timeout; failure never blocks the engine.
func NotifyWebhook(a *Alert, rules *Notify) {
	if a == nil || !rules.ShouldWebhook(a.Severity) {
		return
	}
	format := rules.WebhookFormat
	if format == "" {
		format = "json"
	}
	var body io.Reader
	postURL := rules.WebhookURL
	ct := "application/json"
	switch strings.ToLower(format) {
	case "ntfy":
		body = strings.NewReader(fmt.Sprintf("%s\n%s", a.Title, a.Detail))
		// headers via a custom request below
	case "telegram":
		postURL = strings.TrimRight(rules.WebhookURL, "/") +
			"?chat_id=" + url.QueryEscape(rules.WebhookChatID)
		payload, _ := json.Marshal(map[string]string{
			"chat_id": rules.WebhookChatID,
			"text": fmt.Sprintf("🚨 wHawk %s: %s — %s",
				strings.ToUpper(a.Severity), a.Title, a.Detail),
		})
		body = bytes.NewReader(payload)
	default: // json
		payload, _ := json.Marshal(map[string]any{
			"severity": a.Severity, "title": a.Title, "detail": a.Detail,
			"check": a.Check, "ts": a.Ts, "count": a.Count,
		})
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(http.MethodPost, postURL, body)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", ct)
	if strings.EqualFold(format, "ntfy") {
		req.Header.Set("Title", "wHawk "+strings.ToUpper(a.Severity)+": "+a.Title)
		req.Header.Set("Priority", sevPriority(a.Severity))
		req.Header.Set("Tags", "rotating_light")
	}
	go func() {
		client := &http.Client{Timeout: 6 * time.Second}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func sevPriority(sev string) string {
	switch sev {
	case SevCritical, SevHigh:
		return "high"
	case SevMedium:
		return "default"
	default:
		return "low"
	}
}

// NotifyURL is the dashboard's base URL, set by main once the serve address
// is known. On macOS, a terminal-notifier notification opens it when clicked
// (landing on the Watchdog tab); empty means no click action is offered.
var NotifyURL string

// NotifyFocusURL is AppDeck's /api/tab/open?id=... URL when wHawk runs under
// AppDeck. When set, clicking a terminal-notifier toast brings AppDeck to the
// front and focuses the existing wHawk tab instead of opening a browser tab.
var NotifyFocusURL string

// lookPath is exec.LookPath, indirected for tests.
var lookPath = exec.LookPath

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// terminalNotifierCmd is the toast of terminal-notifier, where it is
// installed: its -execute/-open flag makes clicking the toast focus the
// existing AppDeck tab or open the dashboard. nil when it is not.
func terminalNotifierCmd(title, body string, sound bool) *exec.Cmd {
	tn, err := lookPath("terminal-notifier")
	if err != nil {
		return nil
	}
	args := []string{"-title", title, "-message", body}
	if NotifyFocusURL != "" {
		cmdStr := fmt.Sprintf("curl -sf --max-time 2 %s >/dev/null 2>&1", shellQuote(NotifyFocusURL))
		if NotifyURL != "" {
			cmdStr += fmt.Sprintf(" || open %s", shellQuote(NotifyURL))
		}
		args = append(args, "-execute", cmdStr)
	} else if NotifyURL != "" {
		args = append(args, "-open", NotifyURL)
	}
	if sound {
		args = append(args, "-sound", "Soso")
	}
	return exec.Command(tn, args...)
}

// osascriptNotifyCmd asks Notification Center through AppleScript. Plain
// osascript toasts are attributed to Script Editor by macOS — clicking one
// opens Script Editor, and display notification offers no way to change
// that — so terminal-notifier is preferred where it is allowed.
func osascriptNotifyCmd(title, body string, sound bool) *exec.Cmd {
	script := fmt.Sprintf("display notification %s with title %s",
		appleQuote(body), appleQuote(title))
	if sound {
		script += ` sound name "Soso"`
	}
	return exec.Command("osascript", "-e", script)
}

// appleQuote is a string as AppleScript writes it: backslashes and double
// quotes escaped, nothing else touched.
func appleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// notifyCandidate is one tool that can show the pop-up.
type notifyCandidate struct {
	name string
	cmd  *exec.Cmd
}

// notifyPlan is how one pop-up reaches the user on a given system: the
// tools to try in order of preference — the first that exits cleanly
// shows it — and, where a tool cannot make a sound of its own, a command
// that plays one after it.
type notifyPlan struct {
	// candidates in order; empty when the system has none.
	candidates []notifyCandidate
	// sound plays after the pop-up when the tool has no sound option.
	sound *exec.Cmd
}

// name is the tool tried first — what the page shows as "shown with".
func (p notifyPlan) name() string {
	if len(p.candidates) == 0 {
		return ""
	}
	return p.candidates[0].name
}

// oneLine folds a text into the single line a toast holds.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// isUrgentSev: critical and high pop-ups stay until they are dealt with
// where the notifier can be told so.
func isUrgentSev(sev string) bool { return sev == SevCritical || sev == SevHigh }

// buildNotifyPlan is the pop-up for one system. goos is a parameter so the
// plan of every platform can be built — and tested — anywhere.
func buildNotifyPlan(goos, title, body string, sound, urgent bool) notifyPlan {
	title, body = oneLine(title), oneLine(body)
	switch goos {
	case "darwin":
		// terminal-notifier first where it is installed; Notification Center
		// behind it — always there, and the road taken when the user has
		// turned terminal-notifier's notifications off (it says so, and
		// exits with a status)
		var plan notifyPlan
		if cmd := terminalNotifierCmd(title, body, sound); cmd != nil {
			plan.candidates = append(plan.candidates, notifyCandidate{"terminal-notifier", cmd})
		}
		plan.candidates = append(plan.candidates,
			notifyCandidate{"Notification Center (osascript)", osascriptNotifyCmd(title, body, sound)})
		return plan
	case "linux", "freebsd", "openbsd", "netbsd":
		return unixNotifyPlan(goos, title, body, sound, urgent)
	case "windows":
		return windowsNotifyPlan(title, body, sound, urgent)
	}
	return notifyPlan{}
}

// unixNotifyPlan: the desktop notifiers of the Unix world in order of
// preference. notify-send (libnotify) is on nearly every desktop; the rest
// are what a bare system still has, each a small dialog rather than a toast.
func unixNotifyPlan(goos, title, body string, sound, urgent bool) notifyPlan {
	urgency := "normal"
	if urgent {
		urgency = "critical" // stays on screen until it is dismissed
	}
	type tool struct {
		name string
		args func() []string
	}
	tools := []tool{
		{"notify-send", func() []string {
			args := []string{"-a", "wHawk", "-u", urgency}
			if sound {
				// the freedesktop hint; desktops that play sounds honour it
				args = append(args, "-h", "string:sound-name:message-new-instant")
			}
			return append(args, title, body)
		}},
		{"zenity", func() []string {
			return []string{"--notification", "--text=" + title + ": " + body}
		}},
		{"kdialog", func() []string {
			return []string{"--title", title, "--passivepopup", body, "8"}
		}},
		{"xmessage", func() []string {
			return []string{"-center", "-timeout", "8", title + ": " + body}
		}},
	}
	plan := notifyPlan{}
	for _, t := range tools {
		path, err := lookPath(t.name)
		if err != nil {
			continue
		}
		plan.candidates = append(plan.candidates, notifyCandidate{t.name, exec.Command(path, t.args()...)})
	}
	// notify-send cannot make a sound on most desktops: where the tools for
	// it exist, play the freedesktop theme's "message" sound after it.
	if sound && plan.name() == "notify-send" && goos == "linux" {
		plan.sound = unixSoundCmd()
	}
	return plan
}

// unixSoundCmd plays the desktop theme's message sound, by whichever of the
// usual players is installed; nil where none is.
func unixSoundCmd() *exec.Cmd {
	if c, err := lookPath("canberra-gtk-play"); err == nil {
		return exec.Command(c, "-i", "message-new-instant")
	}
	if p, err := lookPath("paplay"); err == nil {
		for _, f := range []string{
			"/usr/share/sounds/freedesktop/stereo/message.oga",
			"/usr/share/sounds/freedesktop/stereo/complete.oga",
			"/usr/share/sounds/freedesktop/stereo/bell.oga",
		} {
			if st, err := os.Stat(f); err == nil && !st.IsDir() {
				return exec.Command(p, f)
			}
		}
	}
	return nil
}

// windowsNotifyPlan: a toast — the notification Windows shows for apps,
// kept in the notification centre — and behind it a tray balloon, for the
// systems that refuse a toast from a program with no shortcut of its own.
// Both are Windows PowerShell, and the script travels encoded: nothing in
// a title or a body can be read as PowerShell.
func windowsNotifyPlan(title, body string, sound, urgent bool) notifyPlan {
	return notifyPlan{candidates: []notifyCandidate{
		{"Windows toast notification", powershellEncoded(windowsToastScript(title, body, sound))},
		{"Windows tray balloon", powershellEncoded(windowsBalloonScript(title, body, urgent))},
	}}
}

// powershellEncoded runs a script through -EncodedCommand: the script is
// UTF-16 in base64, so quotes, line breaks and non-ASCII text all arrive
// as written and no execution policy applies to it.
func powershellEncoded(script string) *exec.Cmd {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		raw[2*i], raw[2*i+1] = byte(u), byte(u>>8)
	}
	return exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
}

// windowsToastScript shows a toast with Windows' own notification API, as
// Windows PowerShell (5.1, on every Windows 10 and 11) reaches it.
func windowsToastScript(title, body string, sound bool) string {
	audio := `[void]$audio.SetAttribute('silent', 'true')`
	if sound {
		audio = `[void]$audio.SetAttribute('src', 'ms-winsoundevent:Notification.Default')`
	}
	return `$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$text = $xml.GetElementsByTagName('text')
[void]$text.Item(0).AppendChild($xml.CreateTextNode('` + psQuote(title) + `'))
[void]$text.Item(1).AppendChild($xml.CreateTextNode('` + psQuote(body) + `'))
$audio = $xml.CreateElement('audio')
` + audio + `
[void]$xml.DocumentElement.AppendChild($audio)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
`
}

// windowsBalloonScript is the tray balloon behind the toast: a tip on an
// icon in the notification area, shown for ten seconds. The icon has to
// stay while the tip does, so the script waits it out.
func windowsBalloonScript(title, body string, urgent bool) string {
	icon := "Information"
	if urgent {
		icon = "Warning"
	}
	return `$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::` + icon + `
$n.BalloonTipTitle = '` + psQuote(title) + `'
$n.BalloonTipText = '` + psQuote(body) + `'
$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::` + icon + `
$n.Visible = $true
$n.ShowBalloonTip(10000)
Start-Sleep -Seconds 11
$n.Visible = $false
$n.Dispose()
`
}

// notifyTimeout bounds one notifier: a dialog that waits for a click must
// not pin a goroutine and a process for good. A variable for tests.
var notifyTimeout = 45 * time.Second

var errNoNotifier = errors.New("no notification tool found on this system")

// refusal is a tool that was asked and would not: what it printed, for the
// user — terminal-notifier, for one, says when its notifications are turned
// off and how to ask for them again.
type refusal struct {
	Method string `json:"method"`
	Output string `json:"output"`
}

// shown is the outcome of a plan: the tool that carried the pop-up, the
// tools before it that refused and why, and the error when none could.
type shown struct {
	Method  string    `json:"method"`
	Refused []refusal `json:"refused"`
	Err     error     `json:"-"`
}

// show runs a plan: the first candidate that exits cleanly shows the pop-up,
// then the sound plays.
func (p notifyPlan) show() shown {
	out := shown{Refused: []refusal{}}
	for _, c := range p.candidates {
		err, output := runNotifier(c.cmd)
		if err == nil {
			// carried: the refusals before it are history, not a failure
			out.Method, out.Err = c.name, nil
			if p.sound != nil {
				_, _ = runNotifier(p.sound)
			}
			return out
		}
		out.Refused = append(out.Refused, refusal{c.name, output})
		out.Err = err
	}
	if out.Err == nil {
		out.Err = errNoNotifier
	}
	return out
}

// runNotifier runs one tool and returns how it went and what it printed
// (the first notifyOutputCap bytes).
func runNotifier(cmd *exec.Cmd) (error, string) {
	out := &capWriter{max: notifyOutputCap}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return err, ""
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err, out.String()
	case <-time.After(notifyTimeout):
		// it ran but never finished: nothing more to learn from it
		_ = cmd.Process.Kill()
		<-done
		return nil, out.String()
	}
}

// notifyOutputCap bounds what is kept of a tool's output: enough for the
// few lines a refusing notifier prints, never an unbounded buffer.
const notifyOutputCap = 2048

// capWriter keeps the first max bytes written to it.
type capWriter struct {
	buf []byte
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - len(w.buf); room > 0 {
		w.buf = append(w.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (w *capWriter) String() string { return string(w.buf) }

// Notify sends a desktop notification for an alert. Best effort everywhere.
func NotifyAlert(a *Alert, sound bool) {
	title := fmt.Sprintf("🚨 wHawk: %s", strings.ToUpper(a.Severity))
	// the plain-English sentence reads better in a toast than raw detail
	body := fmt.Sprintf("%s — %s", a.Title, a.Detail)
	if a.Plain != "" {
		body = fmt.Sprintf("%s — %s", a.Title, a.Plain)
	}
	if r := []rune(body); len(r) > 180 {
		body = string(r[:180]) + "…"
	}
	plan := buildNotifyPlan(runtime.GOOS, title, body, sound, isUrgentSev(a.Severity))
	if len(plan.candidates) == 0 {
		return
	}
	go func() {
		_ = plan.show()
	}()
}

// notifyUser is the engine's road to NotifyAlert; tests swap it to see
// which alerts were chosen without putting anything on screen.
var notifyUser = NotifyAlert

// sendTestNotification puts one pop-up on screen by the same road the alerts
// take, and reports how it went. A variable, so tests can answer the test
// button without putting anything on screen.
var sendTestNotification = func(sound bool) shown {
	plan := buildNotifyPlan(runtime.GOOS, "wHawk: test notification",
		"Pop-ups from wHawk reach you on this system. The severity choices apply to real alerts.",
		sound, false)
	if len(plan.candidates) == 0 {
		return shown{Refused: []refusal{}, Err: errNoNotifier}
	}
	return plan.show()
}

// notifierInfo describes the pop-up road on this system for the page: the
// tool tried first, the ones behind it, and whether there is any at all.
func notifierInfo() map[string]any {
	plan := buildNotifyPlan(runtime.GOOS, "wHawk", "", false, false)
	also := []string{}
	if len(plan.candidates) > 1 {
		for _, c := range plan.candidates[1:] {
			also = append(also, c.name)
		}
	}
	return map[string]any{"name": plan.name(), "also": also, "available": len(plan.candidates) > 0}
}

func psQuote(s string) string {
	return strings.NewReplacer("'", "''").Replace(s)
}
