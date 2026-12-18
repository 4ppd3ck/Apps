package main

// Rules — default detection configuration, merged with the user's
// rules.user.json. Everything is plain data so the dashboard can edit it.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type Rules struct {
	MonitorURL string `json:"wtower_url"`
	// IntelURL is the wGrid base URL (optional known-IP companion app).
	// IntelMatch decides what happens when an endpoint resolves to a known
	// provider: "label" (record at info, labelled — never notifies),
	// "suppress" (never alert at all), "autoack" (alert lands pre-acked),
	// "off" (ignore wGrid entirely).
	IntelURL       string `json:"wgrid_url"`
	intelURLCustom bool
	IntelMatch     string `json:"wgrid_match"`
	TickSeconds int    `json:"tick_seconds"`
	SlowMinutes int    `json:"slow_minutes"`
	// FixedTicks disables power-adaptive scanning: when false (default) the
	// fast/slow ticks stretch ×3 on battery and ×5 in Low Power Mode, so a
	// laptop unplugged stops burning charge on 15-second scans.
	FixedTicks     bool     `json:"fixed_ticks"`
	LearnMinutes   int      `json:"learn_minutes"`
	Notify         Notify   `json:"notify"`
	BadPorts       []int    `json:"bad_ports"`
	TrustedCIDRs   []string `json:"trusted_cidrs"`
	SensitivePaths []string `json:"sensitive_paths"`
	// PasswordManagerPaths marks password-manager data (added to the
	// sensitive-path matching with its own "password manager" label).
	PasswordManagerPaths []string `json:"password_manager_paths"`
	QuietApps            []string `json:"quiet_apps"`
	// WatchPaths are folders and files the user asked to be told about: any
	// application touching one alerts, connection or not. Kept as entered;
	// watchMatch is the same list ready for matching (see watchForms).
	WatchPaths       []string `json:"watch_paths"`
	watchReady       bool
	watchMatch       []watchForm
	Resources        ResourceConfig     `json:"resources"`
	NewEndpointBurst     int      `json:"new_endpoint_burst"`
	ProcessAllow         []string           `json:"process_allowlist"`
	ProcessBad           []string           `json:"process_bad_names"`
	BadTCCClient         []string           `json:"tcc_bad_clients"`
	AutoResponse         AutoResponseConfig `json:"auto_response"`
}

// ResourceConfig is the CPU/memory alert threshold (Resources tab): a
// process sustaining more than CpuPct percent of a core, or holding more
// than MemMB resident, alerts at Medium on the second consecutive scan.
// Either threshold alone may be 0 (off); Enabled turns the pair off.
type ResourceConfig struct {
	Enabled bool    `json:"enabled"`
	CpuPct  float64 `json:"cpu_pct"`
	MemMB   float64 `json:"mem_mb"`
}

// AutoResponseConfig governs wHawk's automated remediation via wTower.
// Enabled=false runs in dry-run ("alert_only") mode; actions are block_ip,
// block_dns, or alert_only, with safety guardrails for quiet_apps, loopback,
// and wGrid known-good providers.
type AutoResponseConfig struct {
	Enabled       bool              `json:"enabled"`
	DefaultTTL    string            `json:"default_ttl"`
	ByCheck       map[string]string `json:"by_check"`
	BySeverity    map[string]string `json:"by_severity"`
	OverrideIntel bool              `json:"override_intel"`
}

type Notify struct {
	// Desktop and Sound switch wHawk's own pop-ups (the OS notification)
	// and their sound. They are sent by wHawk's process, so they work the
	// same inside the launcher and standalone.
	Desktop bool `json:"desktop"`
	Sound   bool `json:"sound"`
	// MinSeverity is the older "this and above" threshold. Severities
	// decides when set; it only stands for a rules file that predates it.
	MinSeverity string `json:"min_severity"`
	// Severities are the ones the user is told about, each named: pop-ups
	// and webhooks both follow it. Any combination is allowed, and an empty
	// list tells about nothing. Only a rules set with no list at all (one
	// written before the list existed) falls back to MinSeverity.
	Severities []string `json:"severities"`
	// WebhookURL delivers alerts out-of-band (GUI compromise / headless box).
	// Formats: "json" (generic POST), "ntfy" (plain-text body), "telegram"
	// (bot API message; needs WebhookChatID).
	WebhookURL    string `json:"webhook_url"`
	WebhookFormat string `json:"webhook_format"`
	WebhookChatID string `json:"webhook_chat_id"`
	// MuteUntil is a unix timestamp: until then every notification (pop-up
	// and webhook alike) is silenced — the "I'm about to cause alerts
	// myself" snooze. Alerts still record and show on the board. 0 = on.
	MuteUntil float64 `json:"mute_until"`
}

// NotifySeverities lists what a user can choose to be told about, most
// urgent first — the page's checkboxes and the order of any list of them.
var NotifySeverities = []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

// cleanSeverities keeps the known names, most urgent first, once each.
func cleanSeverities(in []string) []string {
	picked := map[string]bool{}
	for _, s := range in {
		if knownSeverity(s) {
			picked[s] = true
		}
	}
	out := []string{}
	for _, s := range NotifySeverities {
		if picked[s] {
			out = append(out, s)
		}
	}
	return out
}

func knownSeverity(s string) bool { return slices.Contains(NotifySeverities, s) }

// severitiesAbove is the list a min_severity threshold stood for: that
// severity and every more urgent one (info never notified under it). A
// name that is not a severity stands for nothing.
func severitiesAbove(min string) []string {
	out := []string{}
	if !knownSeverity(min) {
		return out
	}
	for _, s := range NotifySeverities {
		if s != SevInfo && SevGE(s, min) {
			out = append(out, s)
		}
	}
	return out
}

// minSeverityOf is the threshold a list amounts to: its least urgent member.
// "info" when only info is chosen, so nothing above it is implied.
func minSeverityOf(sevs []string) string {
	min := ""
	for _, s := range sevs {
		if min == "" || !SevGE(s, min) {
			min = s
		}
	}
	return min
}

// Notifies reports whether an alert of this severity is told to the user —
// the pop-up and the webhook both ask here. A list decides exactly as it
// stands, an empty one included (nothing is told); only a rules set with no
// list at all keeps the older threshold.
func (n *Notify) Notifies(sev string) bool {
	if n == nil {
		return false
	}
	if n.Severities != nil {
		return slices.Contains(n.Severities, sev)
	}
	return sev != SevInfo && SevGE(sev, orDefault(n.MinSeverity, SevMedium))
}

// MutedAt reports whether notifications are snoozed at unix time now.
func (n *Notify) MutedAt(now float64) bool {
	return n != nil && n.MuteUntil > 0 && now < n.MuteUntil
}

// MutedNow is MutedAt at the current time.
func (n *Notify) MutedNow() bool {
	return n.MutedAt(float64(time.Now().UnixNano()) / 1e9)
}

// ShouldToast reports whether a desktop notification may be shown for sev:
// pop-ups enabled, sev chosen, and not muted.
func (n *Notify) ShouldToast(sev string) bool {
	return n != nil && n.Desktop && n.Notifies(sev) && !n.MutedNow()
}

// ShouldWebhook reports whether a webhook notification may be sent for sev:
// webhook configured, sev chosen, and not muted.
func (n *Notify) ShouldWebhook(sev string) bool {
	return n != nil && n.WebhookURL != "" && n.Notifies(sev) && !n.MutedNow()
}

// PostureMode classifies the current rules into one of three presets:
// "monitor" (dry-run), "balanced" (critical auto-block, 1h TTL), or "strict"
// (critical+high auto-block, 24h TTL, low+ notifications).
func (r *Rules) PostureMode() string {
	if r == nil || !r.AutoResponse.Enabled {
		return "monitor"
	}
	if strings.EqualFold(r.AutoResponse.BySeverity["high"], "block_ip") {
		return "strict"
	}
	return "balanced"
}

func DefaultRules() *Rules {
	return &Rules{
		MonitorURL:   "http://127.0.0.1:8765",
		IntelURL:     "http://127.0.0.1:24504",
		IntelMatch:   "label",
		TickSeconds:  15,
		SlowMinutes:  5,
		LearnMinutes: 120,
		AutoResponse: AutoResponseConfig{
			Enabled:    false, // dry-run by default
			DefaultTTL: "1h",
			ByCheck:    map[string]string{},
			BySeverity: map[string]string{
				"critical": "block_ip",
				"high":     "alert_only",
				"medium":   "alert_only",
				"low":      "alert_only",
			},
		},
		Notify: Notify{
			Desktop:     true,
			Sound:       true,
			MinSeverity: "medium",
			Severities:  []string{SevCritical, SevHigh, SevMedium},
		},
		// Remote-access / tunneller / C2 listener ports. The owning process
		// is always checked against the allowlist before alerting.
		BadPorts: []int{
			4444, 4445, 5555, 5556, // metasploit /meterpreter, five5
			12345, 12346, // NetBus
			31337, 31338, // Back Orifice, elite
			9001, 9002, // common reverse-shell / tunnel
			8888, 8081, // ngrok/chisel style tunnels (checked vs allowlist)
			5900, 5901, 5902, 5903, // VNC family
			3389,                    // RDP listener (flag unless allowlisted)
			14147,                   // FileZilla ftp admin
			7626, 40745, 5550, 6670, // legacy RATs (DeepThroat, SubSeven…)
		},
		// Networks that are "internal" — outbound there is not rogue.
		// Anything else public is watched; feeds can extend this.
		TrustedCIDRs: []string{
			"127.0.0.0/8", "::1/128",
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // RFC1918 LAN
			"169.254.0.0/16", "fe80::/10", // link-local
			"224.0.0.0/4", "ff00::/8", // multicast
			"255.255.255.255/32",
		},
		// Paths whose access by a networked process is suspicious.
		SensitivePaths: []string{
			".ssh", ".gnupg", ".aws", ".kube", ".docker",
			"keychain-db", "/keychains/", "wallet", "keystore",
			"password", "credential", "cookie", "login data",
			"browser\\ data", "cookies.sqlite",
		},
		// Password-manager data/stores — the Live Access check reports any
		// process outside the manager family holding these open. Checked
		// before sensitive_paths, so keychains classify here.
		PasswordManagerPaths: []string{
			"1password", "bitwarden", "lastpass", "keepass", ".kdbx",
			".password-store", "password-store", "dashlane", "enpass",
			"kwallet", "gnome-keyring", "login.keyring", "user.keyring",
			"keyrings", "pwsafe", "apple passwords",
			// actual keychain store files — deliberately narrow, so a file
			// that merely lives in an app named "Keychain …" (localisation
			// tables etc.) is not a store hit
			"keychain-2", "keychain.db", ".keychain", "/keychains/",
		},
		// Known-good names that may legitimately hold these ports/abilities.
		ProcessAllow: []string{
			"sshd", "svnserv", "teamviewer", "anydesk", "rustdesk",
			"remotedesktop", "screensharingd", "vncserver", "splashdesktop",
			"ngrok", "cloudflared", "tailscaled", "wireguard", "openvpn",
			"com.docker.backend", "vmware", "vmnat", "parallels",
			"spacedesk", "parsec", "moonlight", "sunshine",
		},
		// Endpoint churn is these apps' nature (browsers, updaters) — they
		// are baselined and beacon-tracked but never alert on new_endpoint.
		QuietApps: []string{
			"brave", "chrome", "chromium", "firefox", "safari", "edge",
			"opera", "msedge", "softwareupdated", "mobileassetd",
		},
		NewEndpointBurst: 8,
		Resources: ResourceConfig{
			Enabled: true,
			CpuPct:  80,
			MemMB:   1024,
		},
		// Names that are always worth an alert when seen running. Plain
		// tokens are substrings; wrap one in slashes for regex ("/\bmsf\b/")
		// when it would otherwise swallow innocent names ("msfonts").
		ProcessBad: []string{
			"mimikatz", "meterpreter", "msfvenom", "msfconsole",
			"netcat", "ncat", "nc.exe", "cryptcat", "pwncat",
			"darkcomet", "njrat", "njworm", "remcos", "quasar", "venomrat",
			"asyncrat", "sharprat", "nano rat",
			"keylogger", "keylog", "logkeys", "kidlogger", "refog",
			"spytech", "actual spy",
			"chisel", "revshell", "shellcode", "cobaltstrike", "sliver",
			"beacon.exe", "empirestage",
		},
		// TCC clients (macOS) that are known-noisy when granted these
		// services; anything else new gets flagged by baseline diffing.
		BadTCCClient: []string{
			"unknown", "python", "osascript", "spectacle", "switchresx",
		},
	}
}

// cleanWatchPaths is watch_paths as entered — trimmed, blanks dropped, the
// entries every process would trip ("/", a volume root such as C:\, "." and
// the home folder) refused, repeats folded (also a second spelling or
// separator form of the same path).
func cleanWatchPaths(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	home, _ := os.UserHomeDir()
	homeKey := ""
	if home != "" {
		homeKey = strings.TrimSuffix(normWatch(filepath.Clean(home)), "/")
	}
	out := []string{}
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		expanded := filepath.Clean(expandWatch(p))
		if isRootPath(expanded) {
			continue
		}
		low := strings.TrimSuffix(normWatch(expanded), "/")
		if low == "" || low == "." || (homeKey != "" && low == homeKey) || seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, p)
	}
	return out
}

// normWatch is a path as the watch list compares paths: in lower case and
// with every separator a "/". Windows spells one folder with "\" (and tools
// there mix both separators in a single path); the other systems never use
// "\" as a separator, so the one form serves everywhere.
func normWatch(p string) string {
	return strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
}

// isRootPath reports a path that covers a whole file system: "/" on the
// Unix systems; on Windows a volume's root (C:\) or the bare drive letter
// (C:, which Windows reads as the current folder on that drive).
func isRootPath(clean string) bool {
	if dir := filepath.Dir(clean); dir == clean {
		return true
	}
	vol := strings.ToLower(filepath.VolumeName(clean))
	return vol != "" && strings.TrimSuffix(normWatch(clean), "/") == vol
}

// watchForm is one watch_paths entry ready for matching: the path as the
// user typed it, and the spellings open files are reported under.
type watchForm struct {
	match   string
	display string
}

// resolveWatchPaths pairs each cleaned entry with every spelling an open
// file can carry for it: "~" expanded, case folded and separators
// normalized (see normWatch), plus the symlink-resolved form when it
// differs (/tmp is /private/tmp on macOS — a typed path and lsof's report
// can each arrive as either).
func resolveWatchPaths(in []string) []watchForm {
	if len(in) == 0 {
		return nil
	}
	out := []watchForm{}
	for _, p := range in {
		expanded := filepath.Clean(expandWatch(p))
		matchs := []string{normWatch(expanded)}
		if resolved, err := filepath.EvalSymlinks(expanded); err == nil {
			if low := normWatch(resolved); low != matchs[0] {
				matchs = append(matchs, low)
			}
		}
		for _, m := range matchs {
			out = append(out, watchForm{match: strings.TrimSuffix(m, "/"), display: p})
		}
	}
	return out
}

// expandWatch resolves a leading "~" to the home folder: "~", "~/…", and —
// where users type it that way, on Windows — "~\…". Anything else is a
// literal path ("~nick/…" included).
func expandWatch(p string) string {
	rest, ok := strings.CutPrefix(p, "~")
	if !ok || (rest != "" && rest[0] != '/' && !(runtime.GOOS == "windows" && rest[0] == '\\')) {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, rest)
	}
	return p
}

// watchForms lists watch_paths ready for matching. LoadRules makes them once
// per rule set; anything else (DefaultRules with WatchPaths set afterwards,
// tests) resolves its own.
func (r *Rules) watchForms() []watchForm {
	if r == nil {
		return nil
	}
	if r.watchReady {
		return r.watchMatch
	}
	return resolveWatchPaths(cleanWatchPaths(r.WatchPaths))
}

// LoadRules reads rules.user.json if present and overlays it on the defaults.
// Missing fields keep the default, so the file can stay minimal.
func LoadRules(dataDir string) *Rules {
	r := DefaultRules()
	raw, err := os.ReadFile(filepath.Join(dataDir, "rules.user.json"))
	if err != nil {
		return r
	}
	overlay := &Rules{}
	if err := json.Unmarshal(raw, overlay); err != nil {
		return r
	}
	if overlay.MonitorURL != "" {
		r.MonitorURL = strings.TrimRight(overlay.MonitorURL, "/")
	}
	if overlay.IntelURL != "" {
		r.IntelURL = strings.TrimRight(overlay.IntelURL, "/")
		r.intelURLCustom = true
	}
	switch overlay.IntelMatch {
	case "label", "suppress", "autoack", "off":
		r.IntelMatch = overlay.IntelMatch
	case "":
		// keep default
	default:
		r.IntelMatch = "off" // unknown mode: fail safe, never silence
	}
	if overlay.TickSeconds > 0 {
		r.TickSeconds = overlay.TickSeconds
	}
	if overlay.SlowMinutes > 0 {
		r.SlowMinutes = overlay.SlowMinutes
	}
	if overlay.FixedTicks {
		r.FixedTicks = true
	}
	// a name that is not a severity is ignored rather than left to match
	// nothing (which would silently turn every notification off)
	if knownSeverity(overlay.Notify.MinSeverity) {
		r.Notify.MinSeverity = overlay.Notify.MinSeverity
	}
	// explicit false must win: decode the notify block a second time with
	// pointers so "desktop": false actually turns desktop notifications off
	// (a plain bool cannot distinguish "absent" from "false"). The severity
	// list is a pointer for the same reason: an empty list is "none of
	// them", not "nothing said".
	var notifyOverlay struct {
		Notify struct {
			Desktop    *bool     `json:"desktop"`
			Sound      *bool     `json:"sound"`
			Severities *[]string `json:"severities"`
			MuteUntil  *float64  `json:"mute_until"`
		} `json:"notify"`
	}
	if json.Unmarshal(raw, &notifyOverlay) == nil {
		if notifyOverlay.Notify.Desktop != nil {
			r.Notify.Desktop = *notifyOverlay.Notify.Desktop
		}
		if notifyOverlay.Notify.Sound != nil {
			r.Notify.Sound = *notifyOverlay.Notify.Sound
		}
		if notifyOverlay.Notify.MuteUntil != nil {
			r.Notify.MuteUntil = *notifyOverlay.Notify.MuteUntil
		}
		// the list decides when the file has one; a file that only names
		// the older threshold gets the list that threshold stood for
		switch {
		case notifyOverlay.Notify.Severities != nil:
			r.Notify.Severities = cleanSeverities(*notifyOverlay.Notify.Severities)
		case knownSeverity(overlay.Notify.MinSeverity):
			r.Notify.Severities = severitiesAbove(overlay.Notify.MinSeverity)
		}
	}
	if overlay.Notify.WebhookURL != "" {
		r.Notify.WebhookURL = overlay.Notify.WebhookURL
		if overlay.Notify.WebhookFormat != "" {
			r.Notify.WebhookFormat = overlay.Notify.WebhookFormat
		}
		if overlay.Notify.WebhookChatID != "" {
			r.Notify.WebhookChatID = overlay.Notify.WebhookChatID
		}
	}
	if overlay.LearnMinutes > 0 {
		r.LearnMinutes = overlay.LearnMinutes
	}
	if overlay.AutoResponse.Enabled {
		r.AutoResponse.Enabled = true
	}
	if overlay.AutoResponse.OverrideIntel {
		r.AutoResponse.OverrideIntel = true
	}
	if overlay.AutoResponse.DefaultTTL != "" {
		r.AutoResponse.DefaultTTL = overlay.AutoResponse.DefaultTTL
	}
	for k, v := range overlay.AutoResponse.ByCheck {
		if r.AutoResponse.ByCheck == nil {
			r.AutoResponse.ByCheck = map[string]string{}
		}
		r.AutoResponse.ByCheck[k] = v
	}
	for k, v := range overlay.AutoResponse.BySeverity {
		if r.AutoResponse.BySeverity == nil {
			r.AutoResponse.BySeverity = map[string]string{}
		}
		r.AutoResponse.BySeverity[k] = v
	}
	if len(overlay.BadPorts) > 0 {
		r.BadPorts = overlay.BadPorts
	}
	if len(overlay.TrustedCIDRs) > 0 {
		r.TrustedCIDRs = overlay.TrustedCIDRs
	}
	if len(overlay.SensitivePaths) > 0 {
		r.SensitivePaths = overlay.SensitivePaths
	}
	if len(overlay.PasswordManagerPaths) > 0 {
		r.PasswordManagerPaths = overlay.PasswordManagerPaths
	}
	if len(overlay.ProcessAllow) > 0 {
		r.ProcessAllow = overlay.ProcessAllow
	}
	if len(overlay.QuietApps) > 0 {
		r.QuietApps = overlay.QuietApps
	}
	if overlay.NewEndpointBurst > 0 {
		r.NewEndpointBurst = overlay.NewEndpointBurst
	}
	if len(overlay.ProcessBad) > 0 {
		r.ProcessBad = overlay.ProcessBad
	}
	if len(overlay.BadTCCClient) > 0 {
		r.BadTCCClient = overlay.BadTCCClient
	}
	if overlay.Resources.CpuPct > 0 {
		r.Resources.CpuPct = overlay.Resources.CpuPct
	}
	if overlay.Resources.MemMB > 0 {
		r.Resources.MemMB = overlay.Resources.MemMB
	}
	// explicit false must win for Enabled, like the notify switches
	var resOverlay struct {
		Resources struct {
			Enabled *bool `json:"enabled"`
		} `json:"resources"`
	}
	if json.Unmarshal(raw, &resOverlay) == nil && resOverlay.Resources.Enabled != nil {
		r.Resources.Enabled = *resOverlay.Resources.Enabled
	}
	if len(overlay.WatchPaths) > 0 {
		r.WatchPaths = cleanWatchPaths(overlay.WatchPaths)
	}
	r.watchMatch = resolveWatchPaths(r.WatchPaths)
	r.watchReady = true
	return r
}
