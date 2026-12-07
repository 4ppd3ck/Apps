package main

// Live "sensitive access" watch: which apps are holding or attempting
// access to the microphone, camera, password-manager data or sensitive
// files — wHawk's own per-OS primitives, independent of wTower:
//
//   Linux  : /proc/<pid>/fd readlink — V4L2 camera nodes, ALSA capture
//            devices, password stores and sensitive paths open per process
//   macOS  : lsof for open password-manager / sensitive files; TCC
//            last_used_time for per-app camera & microphone use (device
//            holds themselves are not lsof-visible on macOS)
//   Windows: CapabilityAccessManager consent store — per-app webcam and
//            microphone use (in-use-now, last-used timestamp, and denied
//            attempts), packaged apps and classic exes alike
//   BSD    : lsof when installed, fstat otherwise — /dev/video* (webcamd),
//            /dev/dsp* (OSS audio), sensitive paths
//
// Held-device and foreign password-store findings escalate to high when the
// same app also holds an established connection to a public address (same
// fingerprint vocabulary as the monitor-event correlation in exfil.go, so
// the two paths dedupe into one alert instead of two).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	KindCamera          = "camera"
	KindMicrophone      = "microphone"
	KindPasswordManager = "password_manager"
	KindSensitiveFile   = "sensitive_file"
	KindWatched         = "watched" // under a watch_paths entry — alerts on its own
	MaxRecentUseSeconds = 2 * 60 * 60
)

// SensitiveAccess is one app ↔ sensitive-thing observation.
type SensitiveAccess struct {
	App      string  `json:"app"`
	Pid      int     `json:"pid,omitempty"`
	Kind     string  `json:"kind"` // camera | microphone | password_manager | sensitive_file
	Target   string  `json:"target"`
	Detail   string  `json:"detail,omitempty"`
	Source   string  `json:"source"`
	Live     bool    `json:"live"` // held / in use at scan time
	LastUsed float64 `json:"last_used,omitempty"`
	Denied   bool    `json:"denied,omitempty"` // attempting while the OS refuses
	// Exe is the executable the process was loaded from, where the scan
	// can see it (its app bundle on macOS, /proc/<pid>/exe on Linux) — the
	// proof behind the own-data exemption in exemptHolder.
	Exe string `json:"exe,omitempty"`
}

// SensitiveSnapshot is the latest scan result, served at /api/sensitive.
type SensitiveSnapshot struct {
	Platform    string            `json:"platform"`
	ScannedAt   float64           `json:"scanned_at"`
	Access      []SensitiveAccess `json:"access"`
	Unavailable string            `json:"unavailable,omitempty"`
	Notes       []string          `json:"notes,omitempty"`
}

// scanSensitive collects the current sensitive-access state for this OS.
func scanSensitive(rules *Rules) SensitiveSnapshot {
	snap := SensitiveSnapshot{
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		ScannedAt: NowF(), Access: []SensitiveAccess{},
	}
	switch runtime.GOOS {
	case "linux":
		scanProcFDs(&snap, rules)
	case "darwin":
		scanLsofSensitive(&snap, rules)
		scanTCCLastUse(&snap)
		snap.Notes = append(snap.Notes,
			"Camera/microphone device holds are not lsof-visible on macOS; per-app use comes from TCC last-used timestamps (second granularity, macOS 15+) and from wTower's privacy event stream when it is running.",
			"lsof lists this user's processes; other users' and root processes need wHawk's Elevated launch.")
	case "windows":
		scanConsentStore(&snap)
		snap.Notes = append(snap.Notes,
			"Webcam/microphone use comes from the CapabilityAccessManager consent store (classic exes under NonPackaged included).",
			"Windows exposes no supported per-app open-file enumeration; sensitive-file and password-manager access needs wTower file events.")
	case "freebsd", "openbsd", "netbsd":
		snap.Notes = append(snap.Notes,
			"BSD has no central privacy-grant database; detection is open-device/open-file based (lsof, or fstat when lsof is not installed).")
		if !scanLsofSensitive(&snap, rules) {
			scanFstatSensitive(&snap, rules)
		}
	default:
		snap.Unavailable = fmt.Sprintf(
			"sensitive-access scanning is not implemented for %s", runtime.GOOS)
	}
	finalizeAccess(&snap.Access)
	return snap
}

// finalizeAccess collapses duplicate observations and sorts the list the way
// every scan path (local scan, monitor merge) hands it to the API.
func finalizeAccess(access *[]SensitiveAccess) {
	*access = dedupeAccess(*access)
	sort.Slice(*access, func(i, j int) bool {
		if (*access)[i].App != (*access)[j].App {
			return strings.ToLower((*access)[i].App) < strings.ToLower((*access)[j].App)
		}
		return (*access)[i].Kind < (*access)[j].Kind
	})
}

// nameOverlap is the case-insensitive containment match exclusions use:
// either name containing the other counts as the same app ("FaceTime"
// vs "com.apple.FaceTime").
func nameOverlap(a, b string) bool {
	la, lb := strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if la == "" || lb == "" {
		return false
	}
	return la == lb || strings.Contains(la, lb) || strings.Contains(lb, la)
}

// classifySensitivePath maps an open file/device target to a sensitive kind.
// Empty kind means "not interesting". Device-node checks come first so a
// path can never be both a device and a data file.
func classifySensitivePath(path string, rules *Rules) (kind, note string) {
	if path == "" {
		return "", ""
	}
	if !strings.HasPrefix(path, "/") {
		return "", "" // sockets, pipes, TCP rows, non-POSIX text
	}
	ls := strings.ToLower(path)
	switch {
	case strings.HasPrefix(ls, "/dev/video") || strings.HasPrefix(ls, "/dev/v4l"):
		return KindCamera, "V4L2 video capture device open"
	case strings.HasPrefix(ls, "/dev/snd/pcm") && strings.HasSuffix(ls, "c"):
		return KindMicrophone, "ALSA PCM capture device open"
	case strings.HasPrefix(ls, "/dev/dsp") || strings.HasPrefix(ls, "/dev/audio"):
		return KindMicrophone, "OSS audio capture device open"
	}
	data := dataPath(path)
	if StrHasAny(data, rules.PasswordManagerPaths) {
		return KindPasswordManager, "password-manager data/store"
	}
	// a path the user named outranks the generic list: it alerts with or
	// without a connection, so it must not land in the list-only bucket
	if i := watchedIndex(path, rules); i >= 0 {
		return KindWatched, "inside watch_paths entry " + watchDisplay(rules, i)
	}
	if StrHasAny(data, rules.SensitivePaths) {
		return KindSensitiveFile, "matches sensitive_paths rules"
	}
	return "", ""
}

// watchedIndex is the position in the watch list of the entry covering the
// path — the entry itself or anything inside it — or -1. The path arrives
// in any case and with either separator; normWatch makes it comparable.
func watchedIndex(path string, rules *Rules) int {
	low := normWatch(path)
	for i, f := range rules.watchForms() {
		if low == f.match || strings.HasPrefix(low, f.match+"/") {
			return i
		}
	}
	return -1
}

// watchedRule reports whether wTower's file event path is under a
// watch_paths entry (the event path arrives as the monitor spelled it).
func watchedRule(path string, rules *Rules) bool {
	return path != "" && watchedIndex(path, rules) >= 0
}

// watchDisplay names a watch entry the way the user typed it.
func watchDisplay(rules *Rules, i int) string {
	return rules.watchForms()[i].display
}

// appBundleExts: a path component carrying one of these is an installed
// app's bundle — its code and resources, never user data.
var appBundleExts = []string{".app", ".appex", ".xpc", ".framework", ".bundle",
	".plugin", ".systemextension", ".prefPane", ".service"}

// dataPath blanks the parts that name an installed app or a system data
// stream instead of user data, and returns what is left in lower case:
// everything inside a bundle (Passwords.app/…, its executable included),
// Apple's app-named sandbox containers (com.apple.X), and dotted
// Title.Case.Name stream folders (macOS Biome's
// WalletPaymentsCommerce.FoundIn.OrderEmail — the "wallet" in there names a
// stream, not a wallet). The broad needles ("password", "credential",
// "wallet"…) are for data stores, and a needle that only hits such a name
// never was one: helpd holding a localisation table inside Passwords.app is
// not reading passwords. Only container directories are blanked:
// com.apple.Safari.binarycookies is a data file named after its app, and
// other vendors' containers (com.bitwarden.desktop) really are the store.
func dataPath(path string) string {
	parts := strings.Split(path, "/")
	for i := 1; i < len(parts); i++ {
		low := strings.ToLower(parts[i])
		if hasBundleExt(low) {
			return strings.Join(parts[:i], "/") + "/_"
		}
		if i < len(parts)-1 && (strings.HasPrefix(low, "com.apple.") || isStreamName(parts[i])) {
			parts[i] = "_"
		}
	}
	// an identifier-named resource file is the app's own: the "Password" in
	// com.apple.Safari.PasswordBreachAgent.plist names the agent, not a store
	// (a data file keeps matching — com.apple.Safari.binarycookies ends in
	// its type, and that is where the needle is)
	if last := parts[len(parts)-1]; isIdentResource(last) {
		parts[len(parts)-1] = "_"
	}
	return strings.ToLower(strings.Join(parts, "/"))
}

// identVendors are the leading labels a reverse-DNS identifier starts with;
// a bare team id (ten letters and digits) is the App Store form.
var identVendors = map[string]bool{
	"com": true, "org": true, "net": true, "io": true, "dev": true,
	"app": true, "co": true, "me": true,
}

// identResources are the file types an app ships or keeps under its own
// identifier — preferences and resources, never a store.
var identResources = map[string]bool{
	"plist": true, "strings": true, "loctable": true, "nib": true,
}

// isIdentResource reports whether a file name is a reverse-DNS identifier
// plus a resource type (com.apple.Safari.PasswordBreachAgent.plist).
func isIdentResource(name string) bool {
	labels := strings.Split(strings.ToLower(name), ".")
	if len(labels) < 3 || !identResources[labels[len(labels)-1]] {
		return false
	}
	first := labels[0]
	team := len(first) == 10
	for _, r := range first {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			team = false
		}
	}
	return identVendors[first] || team
}

// streamLabel is one TitleCase word of a dotted stream name.
var streamLabel = regexp.MustCompile(`^[A-Z][A-Za-z0-9]+$`)

// isStreamName reports whether a directory component is a dotted
// Title.Case.Name identifier — the shape of a system data stream (Biome's
// WalletPaymentsCommerce.FoundIn.OrderEmail). A person's folder is not
// spelled that way: my.passwords.backup stays a folder.
func isStreamName(comp string) bool {
	labels := strings.Split(comp, ".")
	if len(labels) < 3 {
		return false
	}
	for _, l := range labels {
		if !streamLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func hasBundleExt(comp string) bool {
	for _, ext := range appBundleExts {
		if strings.HasSuffix(comp, ext) {
			return true
		}
	}
	return false
}

// managerProcessTokens: process names that legitimately hold password-manager
// data — the managers themselves and their browser-integration helpers.
var managerProcessTokens = []string{
	"1password", "bitwarden", "keepass", "lastpass", "dashlane", "enpass",
	"kwallet", "gnome-keyring", "keyring", "seahorse", "securityd",
	"keychainaccess", "pwsafe", "gopass",
	// Apple's keychain/security infrastructure holds the keychain by design
	"keychain", "secd", "trustedpeers", "cloudkeychain", "akd",
}

// noiseProcessTokens: system services that read everything on disk by design
// (indexers, backup daemons). They are listed in the snapshot but never
// alerted — their access to password stores is not suspicious on its own.
// noiseProcessTokens: system services that read everything on disk by design
// (indexers, backup daemons), on every platform wHawk runs on. They are
// listed in the snapshot but never alerted — their access to password
// stores is not suspicious on its own.
var noiseProcessTokens = []string{
	// macOS: Spotlight and Time Machine
	"mds", "mdworker", "mds_stores", "fseventsd", "spotlight", "spotlightd",
	"backupd", "tmhelper", "time machine", "carboncopycloner", "chronosync",
	// Windows: Windows Search and Defender pass over every file
	"searchindexer", "searchprotocolhost", "searchfilterhost", "msmpeng",
	"vssvc", "wbengine",
	// Linux desktops: GNOME Tracker, KDE Baloo, the locate databases
	"tracker-miner", "tracker-extract", "baloo_file",
	"updatedb", "mlocate", "plocate",
	// backup tools that run on any system
	"restic", "borg", "rsync", "duplicity", "kopia", "timeshift", "vorta",
	"backintime", "sentinel",
}

func isManagerProcess(name string) bool { return StrHasAny(name, managerProcessTokens) }
func isNoiseProcess(name string) bool   { return StrHasAny(name, noiseProcessTokens) }

// exemptHolder reports whether a file/credential row belongs to a process
// that is allowed to hold such data: the password manager family (for
// password-store rows), indexers/backup services, quiet apps, an app
// touching its own data folder, or a system service on the data tree it
// exists to serve. These rows stay listed in Live Access and never alert on
// their own.
func exemptHolder(a SensitiveAccess, rules *Rules) bool {
	if rules == nil {
		return false
	}
	switch a.Kind {
	case KindPasswordManager:
		if isManagerProcess(a.App) {
			return true
		}
	case KindSensitiveFile:
	default:
		return false
	}
	return isNoiseProcess(a.App) || StrHasAny(a.App, rules.QuietApps) || ownAppData(a, rules) ||
		serviceOwnData(a)
}

// serviceOwners pairs a system service's executable with the data tree it
// exists to serve: amsaccountsd holds the Apple Media Services cookies open
// all day — that is its job, not theft. The test is on where the executable
// was loaded from, never on the process name, so anything merely calling
// itself amsaccountsd gains nothing.
var serviceOwners = []struct{ exe, tree string }{
	{"/system/library/privateframeworks/applemediaservices.framework/", "/library/applemediaservices/"},
}

// serviceOwnData reports whether a row is one of those services on its own
// data tree: the executable from its place in the system (a prefix), the
// file inside the tree wherever the home folder puts it (a path segment).
func serviceOwnData(a SensitiveAccess) bool {
	exe, tree := strings.ToLower(a.Exe), strings.ToLower(a.Target)
	for _, o := range serviceOwners {
		if strings.HasPrefix(exe, o.exe) && strings.Contains(tree, o.tree) {
			return true
		}
	}
	return false
}

// appDataRoots: the per-user trees that hold one folder per installed app.
// Only a folder directly under one of them can be an app's own data folder
// (Documents/Slack/credentials.json is somebody's file).
var appDataRoots = []string{
	"/library/application support/", "/library/containers/", "/library/group containers/",
	"/library/httpstorages/", "/library/webkit/",
	"/.config/", "/.local/share/", "/.var/app/",
}

// ownAppData reports whether a sensitive row is an app touching its own
// data folder: /Users/x/Library/Application Support/ZCode/session/Cookies
// held by a process loaded from ZCode.app. Chromium-based apps (Electron
// editors, chat clients, agent tools…) keep a Cookies / "Login Data" store
// of their own open the whole time they run, and the sensitive-path needles
// match it by design — like browsers (quiet_apps) they are listed, never
// alerted for it. The app is identified by the bundle its executable was
// loaded from, never by the process name, so a process calling itself
// "ZCode Helper" gains nothing: the exemption only ever covers files under
// that app's own folder, and a folder that is itself a sensitive path
// (~/.ssh) never counts.
func ownAppData(a SensitiveAccess, rules *Rules) bool {
	names := identityNames(a.Exe)
	if len(names) == 0 {
		return false
	}
	needles := rules.SensitivePaths
	if a.Kind == KindPasswordManager {
		needles = rules.PasswordManagerPaths
	}
	parts := strings.Split(a.Target, "/")
	home, _ := os.UserHomeDir()
	for i := 1; i+1 < len(parts); i++ { // folders only — never the file itself
		raw := strings.ToLower(parts[i])
		dir := strings.ToLower("/" + strings.Join(parts[1:i], "/") + "/")
		d := raw
		if dir == strings.ToLower(home)+"/" && strings.HasPrefix(d, ".") {
			d = d[1:] // ~/.zcode: an app's own dot-folder in the home directory
		} else if !slices.ContainsFunc(appDataRoots, func(r string) bool { return strings.HasSuffix(dir, r) }) {
			continue
		}
		if StrHasAny(raw, needles) {
			continue // the folder is the sensitive thing itself, not an app folder around it
		}
		forms := []string{normName(d)}
		if labels := strings.Split(d, "."); len(labels) > 1 {
			// reverse-DNS container: the app is its tail (com.apple.Safari)
			forms = append(forms, normName(labels[len(labels)-1]),
				normName(strings.Join(labels[len(labels)-2:], ".")))
		}
		if i+2 < len(parts) {
			forms = append(forms, normName(d+"/"+parts[i+1])) // vendor/product: Google/Chrome
		}
		named := slices.ContainsFunc(forms, func(f string) bool { return f != "" && slices.Contains(names, f) })
		if named && StrHasAny(strings.ToLower(strings.Join(parts[i+1:], "/")), needles) {
			return true // sensitive because of what sits inside the app's own folder
		}
	}
	return false
}

// normName is the spelling-proof form names are compared in — lower case,
// letters and digits only, so "Brave Browser" meets "Brave-Browser".
func normName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// identityNames is what an executable's path says its app is called: the
// bundle names on macOS (…/ZCode.app/Contents/Frameworks/ZCode Helper.app/
// Contents/MacOS/ZCode Helper → "zcode"); elsewhere a program installed in
// a folder of its own name (/opt/Slack/slack → "slack"). Anything else — a
// loose binary in /tmp, in bin or libexec — has no identity, so it never
// earns the own-data exemption.
func identityNames(exe string) []string {
	if exe == "" {
		return nil
	}
	names := []string{}
	for _, c := range strings.Split(filepath.ToSlash(exe), "/") {
		for _, ext := range appBundleExts {
			if strings.HasSuffix(strings.ToLower(c), ext) {
				names = append(names, normName(c[:len(c)-len(ext)]))
				break
			}
		}
	}
	if len(names) > 0 || runtime.GOOS == "darwin" {
		return names // on macOS an app is its bundle; a loose executable is nobody
	}
	base := filepath.Base(exe)
	if ext := filepath.Ext(base); ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	if normName(filepath.Base(filepath.Dir(exe))) == normName(base) {
		return []string{normName(base)}
	}
	return nil
}

// ------------------------------------------------------------- linux ----

// scanProcFDs walks /proc/<pid>/fd readlinks. Unreadable pids (other users)
// are skipped silently — coverage is this user's processes plus root's when
// wHawk runs elevated.
func scanProcFDs(snap *SensitiveSnapshot, rules *Rules) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		snap.Unavailable = "sensitive-access scan unavailable: /proc not readable: " + FmtErr(err)
		return
	}
	self := os.Getpid()
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", e.Name(), "fd"))
		if err != nil {
			continue
		}
		name := procComm(pid)
		exe := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", e.Name(), "fd", fd.Name()))
			if err != nil {
				continue
			}
			kind, note := classifySensitivePath(target, rules)
			if kind == "" {
				continue
			}
			if exe == "" {
				exe, _ = os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
			}
			snap.Access = append(snap.Access, SensitiveAccess{
				App: name, Pid: pid, Kind: kind, Target: target,
				Detail: note, Source: "/proc fd scan", Live: true, Exe: exe,
			})
		}
	}
	if len(snap.Access) == 0 {
		snap.Notes = append(snap.Notes,
			"No process currently holds a camera/mic device or a file under the sensitive or password-manager path rules.",
			"Audio servers (pipewire/pulseaudio) legitimately hold the capture device while any app records; the holder shown is the device opener, which on PulseAudio/PipeWire systems is the audio daemon.")
	}
}

// procComm reads the kernel's short command name for a pid.
func procComm(pid int) string {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err == nil {
		if s := strings.TrimSpace(string(raw)); s != "" {
			return s
		}
	}
	return fmt.Sprintf("pid %d", pid)
}

// ------------------------------------------------------------- darwin ----

// scanLsofSensitive parses `lsof -F pcfn` blocks. Returns false when lsof
// itself failed (caller decides on the fstat fallback — BSD).
func scanLsofSensitive(snap *SensitiveSnapshot, rules *Rules) bool {
	out, err := RunOut(20*time.Second, "lsof", "+c", "0", "-w", "-n", "-F", "pcfn")
	if err != nil {
		snap.Unavailable = "sensitive-access scan unavailable: lsof failed: " + FmtErr(err)
		return false
	}
	parseLsofSensitive(out, snap, rules, os.Getpid())
	return true
}

// parseLsofSensitive walks `lsof -F pcfn` output: p/c name the process, f
// the descriptor, n the file. A process's first txt row is its executable
// and is remembered as the Exe of its rows.
func parseLsofSensitive(out string, snap *SensitiveSnapshot, rules *Rules, self int) {
	pid, cmd, fd := 0, "", ""
	exe := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		if len(line) < 2 {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			pid, _ = strconv.Atoi(val)
			fd = ""
		case 'c':
			cmd = val
		case 'f':
			fd = val
		case 'n':
			if pid == self {
				continue
			}
			if fd == "txt" {
				if _, seen := exe[pid]; !seen {
					exe[pid] = val // lsof lists the executable first, its libraries after
				}
			}
			kind, note := classifySensitivePath(val, rules)
			if kind == "" || cmd == "" {
				continue
			}
			snap.Access = append(snap.Access, SensitiveAccess{
				App: cmd, Pid: pid, Kind: kind, Target: val,
				Detail: note, Source: "lsof", Live: true, Exe: exe[pid],
			})
		}
	}
}

// scanTCCLastUse turns TCC last_used_time for camera/microphone into
// per-app "recently used" rows — the only per-app camera/mic usage signal
// macOS exposes to a non-privileged process (updated when the grant is
// actually exercised, not when it is merely held).
func scanTCCLastUse(snap *SensitiveSnapshot) {
	rows, err := tccEntries()
	if err != nil {
		snap.Notes = append(snap.Notes,
			"TCC last-used unavailable (camera/mic recent-use rows skipped): "+FmtErr(err))
		return
	}
	for _, row := range rows {
		var kind string
		switch row.Service {
		case "kTCCServiceCamera":
			kind = KindCamera
		case "kTCCServiceMicrophone":
			kind = KindMicrophone
		default:
			continue
		}
		used := tccLastAccessed(row.LastUsed)
		if used == nil || *used <= 0 || *used < NowF()-MaxRecentUseSeconds {
			continue
		}
		name := row.Client
		if strings.HasPrefix(row.Client, "/") {
			name = strings.TrimSuffix(filepath.Base(row.Client), filepath.Ext(row.Client))
		} else if p := strings.LastIndex(row.Client, "."); p >= 0 {
			name = row.Client[p+1:]
		}
		detail := "TCC grant last exercised at the timestamp shown"
		if row.Auth == "0" {
			detail += " — currently denied, so this is an earlier use"
		}
		snap.Access = append(snap.Access, SensitiveAccess{
			App: name, Kind: kind, Target: row.Client, Detail: detail,
			Source: "macOS TCC last-used", LastUsed: *used,
		})
	}
}

// monitorLiveWindow is how fresh a momentary "access" event (macOS TCC
// stream) must be for its row to count as live rather than recent use — a
// few fast ticks, so a FaceTime call opened seconds ago lights up as live.
const monitorLiveWindow = 90.0

// monitorPrivacyKind maps an wTower privacy event kind to a
// sensitive-access kind plus how that platform's collector streams it:
//
//	start/stop — Windows & Linux emit explicit in-use transitions
//	access     — macOS streams momentary TCC access observations
func monitorPrivacyKind(kind string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "camera_start":
		return KindCamera, "start"
	case "camera_stop":
		return KindCamera, "stop"
	case "camera_access":
		return KindCamera, "access"
	case "mic_start", "microphone_start":
		return KindMicrophone, "start"
	case "mic_stop", "microphone_stop":
		return KindMicrophone, "stop"
	case "mic_access", "microphone_access":
		return KindMicrophone, "access"
	}
	return "", ""
}

// mergeMonitorPrivacy folds wTower's privacy events (camera /
// microphone) into the snapshot. This is the macOS gap-filler: device holds
// are not lsof-visible and TCC.db needs Full Disk Access, but the monitor's
// TCC log stream sees every access — with it, Live Access shows camera/mic
// use even when the local scan cannot. A stop event ends the row; a local
// scan row of the same app+kind wins (its timestamp is refreshed instead of
// duplicating the row).
func mergeMonitorPrivacy(snap *SensitiveSnapshot, events []MonitorEvent, now float64) {
	type evState struct {
		app, kind, target, detail, mode string
		pid                             int
		ts                              float64
	}
	latest := map[string]evState{}
	for _, e := range events {
		if e.Category != "privacy" {
			continue
		}
		kind, mode := monitorPrivacyKind(FmtAny(e.Kind))
		if kind == "" {
			continue
		}
		app := strings.TrimSpace(FmtAny(e.App))
		if app == "" {
			continue
		}
		key := strings.ToLower(app) + "|" + fmt.Sprint(AnyInt(e.Pid)) + "|" + kind
		// the monitor's event ring is newest-first; keep the newest per key
		if prev, ok := latest[key]; ok && prev.ts >= e.Ts {
			continue
		}
		target := strings.TrimSpace(FmtAny(e.Path))
		if target == "" {
			target = kind
		}
		latest[key] = evState{app: app, kind: kind, target: target,
			detail: strings.TrimSpace(FmtAny(e.Detail)), pid: AnyInt(e.Pid),
			ts: e.Ts, mode: mode}
	}
	for _, st := range latest {
		if st.mode == "stop" {
			continue // the use ended; no row
		}
		covered := false
		for i := range snap.Access {
			a := &snap.Access[i]
			if a.Kind != st.kind || !nameOverlap(a.App, st.app) {
				continue
			}
			covered = true
			if st.ts > a.LastUsed {
				a.LastUsed = st.ts
			}
		}
		if covered {
			continue
		}
		detail := st.detail
		if detail == "" {
			detail = st.kind + " access observed by wTower"
		}
		snap.Access = append(snap.Access, SensitiveAccess{
			App: st.app, Pid: st.pid, Kind: st.kind, Target: st.target,
			Detail: detail, Source: "wTower",
			Live:     st.mode == "start" || now-st.ts <= monitorLiveWindow,
			LastUsed: st.ts,
			Denied:   strings.Contains(strings.ToLower(st.detail), "denied"),
		})
	}
	finalizeAccess(&snap.Access)
}

// ------------------------------------------------------------ windows ----

// scanConsentStore reads the CapabilityAccessManager consent store:
// per-app webcam/microphone use, including classic (non-packaged) exes and
// apps that keep attempting access while Windows answers "Deny".
func scanConsentStore(snap *SensitiveSnapshot) {
	script := `$ErrorActionPreference='Stop'; $rows=@(); ` +
		`foreach($cap in @('webcam','microphone')){ ` +
		`$base='HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\'+$cap; ` +
		`foreach($k in @(Get-ChildItem $base -ErrorAction SilentlyContinue)){ ` +
		`if($k.PSChildName -eq 'NonPackaged'){ ` +
		`foreach($np in @(Get-ChildItem $k.PSPath -ErrorAction SilentlyContinue)){ ` +
		`$p=Get-ItemProperty $np.PSPath -ErrorAction SilentlyContinue; ` +
		`$rows += [pscustomobject]@{cap=$cap; app=$np.PSChildName; ` +
		`start=[int64]$p.LastUsedTimeStart; stop=[int64]$p.LastUsedTimeStop; consent=[string]$p.Value} } } ` +
		`else { $p=Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue; ` +
		`$rows += [pscustomobject]@{cap=$cap; app=$k.PSChildName; ` +
		`start=[int64]$p.LastUsedTimeStart; stop=[int64]$p.LastUsedTimeStop; consent=[string]$p.Value} } } }; ` +
		`$rows | ConvertTo-Json -Compress`
	out, err := RunOut(25*time.Second, "powershell", "-NoProfile", "-Command", script)
	if err != nil {
		snap.Unavailable = "sensitive-access scan unavailable: consent store unreadable: " + FmtErr(err)
		return
	}
	rows, err := decodeJSONRows[consentRow]([]byte(out))
	if err != nil {
		snap.Unavailable = "sensitive-access scan unavailable: consent store response: " + FmtErr(err)
		return
	}
	access, stale := consentRowsToAccess(rows, NowF())
	snap.Access = append(snap.Access, access...)
	if stale > 0 {
		snap.Notes = append(snap.Notes, fmt.Sprintf(
			"%d consent-store entries skipped — last use older than the recent-use "+
				"window (stale history; uninstalled apps leave their records behind)",
			stale))
	}
}

// consentRow is one CapabilityAccessManager record as the scan's PowerShell
// hands it over. App is the raw registry key name ('#'-encoded for paths —
// see consentAppPath); Start/Stop are FILETIMEs, 0 = never/ongoing.
type consentRow struct {
	Cap     string `json:"cap"`
	App     string `json:"app"`
	Start   int64  `json:"start"`
	Stop    int64  `json:"stop"`
	Consent string `json:"consent"`
}

// consentRowsToAccess converts consent-store records into snapshot rows and
// returns how many were dropped as stale. A record whose use has ended
// (Stop set) and whose last use is older than the recent-use window is
// history, not a live signal: the store keeps such records after an app is
// uninstalled or moved, so without the gate a year-old game mic use would
// list on every scan and re-alert each pass. Records still in use (Start
// set, no Stop) always stay — a long call must not vanish because it
// outlasted the window.
func consentRowsToAccess(rows []consentRow, now float64) ([]SensitiveAccess, int) {
	out := []SensitiveAccess{}
	stale := 0
	for _, r := range rows {
		if r.App == "" {
			continue
		}
		kind := KindCamera
		if r.Cap == "microphone" {
			kind = KindMicrophone
		}
		live := r.Start > 0 && r.Stop == 0
		last := filetimeUnix(r.Stop)
		if last == 0 {
			last = filetimeUnix(r.Start)
		}
		if !live && last < now-MaxRecentUseSeconds {
			stale++
			continue
		}
		detail := "CapabilityAccessManager record for this app"
		if live && filetimeUnix(r.Start) > 0 && filetimeUnix(r.Start) < now-MaxRecentUseSeconds {
			detail = "stale in-use record (start set, no stop) — treat as last-used"
		}
		out = append(out, SensitiveAccess{
			App: consentAppName(r.App), Kind: kind, Target: consentAppPath(r.App),
			Detail: detail, Source: "CapabilityAccessManager",
			Live: live, LastUsed: last,
			Denied: strings.EqualFold(strings.TrimSpace(r.Consent), "Deny"),
		})
	}
	return out, stale
}

// consentAppPath decodes a consent-store key name into the path it stands
// for: registry key names cannot carry ':' or '\', so NonPackaged entries
// are stored with both replaced by '#' ("E:#Games#Grand Theft Auto
// V#GTA5.exe" is E:\Games\Grand Theft Auto V\GTA5.exe). Packaged family
// names carry no '#', so decoding leaves them alone. (A path that really
// contains '#' decodes lossily — the same ambiguity Windows' own Settings
// list lives with.)
func consentAppPath(key string) string {
	return strings.ReplaceAll(strings.TrimSuffix(key, "#"), "#", `\`)
}

// consentAppName trims a consent-store key name to a readable app name:
// packaged entries are family names, NonPackaged entries are exe paths
// (decoded first — see consentAppPath).
func consentAppName(key string) string {
	name := consentAppPath(key)
	if i := strings.LastIndex(name, `\`); i >= 0 && i < len(name)-1 {
		if leaf := name[i+1:]; strings.Contains(leaf, ".") {
			return leaf
		}
	}
	return name
}

// filetimeUnix converts a Windows FILETIME (100ns ticks since 1601-01-01)
// to unix seconds; 0 stays 0.
func filetimeUnix(ft int64) float64 {
	if ft <= 0 {
		return 0
	}
	return float64(ft)/1e7 - 11644473600
}

// --------------------------------------------------------------- BSD ----

// scanFstatSensitive is the base-system fallback when lsof is absent.
// fstat's trailing column is the vnode path when one exists.
func scanFstatSensitive(snap *SensitiveSnapshot, rules *Rules) {
	out, err := RunOut(20*time.Second, "fstat")
	if err != nil {
		snap.Unavailable = "sensitive-access scan unavailable: no lsof and fstat failed: " + FmtErr(err)
		return
	}
	self := os.Getpid()
	for _, raw := range strings.Split(out, "\n") {
		f := strings.Fields(raw)
		if len(f) < 5 {
			continue
		}
		pid, err := strconv.Atoi(f[2])
		if err != nil || pid == self {
			continue
		}
		path := f[len(f)-1]
		kind, note := classifySensitivePath(path, rules)
		if kind == "" {
			continue
		}
		snap.Access = append(snap.Access, SensitiveAccess{
			App: f[1], Pid: pid, Kind: kind, Target: path,
			Detail: note, Source: "fstat", Live: true,
		})
	}
}

// --------------------------------------------------------------- all ----

// storeIdentity normalizes an open-file target for the alert fingerprint so
// SQLite sidecars (-wal/-shm) of one store collapse into the same alert.
func storeIdentity(target string) string {
	ls := strings.ToLower(target)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		ls = strings.TrimSuffix(ls, suffix)
	}
	return ls
}

// useTimeFmt renders a use timestamp for the recent-use findings: bare
// time-of-day for a use earlier today, full date and time otherwise — a
// consent-store record from last year must not read like this morning.
func useTimeFmt(unix float64) string {
	t := time.Unix(int64(unix), 0)
	ny, nm, nd := time.Now().Date()
	if y, m, d := t.Date(); y == ny && m == nm && d == nd {
		return t.Format("15:04:05")
	}
	return t.Format("2006-01-02 15:04:05")
}

func dedupeAccess(in []SensitiveAccess) []SensitiveAccess {
	seen := map[string]int{}
	out := []SensitiveAccess{}
	for _, a := range in {
		key := fmt.Sprintf("%s|%d|%s|%s|%v", strings.ToLower(a.App), a.Pid, a.Kind, a.Target, a.Live)
		if i, ok := seen[key]; ok {
			if a.LastUsed > out[i].LastUsed {
				out[i].LastUsed = a.LastUsed
			}
			out[i].Denied = out[i].Denied || a.Denied
			continue
		}
		seen[key] = len(out)
		out = append(out, a)
	}
	return out
}

// sensitiveFindings converts a snapshot into findings. intel (may be nil —
// wGrid offline) downgrades the network correlation when the paired
// outbound peer is a known provider: a Meet/Teams call keeps the device-hold
// severity with an annotation instead of "spyware behaviour", and a
// sensitive file held while talking to a known range drops to medium.
// Alert policy:
//   - camera/mic in use now → medium; high when the app also holds an
//     established public connection (fingerprint shared with exfil.go's
//     monitor-event correlation so both paths are one alert)
//   - camera/mic use while Windows denies consent → medium attempt alert
//   - password-manager data held by a process outside the manager family
//     (and not an indexer/backup service) → high
//   - sensitive files open → listed only (no alert); high with the exfil
//     fingerprint when the same app holds a public connection
//   - quiet_apps (browsers, updaters) keep file/credential findings
//     list-only — their profile data matches the path rules by design —
//     and so does an app touching its own data folder (exemptHolder)
//   - watch_paths is the user's own list: any application holding one
//     open alerts at high, connection or not (indexers/backup services
//     never do); wTower's file events for them raise the same alert
func sensitiveFindings(rules *Rules, snap SensitiveSnapshot,
	conns []MonitorConn, now float64, intel *Intel) []Finding {

	findings := []Finding{}
	if snap.Unavailable != "" {
		findings = append(findings, Finding{
			Check: "sensitive", Severity: SevInfo,
			Title:  "Sensitive access scan unavailable",
			Detail: snap.Unavailable,
		})
		return findings
	}

	connsByApp := map[string][]MonitorConn{}
	for _, c := range conns {
		if strings.HasPrefix(strings.ToUpper(c.State), "ESTAB") && IsExternal(c.RemoteIP, rules) {
			connsByApp[strings.ToLower(c.App)] = append(connsByApp[strings.ToLower(c.App)], c)
		}
	}

	for _, a := range snap.Access {
		lapp := strings.ToLower(a.App)
		cs := connsByApp[lapp]
		// "via <source>" marks externally-reported rows in the title: the
		// app is the one using the device, the source is the witness that
		// reported it (only wTower is an external witness — local
		// scans are wHawk's own eyes and add no suffix)
		via := ""
		if a.Source == "wTower" {
			via = " via wTower"
		}

		switch a.Kind {
		case KindCamera, KindMicrophone:
			what := "camera"
			evKind := "camera_start"
			if a.Kind == KindMicrophone {
				what = "microphone"
				evKind = "mic_start"
			}
			if a.Live {
				f := Finding{
					Check: "sensitive", Severity: SevMedium,
					Title: fmt.Sprintf("%s is using the %s right now%s", a.App, what, via),
					Evidence: map[string]any{
						"app": a.App, "pid": a.Pid, "kind": a.Kind,
						"target": a.Target, "source": a.Source,
					},
					Fingerprint: FingerprintOf("device_hold",
						a.Kind+"|"+lapp+"|"+a.Target),
				}
				if a.Denied {
					f.Title = fmt.Sprintf("%s keeps trying to use the %s (denied)%s", a.App, what, via)
					f.Detail = fmt.Sprintf("The OS is blocking the request, but the app "+
						"keeps asking (%s, pid %d, %s). Repeated denied attempts are "+
						"how probing apps behave.", a.Source, a.Pid, a.Target)
					f.Fingerprint = FingerprintOf("consent_attempt",
						a.Kind+"|"+lapp)
					findings = append(findings, f)
					continue
				}
				// the wording separates actor from witness: the app named in
				// the title is the one using the device; the source is only
				// how wHawk learned it
				if a.Source == "wTower" {
					f.Detail = fmt.Sprintf("wTower saw the %s turn on for "+
						"%s (macOS TCC log). The monitor is the witness here — it "+
						"reports device access, it does not capture anything itself.",
						what, a.App)
				} else {
					f.Detail = fmt.Sprintf("pid %d holds %q (%s). If this is not an "+
						"app you expect to capture %s input, close it and check its "+
						"network activity.", a.Pid, a.Target, a.Source, what)
				}
				if len(cs) > 0 {
					c := cs[0]
					if prov, known := intel.KnownRemote(c.RemoteIP); known {
						// a call to a known provider is expected behaviour —
						// keep the hold severity, say who the peer is
						f.Detail += fmt.Sprintf(" The same app currently holds an "+
							"outbound connection to %s%s — a known %s range "+
							"(WGrid), expected for calls.", c.RemoteIP,
							hostSuffix(c.Host), prov)
					} else {
						f.Severity = SevHigh
						f.Title = fmt.Sprintf("%s using the %s while talking to %s",
							a.App, what, c.RemoteIP)
						f.Detail += fmt.Sprintf(" The same app currently holds an "+
							"outbound connection to a public address%s. Expected for a "+
							"call; otherwise it is spyware behaviour.", hostSuffix(c.Host))
						f.Fingerprint = FingerprintOf("privacy_exfil",
							evKind+"|"+lapp+"|"+fmt.Sprint(int64(now/1800)))
					}
				}
				findings = append(findings, f)
			} else if a.LastUsed > 0 {
				// recent (not live) use — macOS TCC / Windows consent history
				detail := fmt.Sprintf("%s shows %s use at %s. Audit trail only — "+
					"no device is held now.", a.Source, what, useTimeFmt(a.LastUsed))
				if a.Source == "wTower" {
					detail = fmt.Sprintf("%s exercised the %s at %s — AppScope "+
						"Monitor saw it in the TCC log. The monitor is the "+
						"reporter, not the user; audit trail only, no device is "+
						"held now.", a.App, what, useTimeFmt(a.LastUsed))
				}
				findings = append(findings, Finding{
					Check: "sensitive", Severity: SevLow,
					Title:  fmt.Sprintf("%s used the %s recently%s", a.App, what, via),
					Detail: detail,
					Evidence: map[string]any{
						"app": a.App, "kind": a.Kind, "target": a.Target,
						"last_used": a.LastUsed, "source": a.Source,
					},
					Fingerprint: FingerprintOf("sensitive_use",
						a.Kind+"|"+lapp+"|"+fmt.Sprint(int64(a.LastUsed/3600))),
				})
			}

		case KindPasswordManager:
			if !a.Live {
				continue
			}
			if exemptHolder(a, rules) {
				continue // legitimate holder — snapshot lists it, no alert
			}
			f := Finding{
				Check: "sensitive", Severity: SevHigh,
				Title: fmt.Sprintf("%s is reading password-manager data", a.App),
				Detail: fmt.Sprintf("pid %d has %q open (%s). Only your password "+
					"manager (and its helpers) should touch these files — any other "+
					"process reading them is credential-theft behaviour.",
					a.Pid, a.Target, a.Source),
				Evidence: map[string]any{
					"app": a.App, "pid": a.Pid, "kind": a.Kind,
					"target": a.Target, "source": a.Source,
				},
				Fingerprint: FingerprintOf("pw_access",
					lapp+"|"+storeIdentity(a.Target)+"|"+fmt.Sprint(int64(now/3600))),
			}
			if len(cs) > 0 {
				c := cs[0]
				f.Detail += fmt.Sprintf(" The same app also holds an outbound "+
					"connection to %s%s.", c.RemoteIP, hostSuffix(c.Host))
			}
			findings = append(findings, f)

		case KindWatched:
			// the user asked to be told: every application counts here, the
			// path's own app and quiet apps included — only the services
			// that read everything on disk are left out
			if !a.Live || isNoiseProcess(a.App) {
				continue
			}
			findings = append(findings, watchedFinding(a.App, a.Target,
				fmt.Sprintf("pid %d has it open (%s) — a path on your watched "+
					"list. If this is not an app you expected to touch it, "+
					"investigate.", a.Pid, a.Source),
				map[string]any{
					"app": a.App, "pid": a.Pid, "path": a.Target,
					"exe": a.Exe, "source": a.Source,
				}))

		case KindSensitiveFile:
			if !a.Live || exemptHolder(a, rules) {
				continue // listed in the Live Access tab, not alerted alone
			}
			if len(cs) > 0 {
				c := cs[0]
				lpath := strings.ToLower(a.Target)
				sev := SevHigh
				knownNote := ""
				if prov, known := intel.KnownRemote(c.RemoteIP); known {
					sev = SevMedium
					knownNote = fmt.Sprintf(" The peer is a known %s range "+
						"(WGrid) — downgraded, still worth a glance.", prov)
				}
				findings = append(findings, Finding{
					Check: "sensitive", Severity: sev,
					Title: fmt.Sprintf("Sensitive file open with live outbound: %s", a.App),
					Detail: fmt.Sprintf("%s (pid %d) holds %q open while talking to "+
						"%s%s. Credential/keychain readers behave exactly like "+
						"this.%s", a.App, a.Pid, a.Target, c.RemoteIP,
						hostSuffix(c.Host), knownNote),
					Evidence: map[string]any{
						"app": a.App, "pid": a.Pid, "path": a.Target,
						"remote": c.RemoteIP + ":" + fmt.Sprint(c.RemotePortInt()),
						"host":   c.Host,
					},
					// same identity scheme as exfil.go's monitor-event finding,
					// so one incident is one alert whichever path caught it
					Fingerprint: FingerprintOf("file_exfil",
						lapp+"|"+storeIdentity(lpath)+"|"+fmt.Sprint(int64(now/1800))),
				})
			}
		}
	}
	return findings
}

// watchedFinding is one application touching one watch_paths entry. Both
// sources — the held-open scan above and wTower's file events below — stamp
// the same fingerprint, so one access is one alert whichever saw it.
func watchedFinding(app, path, detail string, ev map[string]any) Finding {
	return Finding{
		Check: "watched_path", Severity: SevHigh,
		Title:  fmt.Sprintf("%s is accessing a watched path: %s", app, path),
		Detail: detail, Evidence: ev,
		Fingerprint: FingerprintOf("watched", strings.ToLower(app)+"|"+strings.ToLower(path)),
	}
}

// watchVerbs turns wTower's file-event kinds into the sentence a person
// reads ("open", "create", "write", "move", "delete"). The kinds differ a
// little by platform: auditd on Linux and the Windows watcher report
// writes, fs_usage on macOS does not.
var watchVerbs = map[string]string{
	"file_open": "open", "file_create": "create", "file_write": "write",
	"file_move": "move", "file_delete": "delete",
}

// The stand-in names wTower's file watcher gives an event when it cannot
// see the program — its Windows modes, which either list a file as held
// open under a user account only (openfiles) or see a path change with no
// process at all (FileSystemWatcher). An alert on such an event must say
// the program is unknown; the stand-in must not read as the culprit.
const (
	wtowerOpenStandin = "(open)"
	wtowerFswStandin  = "FileSystemWatcher (attribution unavailable)"
)

// unattributedFinding is a watched-path event with no program behind it.
// It still alerts — a watched path means "tell me about any access" — but
// says plainly that the program is unknown and what would name it. No app
// in the evidence: there is no name here to exclude or block by.
func unattributedFinding(e MonitorEvent, path, verb string) Finding {
	phrase, ok := map[string]string{
		"open": "opened", "create": "created", "write": "written to",
		"move": "moved or renamed", "delete": "deleted",
	}[verb]
	if !ok {
		phrase = "changed"
	}
	detail := fmt.Sprintf("wTower's file watcher saw this path %s, but it is running without "+
		"per-process attribution, so it cannot say which program did it. To name it, run "+
		"wTower as Administrator with \"openfiles /local on\" enabled. If this change is "+
		"not yours, investigate.", phrase)
	if strings.TrimSpace(FmtAny(e.App)) == wtowerOpenStandin {
		detail = fmt.Sprintf("wTower's file watcher sees this path held open under the user account "+
			"%s, but its openfiles listing gives the user, not the program. If this is not an "+
			"app you expected to touch it, investigate.", strings.TrimSpace(FmtAny(e.User)))
	}
	return Finding{
		Check: "watched_path", Severity: SevHigh,
		Title:  "An unidentified program is accessing a watched path: " + path,
		Detail: detail,
		Evidence: map[string]any{
			"app": "", "user": e.User, "path": path, "action": verb, "attribution": "none",
			"ts": e.Ts, "source": "wTower",
		},
		Fingerprint: FingerprintOf("watched", "unidentified|"+normWatch(path)),
	}
}

// watchedEventFindings raises a watch_paths event from wTower's file
// watcher: it sees an open even when the file is closed again before the
// next held-open scan — the one source that catches a key read that takes
// a few milliseconds — and names the process where the monitor can. Only
// file events count, and the monitor only traces the folders in its own
// watched list, so a watch_paths entry outside those is covered by the
// held-open scan alone (where the platform has one: Windows does not).
func watchedEventFindings(e MonitorEvent, rules *Rules) []Finding {
	if e.Category != "file" || e.Path == nil {
		return nil
	}
	path := strings.TrimSpace(FmtAny(e.Path))
	app := strings.TrimSpace(FmtAny(e.App))
	if !watchedRule(path, rules) || app == "" || isNoiseProcess(app) {
		return nil
	}
	verb, ok := watchVerbs[strings.ToLower(strings.TrimSpace(FmtAny(e.Kind)))]
	if !ok {
		verb = "touch"
	}
	if app == wtowerOpenStandin || app == wtowerFswStandin {
		return []Finding{unattributedFinding(e, path, verb)}
	}
	return []Finding{watchedFinding(app, path,
		fmt.Sprintf("wTower's file watcher saw it %s this path (pid %d) — "+
			"one you asked to be told about. If this is not an app you "+
			"expected to touch it, investigate.", verb, AnyInt(e.Pid)),
		map[string]any{
			"app": app, "pid": e.Pid, "path": path, "action": verb,
			"ts": e.Ts, "source": "wTower",
		})}
}
