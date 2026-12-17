package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A needle that only hits an installed app's name is not a data store:
// helpd holding a localisation table inside Passwords.app is not reading
// passwords. The real stores keep matching.
func TestClassifySensitivePathIgnoresAppNames(t *testing.T) {
	rules := DefaultRules()
	cases := []struct {
		path string
		kind string
	}{
		// app names, not data
		{"/System/Applications/Passwords.app/Contents/Resources/InfoPlist.loctable", ""},
		{"/System/Library/ExtensionKit/Extensions/BiometricsAndPasswordSettingsAppIntentsExtension.appex/Contents/MacOS/x", ""},
		{"/Users/x/Library/Containers/com.apple.BiometricsAndPasswordSettingsAppIntentsExtension/Data/Library/Caches/z", ""},
		{"/Applications/1Password 8.app/Contents/MacOS/1Password", ""},
		// data
		{"/Users/x/.ssh/id_ed25519", KindSensitiveFile},
		{"/Users/x/Library/Application Support/Firefox/Profiles/ab.default/cookies.sqlite", KindSensitiveFile},
		// a data file named after its app is not an app name
		{"/Users/x/Library/HTTPStorages/com.apple.Safari.binarycookies", KindSensitiveFile},
		{"/Users/x/Library/Keychains/login.keychain-db", KindPasswordManager},
		// other vendors' containers really are the store
		{"/Users/x/.var/app/com.bitwarden.desktop/config/Bitwarden/data.sqlite", KindPasswordManager},
		{"/Users/x/Library/Application Support/ZCode/session/Cookies", KindSensitiveFile},
		{"/dev/video0", KindCamera},
	}
	for _, c := range cases {
		kind, _ := classifySensitivePath(c.path, rules)
		if kind != c.kind {
			t.Errorf("classifySensitivePath(%q) = %q, want %q", c.path, kind, c.kind)
		}
	}
}

// An app is never alerted for the store inside its own data folder — but
// only when the bundle its executable was loaded from says so. The process
// name alone never earns it.
func TestExemptHolderOwnAppData(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	rules := DefaultRules()
	const (
		zcodeExe  = "/Applications/ZCode.app/Contents/Frameworks/ZCode Helper.app/Contents/MacOS/ZCode Helper"
		zcodeCook = "/Users/x/Library/Application Support/ZCode/session/Cookies"
	)
	cases := []struct {
		name, app, exe, target, kind string
		exempt                       bool
	}{
		{"own cookie store", "ZCode Helper", zcodeExe, zcodeCook, KindSensitiveFile, true},
		{"own credentials in a dot-folder", "ZCode Helper", zcodeExe, "/Users/x/.zcode/v2/credentials.json", KindSensitiveFile, true},
		{"vendor/product folder", "Google Chrome Helper",
			"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/A/Google Chrome Helper",
			"/Users/x/Library/Application Support/Google/Chrome/Default/Login Data", KindSensitiveFile, true},
		{"reverse-DNS container", "Safari", "/Applications/Safari.app/Contents/MacOS/Safari",
			"/Users/x/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies", KindSensitiveFile, true},
		{"impersonator: name only", "ZCode Helper", "/tmp/.cache/ZCode Helper", zcodeCook, KindSensitiveFile, false},
		{"another app's store", "Antigravity Helper",
			"/Applications/Antigravity.app/Contents/MacOS/Helper.app/Contents/MacOS/Antigravity Helper", zcodeCook, KindSensitiveFile, false},
		{"no executable known", "ZCode Helper", "", zcodeCook, KindSensitiveFile, false},
		{"the sensitive folder itself", "ssh", "/Applications/SSH.app/Contents/MacOS/ssh", "/Users/x/.ssh/id_ed25519", KindSensitiveFile, false},
		{"outside any app-data root", "slack", "/Applications/Slack.app/Contents/MacOS/Slack",
			"/Users/x/Documents/Slack/credentials.json", KindSensitiveFile, false},
		{"quiet browser stays exempt", "Brave Browser", "",
			"/Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data", KindSensitiveFile, true},
		{"password store outside the manager family", "stealer", "/tmp/stealer",
			"/Users/x/Library/Keychains/login.keychain-db", KindPasswordManager, false},
	}
	for _, c := range cases {
		row := SensitiveAccess{App: c.app, Kind: c.kind, Target: c.target, Exe: c.exe, Live: true}
		if got := exemptHolder(row, rules); got != c.exempt {
			t.Errorf("%s: exemptHolder = %v, want %v", c.name, got, c.exempt)
		}
	}
}

func TestIdentityNamesLooseProgram(t *testing.T) {
	if runtime.GOOS == "darwin" {
		// on macOS an app is its bundle
		for _, exe := range []string{"/opt/Slack/slack", "/usr/libexec/amsaccountsd", "/tmp/ZCode"} {
			if got := identityNames(exe); len(got) != 0 {
				t.Fatalf("identityNames(%q) = %q on macOS, want none", exe, got)
			}
		}
		return
	}
	if got := identityNames("/opt/Slack/slack"); len(got) != 1 || got[0] != "slack" {
		t.Fatalf("identityNames(/opt/Slack/slack) = %q, want [slack]", got)
	}
	// a loose binary in a shared folder is nobody
	for _, exe := range []string{"/usr/libexec/amsaccountsd", "/usr/bin/python3.12", "/tmp/ZCode"} {
		if got := identityNames(exe); len(got) != 0 {
			t.Fatalf("identityNames(%q) = %q, want none", exe, got)
		}
	}
}

// `lsof -F pcfn`: f names the descriptor, so a process's executable (its
// txt row inside the bundle) is remembered as the Exe of its rows, and a
// row that only matched by app name never exists.
func TestParseLsofSensitive(t *testing.T) {
	const zcodeExe = "/Applications/ZCode.app/Contents/Frameworks/ZCode Helper.app/Contents/MacOS/ZCode Helper"
	snap := SensitiveSnapshot{Access: []SensitiveAccess{}}
	parseLsofSensitive(`
p19417
cZCode Helper
fcwd
n/
ftxt
n`+zcodeExe+`
f42u
n/Users/x/Library/Application Support/ZCode/session/Cookies
p501
chelpd
ftxt
n/System/Library/CoreServices/helpd.app/Contents/MacOS/helpd
f5u
n/System/Applications/Passwords.app/Contents/Resources/InfoPlist.loctable
p7
cwhawk-self
f1u
n/Users/x/.ssh/id_ed25519
p502
cstealer
f3u
n/Users/x/.ssh/id_ed25519
`, &snap, DefaultRules(), 7)

	rows := snap.Access
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows (ZCode cookie store, stealer key), got %+v", rows)
	}
	if rows[0].App != "ZCode Helper" || rows[0].Exe != zcodeExe || rows[0].Kind != KindSensitiveFile {
		t.Errorf("ZCode row = %+v", rows[0])
	}
	if rows[1].App != "stealer" || rows[1].Exe != "" {
		t.Errorf("stealer row = %+v", rows[1])
	}
}

// The alert itself: same row, same live public connection — none for the
// real bundle, a high finding for a process that merely calls itself
// "ZCode Helper".
func TestSensitiveFindingsSkipOwnAppData(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	rules := DefaultRules()
	conns := []MonitorConn{{App: "ZCode Helper", State: "ESTABLISHED", RemoteIP: "203.0.113.9", RemotePort: 443}}
	row := SensitiveAccess{App: "ZCode Helper", Kind: KindSensitiveFile, Live: true,
		Target: "/Users/x/Library/Application Support/ZCode/session/Cookies",
		Exe:    "/Applications/ZCode.app/Contents/Frameworks/ZCode Helper.app/Contents/MacOS/ZCode Helper"}

	if got := sensitiveFindings(rules, SensitiveSnapshot{Access: []SensitiveAccess{row}}, conns, NowF(), nil); len(got) != 0 {
		t.Fatalf("an app alerted for its own cookie store: %+v", got)
	}
	row.Exe = "/tmp/.cache/ZCode Helper"
	got := sensitiveFindings(rules, SensitiveSnapshot{Access: []SensitiveAccess{row}}, conns, NowF(), nil)
	if len(got) != 1 || got[0].Severity != SevHigh {
		t.Fatalf("impersonator holding a cookie store with live outbound: got %+v", got)
	}
}

// The upload-spike correlation shares the rule — an app on its own data is
// no exfil story — and names the file rather than the row's caption.
func TestFileUploadCorrelationSkipsOwnAppData(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	rules := DefaultRules()
	own := SensitiveAccess{App: "ZCode Helper", Kind: KindSensitiveFile, Live: true,
		Target: "/Users/x/Library/Application Support/ZCode/session/Cookies",
		Exe:    "/Applications/ZCode.app/Contents/Frameworks/ZCode Helper.app/Contents/MacOS/ZCode Helper"}
	sens := SensitiveSnapshot{Access: []SensitiveAccess{own}}
	if got := fileUploadCorrelationFindings(nil, sens, map[string]float64{"ZCode Helper": 900 * 1024}, rules, NowF()); len(got) != 0 {
		t.Fatalf("own data raised an upload-spike alert: %+v", got)
	}

	stealer := SensitiveAccess{App: "stealer", Kind: KindPasswordManager, Live: true,
		Target: "/Users/x/Library/Keychains/login.keychain-db", Exe: "/tmp/stealer"}
	sens.Access = append(sens.Access, stealer)
	got := fileUploadCorrelationFindings(nil, sens, map[string]float64{"stealer": 900 * 1024}, rules, NowF())
	if len(got) != 1 || !strings.Contains(got[0].Detail, "login.keychain-db") {
		t.Fatalf("stealer upload alert = %+v", got)
	}
}

// rulesWithWatch builds the rules the watch tests match against: ~/.ssh and
// one ordinary folder, typed the way a person types them.
func rulesWithWatch(t *testing.T) (*Rules, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{".ssh", "Documents/Invoices"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data := t.TempDir()
	overlay, _ := json.Marshal(map[string]any{"watch_paths": []string{
		" ~/.ssh ", "~/.ssh/", "~/Documents/Invoices", "/", "~", home, "/Users/nobody/elsewhere", "  ",
	}})
	if err := os.WriteFile(filepath.Join(data, "rules.user.json"), overlay, 0o644); err != nil {
		t.Fatal(err)
	}
	return LoadRules(data), home
}

// watch_paths is kept as typed ("/" and the home folder, which every process
// would trip, are refused) and matched by prefix with "~", case and
// symlinks taken care of.
func TestWatchPathsLoadAndMatch(t *testing.T) {
	rules, home := rulesWithWatch(t)
	if want := []string{"~/.ssh", "~/Documents/Invoices", "/Users/nobody/elsewhere"}; !slices.Equal(rules.WatchPaths, want) {
		t.Fatalf("WatchPaths = %q, want %q", rules.WatchPaths, want)
	}
	for path, want := range map[string]bool{
		home + "/.ssh": true, home + "/.ssh/id_ed25519": true, home + "/.SSH/known_hosts": true,
		home + "/.sshextras/file": false, home + "/Documents/Invoices/2026.pdf": true,
		home + "/Documents/Invoices-2024/a.pdf": false,
		home:                                    false, "/": false, "": false,
	} {
		if got := watchedRule(path, rules); got != want {
			t.Errorf("watchedRule(%q) = %v, want %v", path, got, want)
		}
	}
	// a hand-built Rules (no load step) resolves its own list
	hand := DefaultRules()
	hand.WatchPaths = []string{"~/.ssh"}
	if !watchedRule(home+"/.ssh/config", hand) || watchedRule(home+"/Documents/x", hand) {
		t.Fatalf("hand-built rules: watch forms = %+v", hand.watchForms())
	}
}

// A watched path outranks the generic list (it must not land in the
// list-only bucket) but not the password-manager kind, whose own rule is
// stronger still.
func TestClassifySensitivePathWatched(t *testing.T) {
	rules, home := rulesWithWatch(t)
	kind, note := classifySensitivePath(home+"/.ssh/id_ed25519", rules)
	if kind != KindWatched || !strings.Contains(note, "~/.ssh") {
		t.Fatalf(".ssh under watch = %q %q, want watched with the entry as typed", kind, note)
	}
	if kind, _ := classifySensitivePath(home+"/Library/Keychains/login.keychain-db", rules); kind != KindPasswordManager {
		t.Fatalf("keychain = %q, want password_manager", kind)
	}
	if kind, _ := classifySensitivePath(home+"/Documents/Invoices/2026.pdf", rules); kind != KindWatched {
		t.Fatalf("watched ordinary folder = %q, want watched", kind)
	}
	if kind, _ := classifySensitivePath(home+"/Documents/Other/2026.pdf", rules); kind != "" {
		t.Fatalf("unwatched ordinary file = %q, want not interesting", kind)
	}
}

// The held-open scan: any application alerts at high with no connection at
// all — except the services that read everything on disk.
func TestSensitiveFindingsWatchedAlertsWithoutConnection(t *testing.T) {
	rules, home := rulesWithWatch(t)
	row := SensitiveAccess{App: "ZCode Helper", Kind: KindWatched, Live: true,
		Target: home + "/.ssh/id_ed25519", Source: "lsof"}
	got := sensitiveFindings(rules, SensitiveSnapshot{Access: []SensitiveAccess{row}}, nil, NowF(), nil)
	if len(got) != 1 || got[0].Check != "watched_path" || got[0].Severity != SevHigh ||
		!strings.Contains(got[0].Title, "ZCode Helper is accessing a watched path") {
		t.Fatalf("watched row without a connection = %+v", got)
	}
	for name, tweak := range map[string]func(*SensitiveAccess){
		"indexer":          func(a *SensitiveAccess) { a.App = "mds_stores" },
		"backup":           func(a *SensitiveAccess) { a.App = "backupd" },
		"Windows Defender": func(a *SensitiveAccess) { a.App = "MsMpEng.exe" },
		"not held open":    func(a *SensitiveAccess) { a.Live = false },
	} {
		other := row
		tweak(&other)
		if got := sensitiveFindings(rules, SensitiveSnapshot{Access: []SensitiveAccess{other}}, nil, NowF(), nil); len(got) != 0 {
			t.Errorf("%s: alerted %+v", name, got)
		}
	}
}

// wTower's file events raise the same alert — it is the source that sees a
// file opened and closed between two scans — and each event only once.
func TestWatchedEventFindings(t *testing.T) {
	rules, home := rulesWithWatch(t)
	key := home + "/.ssh/id_ed25519"
	ev := MonitorEvent{Ts: NowF(), Category: "file", Kind: "file_open", App: "stealer", Pid: 4242, Path: key}
	got := watchedEventFindings(ev, rules)
	if len(got) != 1 || got[0].Check != "watched_path" || got[0].Severity != SevHigh {
		t.Fatalf("file event under watch = %+v", got)
	}
	if got[0].Evidence["action"] != "open" || !strings.Contains(got[0].Detail, "saw it open") {
		t.Errorf("event detail/evidence = %+v / %s", got[0].Evidence, got[0].Detail)
	}
	// one access is one alert whichever source saw it
	if got[0].Fingerprint != watchedFinding("stealer", key, "held open", nil).Fingerprint {
		t.Errorf("held-open and event findings do not share a fingerprint")
	}
	for name, tweak := range map[string]func(*MonitorEvent){
		"outside the list": func(e *MonitorEvent) { e.Path = home + "/Documents/Other/a.pdf" },
		"not a file event": func(e *MonitorEvent) { e.Category = "network" },
		"no process":       func(e *MonitorEvent) { e.App = "" },
		"indexer":          func(e *MonitorEvent) { e.App = "mdworker" },
		"Windows Search":   func(e *MonitorEvent) { e.App = "SearchIndexer.exe" },
		"Windows Defender": func(e *MonitorEvent) { e.App = "MsMpEng" },
		"Linux indexer":    func(e *MonitorEvent) { e.App = "tracker-miner-fs-3" },
		"KDE indexer":      func(e *MonitorEvent) { e.App = "baloo_file_extractor" },
		"locate database":  func(e *MonitorEvent) { e.App = "updatedb" },
	} {
		other := ev
		tweak(&other)
		if got := watchedEventFindings(other, rules); len(got) != 0 {
			t.Errorf("%s: alerted %+v", name, got)
		}
	}
	// a write is reported by auditd on Linux and by the Windows watcher
	wrote := ev
	wrote.Kind = "file_write"
	if got := watchedEventFindings(wrote, rules); len(got) != 1 ||
		!strings.Contains(got[0].Detail, "saw it write this path") {
		t.Errorf("a write event = %+v", got)
	}

	e := &Engine{}
	e.rules.Store(rules)
	events := []MonitorEvent{ev, {Ts: NowF(), Category: "file", Kind: "file_delete", App: "stealer", Path: home + "/.ssh/known_hosts"}}
	if first := e.watchedEvents(events); len(first) != 2 {
		t.Fatalf("first scan raised %+v, want both events", first)
	}
	if again := e.watchedEvents(events); len(again) != 0 {
		t.Fatalf("the same events raised again: %+v", again)
	}
}

// wTower's Windows watcher files its events under a stand-in name, because
// neither of its modes can see the program. The alert still fires — a
// watched path means "tell me about any access" — but names no culprit,
// carries no app to silence or block, and says what would name it.
func TestWatchedEventsWithoutAttribution(t *testing.T) {
	rules := DefaultRules()
	rules.WatchPaths = []string{`C:\Users\me\.ssh`}
	key := `C:\Users\me\.ssh\id_rsa`
	if !watchedRule(key, rules) {
		t.Fatalf("the Windows-spelled entry does not cover %s", key)
	}
	held := MonitorEvent{Ts: NowF(), Category: "file", Kind: "file_open",
		App: wtowerOpenStandin, User: "miguri", Pid: 17, Path: key}
	got := watchedEventFindings(held, rules)
	if len(got) != 1 || got[0].Check != "watched_path" || got[0].Severity != SevHigh {
		t.Fatalf("openfiles event under watch = %+v", got)
	}
	f := got[0]
	if !strings.HasPrefix(f.Title, "An unidentified program is accessing a watched path: "+key) ||
		strings.Contains(f.Title, wtowerOpenStandin) {
		t.Errorf("title = %q", f.Title)
	}
	if !strings.Contains(f.Detail, "user account miguri") || !strings.Contains(f.Detail, "not the program") {
		t.Errorf("detail = %q", f.Detail)
	}
	if findingApp(f) != "" || f.Evidence["attribution"] != "none" || f.Evidence["user"] != "miguri" {
		t.Errorf("evidence = %+v (an app here could be silenced or blocked by name)", f.Evidence)
	}

	changed := held
	changed.App, changed.User, changed.Pid, changed.Kind = wtowerFswStandin, "miguri", nil, "file_create"
	got = watchedEventFindings(changed, rules)
	if len(got) != 1 {
		t.Fatalf("FileSystemWatcher event under watch = %+v", got)
	}
	f = got[0]
	if !strings.Contains(f.Detail, "saw this path created") ||
		!strings.Contains(f.Detail, "openfiles /local on") || strings.Contains(f.Title, "FileSystemWatcher") {
		t.Errorf("detail = %q, title = %q", f.Detail, f.Title)
	}
	if findingApp(f) != "" || f.Fingerprint != FingerprintOf("watched", "unidentified|c:/users/me/.ssh/id_rsa") {
		t.Errorf("evidence/fingerprint = %+v / %s", f.Evidence, f.Fingerprint)
	}
	// a stand-in does not make an uncovered path count
	elsewhere := changed
	elsewhere.Path = `C:\Users\me\Documents\a.pdf`
	if got := watchedEventFindings(elsewhere, rules); len(got) != 0 {
		t.Errorf("stand-in event outside the list alerted: %+v", got)
	}
}

// The watch list is compared in one spelling whatever the platform or the
// tool reporting the path uses: Windows writes "\" (and mixes "/" into the
// same path), so an entry typed there must match what wTower sends, and a
// sibling whose name merely starts the same way must stay outside it.
func TestWatchPathsMatchEitherSeparator(t *testing.T) {
	rules := DefaultRules()
	rules.WatchPaths = []string{`C:\Users\me\Secret`, "/srv/Keys"}
	forms := rules.watchForms()
	if len(forms) != 2 || forms[0].match != "c:/users/me/secret" || forms[0].display != `C:\Users\me\Secret` ||
		forms[1].match != "/srv/keys" {
		t.Fatalf("watch forms = %+v", forms)
	}
	for path, want := range map[string]bool{
		`C:\Users\me\Secret`:           true,
		`C:\Users\me\Secret\plan.docx`: true,
		`C:\Users\me\Secret\sub\a.txt`: true,
		`c:\USERS\me\SECRET\plan.docx`: true,
		`C:/Users/me/Secret/plan.docx`: true,
		`C:\Users\me/Secret\plan.docx`: true, // both separators in one path
		`C:\Users\me\Secrets\a.txt`:    false,
		`C:\Users\other\Secret\a.txt`:  false,
		`D:\Secret\a.txt`:              false,
		"/srv/Keys/a.key":              true,
		"/srv/KeysOld/a.key":           false,
		"":                             false,
	} {
		if got := watchedRule(path, rules); got != want {
			t.Errorf("watchedRule(%q) = %v, want %v", path, got, want)
		}
	}
	if i := watchedIndex(`C:\Users\me\Secret\x`, rules); i != 0 || watchDisplay(rules, i) != `C:\Users\me\Secret` {
		t.Errorf("the Windows-spelled entry is not found as typed: %d", i)
	}
}

// No one can usefully watch a whole file system — "/" everywhere, a drive
// on Windows — so it is refused on entry, as are the other spellings of an
// entry already on the list.
func TestCleanWatchPathsRefusesRootsAndDuplicates(t *testing.T) {
	home, _ := os.UserHomeDir()
	in := []string{"//", "./", " /. ", home, home + string(filepath.Separator), "~", "~/",
		`C:\Users\me\Secret`, `c:\users\me\secret\`, `C:/Users/me/Secret`, "/srv/Keys", "/srv/Keys/"}
	if runtime.GOOS == "windows" {
		in = append(in, `C:\`, `c:`, `D:/`, `\\server\share\`)
	}
	want := []string{`C:\Users\me\Secret`, "/srv/Keys"}
	if got := cleanWatchPaths(in); !slices.Equal(got, want) {
		t.Fatalf("cleanWatchPaths = %q, want %q", got, want)
	}
}

// "~" is the home folder in the spelling each platform's users type:
// "~" and "~/…" everywhere, "~\…" on Windows. Anything else is a literal
// path, "~nick/…" included.
func TestExpandWatchTildeForms(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home folder")
	}
	sep := string(filepath.Separator)
	want := filepath.Join(home, "Documents", "Invoices")
	for _, p := range []string{"~" + sep + "Documents" + sep + "Invoices", "~/Documents/Invoices", "~\\Documents\\Invoices"} {
		if p[1:2] == `\` && runtime.GOOS != "windows" {
			if got := expandWatch(p); got != p {
				t.Errorf("expandWatch(%q) = %q off Windows, want the literal", p, got)
			}
			continue
		}
		if got := expandWatch(p); filepath.Clean(got) != filepath.Clean(want) {
			t.Errorf("expandWatch(%q) = %q, want %q", p, got, want)
		}
	}
	if got := expandWatch("~"); filepath.Clean(got) != filepath.Clean(home) {
		t.Errorf(`expandWatch("~") = %q, want the home folder %q`, got, home)
	}
	for _, literal := range []string{"~nick/x", "~user", "/srv/~x", "a~b"} {
		if got := expandWatch(literal); got != literal {
			t.Errorf("expandWatch(%q) = %q, want the literal", literal, got)
		}
	}
}

// Dotted Title.Case.Name folders are system data streams (Biome's
// WalletPaymentsCommerce…), not wallets. A person's dotted folder is not
// spelled that way and keeps matching.
func TestClassifySensitivePathStreamNames(t *testing.T) {
	rules := DefaultRules()
	cases := map[string]string{
		"/Users/x/Library/Biome/streams/restricted/WalletPaymentsCommerce.FoundIn.OrderEmail/local": "",
		"/Users/x/Library/Biome/streams/com.apple.Foo.Bar/stream":                                   "",
		"/Users/x/Documents/my.passwords.backup/notes.txt":                                          KindSensitiveFile,
		"/Users/x/Library/Application Support/ZCode/session/Cookies":                                KindSensitiveFile,
		// an identifier-named resource is the app's own; a store under an
		// identifier keeps matching through its type label
		"/Users/x/Library/Preferences/com.apple.Safari.PasswordBreachAgent.plist":   "",
		"/System/Library/Preferences/com.apple.biometricsAndPasswordSettings.plist": "",
		"/Users/x/Library/HTTPStorages/com.apple.Safari.binarycookies":              KindSensitiveFile,
		"/Users/x/Library/Preferences/com.apple.Passwords":                          KindSensitiveFile,
	}
	for path, want := range cases {
		if kind, _ := classifySensitivePath(path, rules); kind != want {
			t.Errorf("classifySensitivePath(%q) = %q, want %q", path, kind, want)
		}
	}
}

// A system service on its own data tree is not a thief — checked on where
// the executable was loaded from, never on the process name.
func TestExemptHolderServiceOwnData(t *testing.T) {
	rules := DefaultRules()
	row := SensitiveAccess{App: "amsaccountsd", Kind: KindSensitiveFile, Live: true,
		Exe:    "/System/Library/PrivateFrameworks/AppleMediaServices.framework/Resources/amsaccountsd",
		Target: "/Users/x/Library/AppleMediaServices/Accounts/abc/cookies.sqlitedb"}
	if !exemptHolder(row, rules) {
		t.Fatalf("amsaccountsd on its own cookies is not exempt")
	}
	impersonator := row
	impersonator.Exe = "/tmp/amsaccountsd"
	if exemptHolder(impersonator, rules) {
		t.Errorf("a process merely named amsaccountsd, loaded from /tmp, is exempt")
	}
	elsewhere := row
	elsewhere.Target = "/Users/x/Library/Google/Chrome/Default/Cookies"
	if exemptHolder(elsewhere, rules) {
		t.Errorf("amsaccountsd holding a browser's cookie store is exempt")
	}
}

// lsof lists the executable first among a process's txt rows — with or
// without an app bundle around it.
func TestParseLsofSensitiveRecordsSystemExecutable(t *testing.T) {
	const exe = "/System/Library/PrivateFrameworks/AppleMediaServices.framework/Resources/amsaccountsd"
	snap := SensitiveSnapshot{Access: []SensitiveAccess{}}
	parseLsofSensitive("p501\ncamsaccountsd\nftxt\nn"+exe+
		"\nf5u\nn/Users/x/Library/AppleMediaServices/Accounts/abc/cookies.sqlitedb\n",
		&snap, DefaultRules(), -1)
	if len(snap.Access) != 1 || snap.Access[0].Exe != exe || snap.Access[0].Kind != KindSensitiveFile {
		t.Fatalf("rows = %+v, want the cookie row carrying the service's executable", snap.Access)
	}
}
