// Command descale is a stdlib-only local server for the wPurge desktop
// utility: an OS/arch-aware buildup (junk) analyzer with Trash-based
// cleaning, driven by a rules database (per-OS files under rules/ —
// wpurge-<os>-rules.json + wpurge-<os>-extra-rules.json, plus an optional
// operator-imported ruleset) that can be edited without rebuilding. It
// serves the static GUI plus a small JSON API.
//
// The server binds to 127.0.0.1 only. Unlike a plain content server this
// process can move files to the Trash, so it must never be reachable from
// the network.
//
// Safety model (see README):
//   - the API never accepts paths from the client — only rule IDs; every
//     path is derived fresh from the rules DB and re-validated;
//   - cleaning moves files to the Trash (recoverable — the freedesktop
//     Trash with .trashinfo metadata on Linux, ~/.Trash on macOS), never
//     deletes in place, except rules whose action is explicitly "delete";
//   - every clean session is journalled — the journal is saved after each
//     rule finishes, so a crash mid-session still leaves every completed
//     rule restorable — and restorable via /api/restore.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultPort = 8212
	appVersion  = "0.8.0"
)

/* ---------- rules database ---------- */

type Var struct {
	Name     string            `json:"name"`
	Exec     string            `json:"exec,omitempty"`
	Env      string            `json:"env,omitempty"`
	Fallback map[string]string `json:"fallback,omitempty"`
}

type Require struct {
	Binary string   `json:"binary,omitempty"`
	Dirs   []string `json:"dirs,omitempty"`
}

type Rule struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	Category      string   `json:"category"`
	OS            []string `json:"os"`
	Arch          []string `json:"arch"`
	Safety        string   `json:"safety"`
	Regen         string   `json:"regen,omitempty"` // rebuild | redownload — how safe-tier content comes back
	Paths         []string `json:"paths"`
	Exclude       []string `json:"exclude"`
	Requires      *Require `json:"requires,omitempty"`
	RunningApps   []string `json:"runningApps,omitempty"`
	MinAgeDays    int      `json:"minAgeDays,omitempty"`
	MinAgeSetting string   `json:"minAgeSetting,omitempty"` // "downloads" = the operator's Downloads-age setting
	RequiresAdmin bool     `json:"requiresAdmin,omitempty"`
	TrashRoots    bool     `json:"trashRoots,omitempty"` // move one exact directory target to Trash as a unit
	Permanent     bool     `json:"permanent,omitempty"`  // command rules that are irreversible (e.g. Recycle Bin)
	Action        string   `json:"action,omitempty"`
	Command       string   `json:"command,omitempty"`
	Source        string   `json:"source,omitempty"`   // documentation link the rule's facts come from
	Comeback      string   `json:"comeback,omitempty"` // how the content regenerates after a clean
	Enabled       *bool    `json:"enabled,omitempty"`

	// Discovery: find project artifacts (node_modules, __pycache__, a cargo
	// target/, a venv) wherever they live under a start directory, instead
	// of at fixed rule paths. Discover lists the directory NAMES to match,
	// DiscoverFrom the start directories (expanded like Paths). Marker (+
	// MarkerIn) guards a match: files that must exist beside or inside the
	// matched directory ("Cargo.toml" for a target/, "pyvenv.cfg" with
	// markerIn "self" for a venv) — a bare name match alone would hit
	// unrelated directories. Each match moves to the Trash as a whole unit.
	Discover     []string `json:"discover,omitempty"`
	DiscoverFrom []string `json:"discoverFrom,omitempty"`
	Marker       []string `json:"marker,omitempty"`
	MarkerIn     string   `json:"markerIn,omitempty"` // parent (default) | self
	MaxDepth     int      `json:"maxDepth,omitempty"` // below the start dirs; 0 = discoveryMaxDepth

	origin string `json:"-"` // builtin | extra | user | custom — set at load time, never from JSON
}

// discoveryMaxDepth bounds the discovery walk below each start directory:
// deep enough to reach tool-managed trees (~/.zcode/.../versions/<tool>/…),
// shallow enough that a full-home discovery stays fast — the walk stats
// directories only until it matches one.
const discoveryMaxDepth = 10

// discoverySkipNames are directories the discovery walk never descends
// into and never matches: system roots, VCS internals, the OS trash. The
// matched artifact names themselves are also never descended into (a
// node_modules contains more node_modules; none of it is a project root).
var discoverySkipNames = map[string]bool{
	".git": true, ".trash": true, "library": true, "windows": true,
	"$recycle.bin": true, "system volume information": true,
}

func (r *Rule) isDiscover() bool { return len(r.Discover) > 0 }

type RulesDB struct {
	Version int    `json:"version"`
	Note    string `json:"note,omitempty"`
	Vars    []Var  `json:"vars"`
	Rules   []Rule `json:"rules"`
}

func (r *Rule) enabled() bool { return r.Enabled == nil || *r.Enabled }

// effectiveMinAgeDays is the age cutoff the rule evaluates with: a rule
// tagged with a minAgeSetting follows the operator's setting (falling back
// to its own minAgeDays as the default); every other rule uses its own.
func (r *Rule) effectiveMinAgeDays() int {
	if r.MinAgeSetting == "downloads" {
		return downloadsMinAge()
	}
	return r.MinAgeDays
}

/* ---------- scan / report types ---------- */

type Sample struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"sizeBytes"`
}

type RuleResult struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Safety      string   `json:"safety"`
	Regen       string   `json:"regen,omitempty"` // rebuild | redownload
	Action      string   `json:"action"`
	Permanent   bool     `json:"permanent,omitempty"`
	Status      string   `json:"status"` // ok | skipped | unavailable | disabled | command
	Reason      string   `json:"reason,omitempty"`
	SizeBytes   int64    `json:"sizeBytes"`
	FileCount   int      `json:"fileCount"`
	DurationMs  int64    `json:"durationMs"`
	Samples     []Sample `json:"samples,omitempty"`
	Source      string   `json:"source,omitempty"`
	Comeback    string   `json:"comeback,omitempty"`
}

type Report struct {
	GeneratedAt string       `json:"generatedAt"`
	Version     string       `json:"version"`
	OS          string       `json:"os"`
	Arch        string       `json:"arch"`
	ArchLabel   string       `json:"archLabel"`
	OSVersion   string       `json:"osVersion"`
	Home        string       `json:"home"`
	Rules       []RuleResult `json:"rules"`
	RulesSigned bool         `json:"rulesSigned"`
	TotalBytes  int64        `json:"totalBytes"`
	TotalFiles  int          `json:"totalFiles"`
	SafeBytes   int64        `json:"safeBytes"`
	ReviewBytes int64        `json:"reviewBytes"`
	// verdict split of the safe tier: rebuilt from what's on this machine
	// (build output, indexes) vs fetched again from the internet
	RebuildBytes  int64 `json:"rebuildBytes"`
	DownloadBytes int64 `json:"downloadBytes"`
	DurationMs int64 `json:"durationMs"`
	// the Trash / Recycle Bin as the last scan saw it — the clean bar's bin
	// info; not part of the reclaimable totals
	Bin BinInfo `json:"bin"`
}

// BinInfo is the bin's content from the scan's own Empty-bin rule result.
type BinInfo struct {
	Noun     string `json:"noun"` // Trash | Recycle Bin
	Bytes    int64  `json:"bytes"`
	Items    int    `json:"items"`
	Readable bool   `json:"readable"` // false: the size is unknown (Reason says why)
	Reason   string `json:"reason,omitempty"`
}

type JournalItem struct {
	Path  string `json:"path"`
	Trash string `json:"trash"`
}

type JournalEntry struct {
	ID       string        `json:"id"`
	At       string        `json:"at"`
	Action   string        `json:"action"`
	Name     string        `json:"name,omitempty"` // app / item name for uninstall & startup entries
	Rules    []string      `json:"rules"`
	Bytes    int64         `json:"bytes"`
	Files    int           `json:"files"`
	Items    []JournalItem `json:"items,omitempty"`
	Commands []string      `json:"commands,omitempty"`
	Restored bool          `json:"restored"`
	// Complete is written false by the per-rule journal saves during a
	// clean and flipped true by the final save. A crash mid-session leaves
	// a complete:false entry — every completed rule in it is still
	// restorable. Absent (older entries) counts as complete.
	Complete bool `json:"complete"`
}

/* ---------- server ---------- */

type server struct {
	root        string // app dir: index.html, css/, js/, rules/
	journalMu   sync.Mutex
	osVersion   string
	osVersionMu sync.Mutex

	// in-memory journal (guarded by journalMu): the file can hold one
	// item per moved file from big cache cleans — tens of megabytes — and
	// the per-rule clean checkpoints re-save it after every rule, so the
	// parsed entries are cached and written through.
	journalCache  []JournalEntry
	journalLoaded bool

	// background scan job (the UI polls /api/scan/poll for progress)
	scanMu      sync.Mutex
	scanRunning bool
	scanDone    int
	scanTotal   int
	scanSigned  bool
	scanResults []RuleResult
	scanEnded   time.Time

	// appsList TTL cache: every /api/app/icon request resolves the app
	// through findApp → appsList, and the dashboard fires one icon request
	// per rendered card — without the cache, one tab render re-enumerated
	// every installed application (one plutil + one process check each)
	// once per icon, O(N²) process spawns on the Uninstall tab.
	appsListMu    sync.Mutex
	appsListCache *appsListResult
	appsListAt    time.Time

	// footprint TTL cache: the Uninstall tab's Disk Footprint strip sizes
	// every install location (a full walk of each bundle), so the result is
	// cached and dropped together with the app list it was built from.
	footprintMu    sync.Mutex
	footprintCache *footprintResult
	footprintAt    time.Time
}

// migrateHome moves the pre-rename ~/.descale data to ~/.wpurge once, so
// journals, settings, husks and the rules-signing key survive the rebrand.
func migrateHome() {
	old := filepath.Join(homeDir(), ".descale")
	new := filepath.Join(homeDir(), ".wpurge")
	if _, err := os.Stat(old); err != nil {
		return // nothing to move
	}
	if _, err := os.Stat(new); err == nil {
		return // already migrated
	}
	_ = os.Rename(old, new)
}

func main() {
	migrateHome()
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "wpurge: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return serve(args[1:])
		case "scan", "clean", "apps", "startup", "nudge", "rules", "version", "help":
			return cliRun(args)
		}
		if _, err := strconv.Atoi(strings.TrimSpace(args[0])); err == nil {
			return serve(args) // AppDeck passes a bare port number
		}
		cliUsage()
		return fmt.Errorf("unknown command: %s", args[0])
	}
	return serve(nil)
}

func serve(args []string) error {
	port, err := resolvePort(args)
	if err != nil {
		return err
	}
	root := resolveRoot()
	if !hasIndexHTML(root) {
		fmt.Fprintf(os.Stderr, "warning: no index.html in %q; set WPURGE_ROOT to the app directory\n", root)
	}
	seedMimeTypes()

	srv := &server{root: root}
	srv.pruneOpLogs()
	srv.pruneJournal()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/info", srv.handleInfo)
	mux.HandleFunc("POST /api/scan", srv.handleScan)
	mux.HandleFunc("GET /api/scan/poll", srv.handleScanPoll)
	mux.HandleFunc("POST /api/clean", srv.handleClean)
	mux.HandleFunc("POST /api/trash/empty", srv.handleEmptyBin)
	mux.HandleFunc("GET /api/journal", srv.handleJournal)
	mux.HandleFunc("POST /api/restore", srv.handleRestore)
	mux.HandleFunc("GET /api/apps", srv.handleApps)
	mux.HandleFunc("GET /api/app/footprint", srv.handleAppFootprint)
	mux.HandleFunc("GET /api/app/icon", srv.handleAppIcon)
	mux.HandleFunc("POST /api/app/leftovers", srv.handleAppLeftovers)
	mux.HandleFunc("POST /api/app/leftovers/delete", srv.handleAppLeftoversDelete)
	mux.HandleFunc("POST /api/app/uninstall", srv.handleAppUninstall)
	mux.HandleFunc("POST /api/apps/uninstall", srv.handleAppsUninstallBatch)
	mux.HandleFunc("GET /api/startup", srv.handleStartup)
	mux.HandleFunc("POST /api/startup/toggle", srv.handleStartupToggle)
	mux.HandleFunc("POST /api/startup/delete", srv.handleStartupDelete)
	mux.HandleFunc("GET /api/traces", srv.handleTraces)
	mux.HandleFunc("POST /api/traces/delete", srv.handleTracesDelete)
	mux.HandleFunc("POST /api/reveal", srv.handleReveal)
	mux.HandleFunc("GET /api/traces/exclusions", srv.handleTracesExclusionsGet)
	mux.HandleFunc("POST /api/traces/exclusions/add", srv.handleTracesExclusionsAdd)
	mux.HandleFunc("POST /api/traces/exclusions/remove", srv.handleTracesExclusionsRemove)
	mux.HandleFunc("GET /api/guardrails", srv.handleGuardrailsGet)
	mux.HandleFunc("POST /api/guardrails", srv.handleGuardrailsSet)
	mux.HandleFunc("GET /api/settings", srv.handleSettingsGet)
	mux.HandleFunc("POST /api/settings", srv.handleSettingsSet)
	mux.HandleFunc("DELETE /api/logs", srv.handleLogsClear)
	mux.HandleFunc("DELETE /api/journal", srv.handleJournalClear)
	mux.HandleFunc("GET /api/rules/user", srv.handleUserRulesGet)
	mux.HandleFunc("PUT /api/rules/user", srv.handleUserRulesPut)
	mux.HandleFunc("DELETE /api/rules/user", srv.handleUserRulesDelete)
	mux.HandleFunc("GET /api/rules/export", srv.handleRulesExport)
	mux.HandleFunc("DELETE /api/folders", srv.handleCustomFolderDelete)
	mux.HandleFunc("POST /api/folders/pick", srv.handleCustomFolderPick)
	mux.HandleFunc("POST /api/onboarded", srv.handleOnboarded)
	mux.HandleFunc("GET /api/nudge", srv.handleNudgeStatus)
	mux.HandleFunc("POST /api/nudge", srv.handleNudgeToggle)
	mux.Handle("/", logging(noCache(http.FileServer(http.Dir(root)))))

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot bind %s: %w", addr, err)
	}
	fmt.Printf("wPurge at http://127.0.0.1:%d  (read-only until you confirm a clean)\n", port)
	handler := hostGuard("127.0.0.1", mux)
	handler = tokenFence(os.Getenv("APPDECK_TOKEN"), handler)
	httpSrv := &http.Server{Handler: handler}
	return httpSrv.Serve(ln)
}

/* ---------- http plumbing (mirrors the Itihasas server) ---------- */

func resolvePort(args []string) (int, error) {
	if len(args) > 0 {
		return parsePort(args[0])
	}
	if env, ok := os.LookupEnv("PORT"); ok && env != "" {
		return parsePort(env)
	}
	return defaultPort, nil
}

func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("invalid port %q: must be an integer like 8212", s)
	}
	return port, nil
}

func resolveRoot() string {
	if r := strings.TrimSpace(os.Getenv("WPURGE_ROOT")); r != "" {
		return absPath(r)
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		exeDir := filepath.Dir(exe)
		if hasIndexHTML(exeDir) {
			return absPath(exeDir)
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		return absPath(cwd)
	}
	return "."
}

func hasIndexHTML(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, "index.html"))
	return err == nil && !fi.IsDir()
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func seedMimeTypes() {
	for ext, typ := range map[string]string{
		".css":  "text/css; charset=utf-8",
		".html": "text/html; charset=utf-8",
		".js":   "text/javascript; charset=utf-8",
		".json": "application/json; charset=utf-8",
		".png":  "image/png",
		".svg":  "image/svg+xml",
		".md":   "text/markdown; charset=utf-8",
	} {
		_ = mime.AddExtensionType(ext, typ)
	}
}

func noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  int64
}

func (w *statusWriter) WriteHeader(code int) {
	w.Header().Set("Cache-Control", "no-cache")
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.wrote += int64(n)
	return n, err
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			fmt.Printf("%s %s -> %d (%d bytes)\n", r.Method, r.URL.Path, sw.status, sw.wrote)
		}
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

/* ---------- environment ---------- */

// homeDir returns the effective home directory. DESCALE_HOME overrides it,
// which is how the fixture tests run the whole engine against a synthetic
// tree instead of the operator's real home.
func homeDir() string {
	if h := strings.TrimSpace(os.Getenv("WPURGE_HOME")); h != "" {
		return absPath(h)
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

func (s *server) osVersionString() string {
	s.osVersionMu.Lock()
	defer s.osVersionMu.Unlock()
	if s.osVersion != "" {
		return s.osVersion
	}
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
			s.osVersion = strings.TrimSpace(string(out))
		}
	case "windows":
		s.osVersion = ""
	case "linux":
		// /etc/os-release is the one stable identity across distros
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					s.osVersion = strings.Trim(strings.TrimSpace(v), `"`)
					break
				}
			}
		}
	}
	return s.osVersion
}

func resolveVars(db *RulesDB) map[string]string {
	vars := map[string]string{}
	for _, v := range db.Vars {
		if v.Env != "" {
			if val := strings.TrimSpace(os.Getenv(v.Env)); val != "" {
				vars[v.Name] = val
				continue
			}
		}
		if v.Exec != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.CommandContext(ctx, "cmd", "/c", v.Exec)
			} else {
				cmd = exec.CommandContext(ctx, "sh", "-c", v.Exec)
			}
			cmd.Env = append(os.Environ(), "LC_ALL=C")
			cmd.WaitDelay = 200 * time.Millisecond
			out, err := cmd.Output()
			cancel()
			if err == nil {
				if val := strings.TrimSpace(string(out)); val != "" && !strings.Contains(val, "\n") {
					vars[v.Name] = val
					continue
				}
			}
		}
		if val, ok := v.Fallback[runtime.GOOS+"/"+runtime.GOARCH]; ok {
			vars[v.Name] = val
		} else if val, ok := v.Fallback["*"]; ok {
			vars[v.Name] = val
		}
	}
	return vars
}

func expand(p string, vars map[string]string, home string) string {
	for k, v := range vars {
		p = strings.ReplaceAll(p, "{"+k+"}", v)
	}
	switch {
	case p == "~":
		return home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(home, p[2:])
	}
	return absPath(p)
}

func ruleApplies(r *Rule) bool {
	return listHas(r.OS, runtime.GOOS) && listHas(r.Arch, runtime.GOARCH)
}

func listHas(list []string, v string) bool {
	return len(list) == 0 || contains(list, v)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var (
	adminMu     sync.Mutex
	adminCached *bool
)

// isAdmin answers "is this process elevated?" — on Windows via `net session`
// (succeeds only for administrators), elsewhere via euid. Cached per run.
func isAdmin() bool {
	adminMu.Lock()
	defer adminMu.Unlock()
	if adminCached != nil {
		return *adminCached
	}
	elevated := false
	switch runtime.GOOS {
	case "windows":
		elevated = exec.Command("net", "session").Run() == nil
	default:
		elevated = os.Geteuid() == 0
	}
	adminCached = &elevated
	return elevated
}

// binaryKnownAt checks the well-known install locations in addition to
// $PATH: GUI-launched processes (AppDeck) get a minimal PATH that misses
// /opt/homebrew/bin, which would mark installed tools as unavailable.
func binaryKnownAt(name string) bool {
	if runtime.GOOS == "windows" {
		return false // PATH-only on Windows
	}
	for _, dir := range []string{
		"/opt/homebrew/bin", "/opt/homebrew/sbin",
		"/usr/local/bin", "/usr/local/sbin",
		"/usr/bin", "/bin", "/snap/bin",
	} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// trashDirPath is the Trash root where cleaned files become recoverable:
// the freedesktop Trash on Linux (files/ + info/), ~/.Trash on macOS, and
// a private restorable folder on Windows (the Recycle Bin needs a shell
// API wPurge does not use).
func trashDirPath() string {
	return trashDirPathFor(runtime.GOOS, homeDir())
}

// trashDirPathFor is the pure form, so the Linux XDG behavior is testable
// on any OS.
func trashDirPathFor(goos, home string) string {
	switch goos {
	case "windows":
		return filepath.Join(home, ".wpurge", "trash")
	case "linux":
		return filepath.Join(home, ".local", "share", "Trash")
	default:
		return filepath.Join(home, ".Trash")
	}
}

// trashFilesDir is where trashed items land. On Linux the freedesktop spec
// keeps files and their .trashinfo records in sibling folders; the other
// OSes have no info sidecar.
func trashFilesDir() string {
	return trashFilesDirFor(runtime.GOOS, trashDirPath())
}

func trashFilesDirFor(goos, trashDir string) string {
	if goos == "linux" {
		return filepath.Join(trashDir, "files")
	}
	return trashDir
}

// trashInfoPath is the .trashinfo sidecar for a trashed item (Linux only;
// empty string elsewhere).
func trashInfoPath(trashDir, name string) string {
	return trashInfoPathFor(runtime.GOOS, trashDir, name)
}

func trashInfoPathFor(goos, trashDir, name string) string {
	if goos != "linux" {
		return ""
	}
	return filepath.Join(trashDir, "info", name+".trashinfo")
}

// trashInfoContent is the freedesktop .trashinfo body: original path and
// deletion date, so a file manager's "Restore" works.
func trashInfoContent(origPath string, deletedAt time.Time) string {
	return fmt.Sprintf("[Trash Info]\nPath=%s\nDeletionDate=%s\n",
		origPath, deletedAt.Format("2006-01-02"))
}

// writeTrashInfo records the sidecar (Linux only; a no-op elsewhere).
func writeTrashInfo(trashDir, name, origPath string) {
	info := trashInfoPath(trashDir, name)
	if info == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(info), 0o755); err != nil {
		return
	}
	_ = os.WriteFile(info, []byte(trashInfoContent(origPath, time.Now())), 0o644)
}

// removeTrashInfo drops the sidecar when the item is restored (Linux only).
func removeTrashInfo(trashDir, name string) {
	if info := trashInfoPath(trashDir, name); info != "" {
		_ = os.Remove(info)
	}
}

// procsSnapshot captures the running process names in ONE `ps` call —
// the app list used to spawn one pgrep per application (N process spawns
// per list build, re-paid by every icon request). Indexes the basename of
// the full command path (`ps -axo comm=`): on macOS that is the executable
// name, on Linux the kernel's 15-char comm — the same string `pgrep -x`
// matched, so detection semantics are unchanged. Empty on Windows, which
// has no detection; ok=false when the process list cannot be read.
func procsSnapshot() (map[string]bool, bool) {
	if runtime.GOOS == "windows" {
		return nil, true // no detection on Windows; nothing to guard
	}
	out, err := exec.Command("ps", "-axo", "comm=").Output()
	if err != nil {
		return nil, false
	}
	procs := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		if i := strings.LastIndexByte(p, '/'); i >= 0 {
			p = p[i+1:]
		}
		procs[p] = true
	}
	return procs, true
}

// runningApps detects named processes from one ps snapshot. On Windows
// detection is not implemented and simply reports nothing running.
// ok=false means "cannot check" (the process list failed): callers must
// then fail safe — a rule that skips itself while an app is running must
// never clean just because the check was impossible.
func runningApps(names []string) (running []string, ok bool) {
	procs, ok := procsSnapshot()
	if !ok {
		return nil, false
	}
	for _, name := range names {
		if procs[name] {
			running = append(running, name)
		}
	}
	return running, true
}

/* ---------- scanning ---------- */

// rulesPubKey is the ed25519 public key that signs the built-in rules
// files. Empty string = unsigned local mode (any local edits are accepted).
// Generate a keypair with `wpurge rules genkeys`; anyone holding the
// private key can sign rule updates, so keep it off shared machines.
const rulesPubKey = "57cfb7202a5b35c323f0767533087872fed4c84b05a3e6c9472a48e41c313f90"

type collected struct {
	roots   []string
	files   []string
	bytes   int64
	count   int
	samples map[string]int64
	notes   []string
	// rootBytes and rootCounts parallel roots: each matched directory's own
	// recursive size and file count, so a clean that trashes roots as units
	// journals the moved bytes/files per root (a failed root adds nothing).
	rootBytes  []int64
	rootCounts []int
	// blocked counts paths the scanner could not read at all (macOS TCC,
	// unix permissions, Windows ACLs). A rule with blocked > 0 and no
	// readable files must never report a clean "0 B · 0 files" — that
	// zero is "couldn't look", not "nothing there".
	blocked int
}

// unreadableNote renders a directory the scanner could not read, with the
// OS-specific way to fix it. Consistent across darwin/linux/windows.
func unreadableNote(dir string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Base(dir) + ": unreadable (macOS privacy protection — grant the app launching wPurge Full Disk Access in System Settings › Privacy & Security)"
	case "windows":
		return filepath.Base(dir) + ": unreadable (check folder permissions / run wPurge elevated)"
	default:
		return filepath.Base(dir) + ": unreadable (check ownership and permissions)"
	}
}

// accessHint is the short remediation shown for a fully blocked rule.
func accessHint() string {
	switch runtime.GOOS {
	case "darwin":
		return "grant the app that launches wPurge Full Disk Access (System Settings › Privacy & Security)"
	case "windows":
		return "check folder permissions or run wPurge elevated"
	default:
		return "check ownership and permissions of the listed folders"
	}
}

// dirReadable reports whether dir can actually be listed. A plain Lstat is
// not enough: macOS TCC allows stat on ~/.Trash but fails open/readdir with
// EPERM, so the probe must attempt a real directory read. Works uniformly
// across unix and windows (ACL failures surface as error from Open).
func dirReadable(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	_, err = f.Readdirnames(1)
	f.Close()
	return err == nil || errors.Is(err, io.EOF)
}

// checkBlockedPatterns guards the "zero matches" case: Go's filepath.Glob
// swallows read errors, so a privacy-protected directory looks exactly like
// an empty one. When a pattern with a wildcard produced nothing, stat the
// literal prefix and probe it; existing-but-unreadable is recorded as
// blocked. Patterns without a wildcard are skipped: Glob returning nothing
// there genuinely means "no such path".
func checkBlockedPatterns(c *collected, rawPattern, pat string, matchCount int) {
	if matchCount > 0 || !strings.ContainsAny(pat, "*?[") {
		return
	}
	prefix := pat
	if i := strings.LastIndexAny(pat, `/\`); i >= 0 {
		prefix = pat[:i+1]
	} else {
		prefix = ""
	}
	if prefix == "" || strings.ContainsAny(prefix, "*?[") {
		return
	}
	prefix = strings.TrimSuffix(prefix, string(os.PathSeparator))
	if fi, err := os.Lstat(prefix); err != nil || !fi.IsDir() {
		return
	}
	if !dirReadable(prefix) {
		c.blocked++
		c.notes = append(c.notes, unreadableNote(prefix))
	}
}

// excluded reports whether path is covered by an exclude entry. Two
// semantics, chosen by the entry's own shape://   - an entry ending in "." (e.g. ".../Caches/com.apple.") is a raw string
//
//	  prefix — it covers every bundle-id that starts with it, and children;
//	- any other entry matches exactly or as a containing directory.
//
// Broad globs are not supported in excludes, on purpose: wide globs are how
// cleaning tools eat user data.
func excluded(path string, ex []string) bool {
	sep := string(os.PathSeparator)
	for _, e := range ex {
		if path == e {
			return true
		}
		if strings.HasSuffix(e, ".") {
			if strings.HasPrefix(path, e) {
				return true
			}
			continue
		}
		if strings.HasPrefix(path, e+sep) {
			return true
		}
	}
	return false
}

// collect walks every rule path (after var/~ expansion and globbing) and
// returns the matching files, sizes and per-root top-level samples. It is
// the single source of truth for both /api/scan (sizes) and /api/clean
// (file list), so what the report showed is exactly what cleaning touches.
// Discovery rules walk their start directories for artifact directories
// (node_modules, __pycache__, a cargo target/, …) instead of globbing.
func collect(r *Rule, vars map[string]string, home string) (*collected, error) {
	c := &collected{samples: map[string]int64{}}
	var cutoff time.Time
	if days := r.effectiveMinAgeDays(); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	ex := make([]string, 0, len(r.Exclude))
	for _, e := range r.Exclude {
		ex = append(ex, expand(e, vars, home))
	}

	if r.isDiscover() {
		discoverCollect(c, r, ex, cutoff, vars, home)
		return c, nil
	}

	for _, pattern := range r.Paths {
		pat := expand(pattern, vars, home)
		if strings.Contains(pat, "{") {
			// A {var} could not be resolved on this machine — skip the
			// pattern rather than guessing at a literal "{...}" path.
			c.notes = append(c.notes, "unresolved variable in "+pattern)
			continue
		}
		matches, err := filepath.Glob(pat)
		if err != nil {
			c.notes = append(c.notes, "bad pattern "+pattern)
			continue
		}
		checkBlockedPatterns(c, pattern, pat, len(matches))
		sort.Strings(matches)
		for _, match := range matches {
			if excluded(match, ex) {
				continue
			}
			if reason := criticalReason(match); reason != "" {
				c.notes = append(c.notes, "skipped "+reason)
				continue
			}
			fi, err := os.Lstat(match)
			if err != nil {
				continue
			}
			if !fi.IsDir() {
				// A pattern that names a file directly (e.g. Downloads/*.pkg).
				if !cutoff.IsZero() && fi.ModTime().After(cutoff) {
					continue
				}
				c.roots = append(c.roots, match)
				c.rootBytes = append(c.rootBytes, fi.Size())
				c.rootCounts = append(c.rootCounts, 1)
				c.files = append(c.files, match)
				c.bytes += fi.Size()
				c.count++
				c.samples[filepath.Base(match)] += fi.Size()
				continue
			}
			// Refuse to treat the home directory itself (or anything above
			// it) as a cleanable root — a typo'd rule must fail safe.
			if match == home || match == string(os.PathSeparator) {
				c.notes = append(c.notes, "skipped unsafe root "+pattern)
				continue
			}
			walkRoot(c, match, ex, cutoff)
		}
	}
	return c, nil
}

// walkRoot sizes one matched directory into c: files, bytes, per-root
// top-level samples. Shared by the static path rules and discovery — the
// same contract, so a discovery rule's numbers are exact the same way.
func walkRoot(c *collected, match string, ex []string, cutoff time.Time) {
	var bytes int64
	var count int
	samples := map[string]int64{}
	_ = filepath.WalkDir(match, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			c.notes = append(c.notes, filepath.Base(path)+": unreadable")
			if path == match {
				// The root itself is unreadable (TCC/ACL) — count it
				// so the rule reports blocked, not a fake zero.
				c.blocked++
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if excluded(path, ex) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// the protected-path guard applies at every depth, not just
		// to the top-level glob match
		if reason := criticalReason(path); reason != "" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if !cutoff.IsZero() && info.ModTime().After(cutoff) {
			return nil
		}
		c.files = append(c.files, path)
		bytes += info.Size()
		count++
		if rel, err := filepath.Rel(match, path); err == nil {
			first := rel
			if i := strings.Index(rel, string(os.PathSeparator)); i > 0 {
				first = rel[:i]
			}
			samples[first] += info.Size()
		}
		return nil
	})
	c.roots = append(c.roots, match)
	c.rootBytes = append(c.rootBytes, bytes)
	c.rootCounts = append(c.rootCounts, count)
	c.bytes += bytes
	c.count += count
	for k, v := range samples {
		c.samples[k] += v
	}
}

// markerMatches reports whether the discovery rule's marker files are
// present — beside the matched directory by default (Cargo.toml next to a
// target/, package.json beside a .next/) or inside it for markerIn "self"
// (pyvenv.cfg inside a venv). No marker = the name match alone decides.
func markerMatches(r *Rule, dir string) bool {
	if len(r.Marker) == 0 {
		return true
	}
	base := filepath.Dir(dir)
	if r.MarkerIn == "self" {
		base = dir
	}
	for _, m := range r.Marker {
		if _, err := os.Stat(filepath.Join(base, m)); err == nil {
			return true
		}
	}
	return false
}

// discoverCollect walks each start directory looking for artifact
// directories named in the rule (node_modules, __pycache__, target, …).
// It stats directories only — file costs come from sizing each match via
// walkRoot, the same walk the static rules use. A matched directory is a
// Trash unit (cleaning moves it whole) and is never descended into; so is
// any directory carrying an artifact name, marker or not. Unreadable
// start roots count as blocked so a TCC-walled tree reports "couldn't
// look", never a fake zero.
func discoverCollect(c *collected, r *Rule, ex []string, cutoff time.Time, vars map[string]string, home string) {
	names := make(map[string]bool, len(r.Discover))
	for _, n := range r.Discover {
		names[strings.ToLower(n)] = true
	}
	depth := r.MaxDepth
	if depth <= 0 {
		depth = discoveryMaxDepth
	}
	var walk func(dir string, level int)
	walk = func(dir string, level int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if level == 0 {
				c.blocked++
			}
			c.notes = append(c.notes, filepath.Base(dir)+": unreadable")
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() {
				continue
			}
			lower := strings.ToLower(name)
			if discoverySkipNames[lower] {
				continue
			}
			p := filepath.Join(dir, name)
			if names[lower] {
				// An artifact directory: a match when its marker agrees
				// (a bare name alone would hit unrelated directories),
				// never descended into either way. A match the guardrails
				// protect is dropped quietly — it is simply not proposed,
				// the way every other scanner drops protected paths.
				if level > 0 && markerMatches(r, p) && !excluded(p, ex) && criticalReason(p) == "" {
					walkRoot(c, p, ex, cutoff)
				}
				continue
			}
			if level < depth {
				walk(p, level+1)
			}
		}
	}
	for _, from := range r.DiscoverFrom {
		f := expand(from, vars, home)
		if fi, err := os.Stat(f); err != nil || !fi.IsDir() {
			c.notes = append(c.notes, "discovery root missing: "+from)
			continue
		}
		walk(f, 0)
	}
}

func topSamples(m map[string]int64, n int) []Sample {
	type kv struct {
		k string
		v int64
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	out := make([]Sample, 0, n)
	for i, e := range list {
		if i == n {
			break
		}
		out = append(out, Sample{Name: e.k, SizeBytes: e.v})
	}
	return out
}

// globLiteralPrefix strips the first path segment carrying a glob
// metacharacter, returning the literal path above it — the deepest
// directory whose existence can be stat'ed without expanding the pattern.
// A fully literal path returns itself.
func globLiteralPrefix(pat string) string {
	segs := strings.Split(filepath.ToSlash(pat), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if strings.ContainsAny(segs[i], "*?[") {
			if i == 0 {
				return ""
			}
			return strings.Join(segs[:i], "/")
		}
	}
	return strings.Join(segs, "/")
}

// ruleTargetsPresent reports whether a rule points at anything that exists
// on this machine: at least one of its paths (or the literal directory a
// glob lives in) is on disk — for a discovery rule, one of its start
// directories. A rule whose every target is absent is dormant — it can
// never have anything to clean, so it reports "not present" instead of a
// hollow "0 B · 0 files", and its Settings checkbox would be noise.
func ruleTargetsPresent(r *Rule, vars map[string]string, home string) bool {
	if r.isDiscover() {
		for _, from := range r.DiscoverFrom {
			if fi, err := os.Stat(expand(from, vars, home)); err == nil && fi.IsDir() {
				return true
			}
		}
		return false
	}
	for _, pattern := range r.Paths {
		pat := expand(pattern, vars, home)
		if strings.Contains(pat, "{") {
			continue // unresolvable var — that target cannot exist here
		}
		prefix := globLiteralPrefix(pat)
		if prefix == "" || prefix == "/" || prefix == "~" {
			continue // nothing meaningful to stat
		}
		if _, err := os.Stat(prefix); err == nil {
			return true
		}
	}
	return false
}

// scanRule evaluates one rule against this machine. It is used by both the
// scan report and the clean plan, so the UI always shows what cleaning
// would touch right now — never a stale number.
func scanRule(r *Rule, vars map[string]string, home string) RuleResult {
	res := RuleResult{
		ID: r.ID, Title: r.Title, Description: r.Description,
		Category: r.Category, Safety: r.Safety, Regen: r.Regen,
		Action: r.Action, Permanent: r.Permanent,
		Source: r.Source, Comeback: r.Comeback,
	}
	if res.Action == "" {
		res.Action = "trash"
	}
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	if !r.enabled() {
		res.Status = "disabled"
		res.Reason = "disabled in rules file"
		return res
	}
	if !ruleApplies(r) {
		res.Status = "unavailable"
		res.Reason = "rule targets a different OS/arch"
		return res
	}
	if r.RequiresAdmin && !isAdmin() {
		res.Status = "unavailable"
		res.Reason = "requires an administrator (run wPurge elevated)"
		return res
	}
	if r.Requires != nil {
		if r.Requires.Binary != "" {
			if _, err := exec.LookPath(r.Requires.Binary); err != nil && !binaryKnownAt(r.Requires.Binary) {
				res.Status = "unavailable"
				res.Reason = r.Requires.Binary + " not installed"
				return res
			}
		}
		for _, d := range r.Requires.Dirs {
			if _, err := os.Stat(expand(d, vars, home)); err != nil {
				res.Status = "unavailable"
				res.Reason = filepath.Base(expand(d, vars, home)) + " not present"
				return res
			}
		}
	}
	if len(r.RunningApps) > 0 {
		running, ok := runningApps(r.RunningApps)
		if !ok {
			res.Status = "unavailable"
			res.Reason = "cannot verify running apps (process list unavailable)"
			return res
		}
		if len(running) > 0 {
			res.Status = "skipped"
			res.Reason = "app running: " + strings.Join(running, ", ")
			return res
		}
	}
	if r.Action == "command" {
		res.Status = "command"
		res.Reason = "runs: " + r.Command
		return res
	}
	if !ruleTargetsPresent(r, vars, home) {
		// Dormant: every folder this rule points at is absent — the tool
		// was never installed (or never wrote data). There is nothing to
		// clean today, and saying "0 B · 0 files" would be noise. If the
		// tool shows up later, the next scan finds the rule again: this
		// is re-checked fresh on every scan.
		res.Status = "unavailable"
		res.Reason = "not present on this machine yet — nothing to clean"
		return res
	}

	c, err := collect(r, vars, home)
	if err != nil {
		res.Status = "unavailable"
		res.Reason = err.Error()
		return res
	}
	if r.isDiscover() && len(c.roots) == 0 {
		// Nothing on this machine matches the artifact names — the rule is
		// dormant until a project creates them, and the next scan finds it
		// again fresh.
		res.Status = "unavailable"
		res.Reason = "no " + strings.Join(r.Discover, "/") + " folders on this machine"
		return res
	}
	if (c.blocked > 0 && c.count == 0) || (r.TrashRoots && len(c.notes) > 0) {
		// Whole-root moves require a complete scan: moving a tree with any
		// unreadable branch would hide content the report could not account
		// for. The notes carry the OS-specific access hint. Discovery walks
		// the whole home and always passes TCC-walled folders (TV, Music,
		// Photos) it cannot read — those notes surface in the reason, but a
		// rename-based Trash move cannot hide what was unreadable, so they
		// do not block; only a fully unreadable result does.
		res.Status = "blocked"
		res.SizeBytes = 0
		res.FileCount = 0
		res.Reason = strings.Join(dedupe(c.notes), "; ")
		return res
	}
	res.Status = "ok"
	res.SizeBytes = c.bytes
	res.FileCount = c.count
	// twelve, not four: the card shows the biggest four, the detail dialog
	// shows them all — one scan, two depths
	res.Samples = topSamples(c.samples, 12)
	if len(c.notes) > 0 {
		res.Reason = strings.Join(dedupe(c.notes), "; ")
	}
	return res
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (s *server) handleScan(w http.ResponseWriter, r *http.Request) {
	s.scanMu.Lock()
	if s.scanRunning {
		total := s.scanTotal
		s.scanMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"started": true, "alreadyRunning": true, "total": total})
		return
	}
	db, signed, err := s.loadRules()
	if err != nil {
		s.scanMu.Unlock()
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	home := homeDir()
	vars := resolveVars(db)
	s.scanRunning = true
	s.scanDone = 0
	s.scanSigned = signed
	s.scanTotal = len(db.Rules)
	s.scanResults = make([]RuleResult, len(db.Rules))
	s.scanEnded = time.Time{}
	total := s.scanTotal
	s.scanMu.Unlock()

	go func() {
		var wg sync.WaitGroup
		// 16, not 6: rule walks are I/O-bound directory reads — the engine
		// measures hundreds of thousands of files per scan, and six workers
		// underutilize an SSD (walks touch distinct trees, so there is no
		// contention to fear).
		sem := make(chan struct{}, 16)
		for i := range db.Rules {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				res := scanRule(&db.Rules[i], vars, home)
				s.scanMu.Lock()
				s.scanResults[i] = res
				s.scanDone++
				s.scanMu.Unlock()
			}(i)
		}
		wg.Wait()
		s.scanMu.Lock()
		s.scanRunning = false
		s.scanEnded = time.Now()
		s.scanMu.Unlock()
	}()
	writeJSON(w, http.StatusOK, map[string]any{"started": true, "total": total})
}

// handleScanPoll reports job progress; once the job is finished it returns
// the fully assembled report (exactly the shape the old synchronous
// endpoint produced, so the UI renders the same way).
func (s *server) handleScanPoll(w http.ResponseWriter, r *http.Request) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	if s.scanRunning {
		completed := make([]RuleResult, 0, s.scanDone)
		for _, res := range s.scanResults {
			if res.ID != "" {
				completed = append(completed, res)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"running": true, "done": s.scanDone, "total": s.scanTotal, "completed": completed,
		})
		return
	}
	if s.scanResults == nil || s.scanEnded.IsZero() {
		writeJSON(w, http.StatusOK, map[string]any{"running": false})
		return
	}
	rep := s.buildReport(s.scanResults, s.scanEnded, time.Since(s.scanEnded).Milliseconds()+1)
	rep.RulesSigned = s.scanSigned
	writeJSON(w, http.StatusOK, map[string]any{"running": false, "report": rep})
}

// buildReport assembles the wire report from per-rule results; shared by
// the poll endpoint and the CLI.
func (s *server) buildReport(results []RuleResult, at time.Time, durationMs int64) Report {
	rep := Report{
		GeneratedAt: at.UTC().Format(time.RFC3339),
		Version:     appVersion,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		ArchLabel:   archLabel(),
		OSVersion:   s.osVersionString(),
		Home:        homeDir(),
		Rules:       results,
		DurationMs:  durationMs,
	}
	rep.Bin = binInfo(results, binNounFor(runtime.GOOS))
	for _, res := range results {
		if res.Status != "ok" || isBinRule(res) {
			continue
		}
		rep.TotalBytes += res.SizeBytes
		rep.TotalFiles += res.FileCount
		if res.Safety == "safe" {
			rep.SafeBytes += res.SizeBytes
			// verdict split: how the safe tier comes back
			switch res.Regen {
			case "rebuild":
				rep.RebuildBytes += res.SizeBytes
			case "redownload":
				rep.DownloadBytes += res.SizeBytes
			}
		} else {
			rep.ReviewBytes += res.SizeBytes
		}
	}
	return rep
}

func archLabel() string {
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		return "Apple Silicon"
	}
	return runtime.GOARCH
}

/* ---------- cleaning ---------- */

type cleanRequest struct {
	Rules   []string `json:"rules"`
	Confirm bool     `json:"confirm"`
}

func (s *server) handleClean(w http.ResponseWriter, r *http.Request) {
	var req cleanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad request body")
		return
	}
	result, err := s.cleanRules(req.Rules, req.Confirm)
	if err != nil {
		if ae, ok := err.(*appError); ok {
			fail(w, ae.code, ae.msg)
			return
		}
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// appError carries an HTTP status through the shared engine so both the
// dashboard and the CLI get the same refusals with the same messages.
type appError struct {
	code int
	msg  string
}

func (e *appError) Error() string { return e.msg }

// cleanRules is the single engine behind /api/clean and `descale clean`:
// rule IDs in, verified plan or journalled execution out. Paths never come
// from the caller.
func (s *server) cleanRules(ids []string, confirm bool) (map[string]any, error) {
	var log stepLogger
	log.addf("clean requested: %d rule(s) [%s]", len(ids), strings.Join(ids, ", "))
	if len(ids) == 0 {
		return nil, &appError{http.StatusBadRequest, "no rules selected"}
	}
	db, _, err := s.loadRules()
	if err != nil {
		return nil, err
	}
	home := homeDir()
	vars := resolveVars(db)
	byID := map[string]*Rule{}
	for i := range db.Rules {
		byID[db.Rules[i].ID] = &db.Rules[i]
	}
	var selected []*Rule
	for _, id := range ids {
		rule := byID[id]
		if rule == nil {
			return nil, &appError{http.StatusBadRequest, "unknown rule: " + id}
		}
		if !rule.enabled() {
			return nil, &appError{http.StatusBadRequest, "rule is disabled: " + id}
		}
		selected = append(selected, rule)
	}
	// A permanent rule (action "delete", or a command rule explicitly marked
	// permanent like Empty-the-Recycle-Bin) is irreversible — it must never
	// share a session with trash-action rules, or it would destroy the very
	// files this session just made restorable.
	if len(selected) > 1 {
		for _, rule := range selected {
			if rule.Action == "delete" || rule.Permanent {
				return nil, &appError{http.StatusBadRequest,
					"\"" + rule.Title + "\" is permanent and must be run alone, not bundled with other rules"}
			}
		}
	}

	if !confirm {
		// Plan-only: exactly what the confirm step shows the user.
		plan := make([]RuleResult, 0, len(selected))
		var total int64
		var files int
		for _, rule := range selected {
			res := scanRule(rule, vars, home)
			if res.Status == "blocked" {
				return nil, &appError{http.StatusForbidden,
					"\"" + rule.Title + "\" could not be scanned: " + res.Reason + ". Fix access, rescan, then retry — never clean blind."}
			}
			plan = append(plan, res)
			total += res.SizeBytes
			files += res.FileCount
		}
		return map[string]any{
			"confirmRequired": true, "plan": plan, "totalBytes": total, "files": files,
		}, nil
	}

	trashDir := trashDirPath()
	_ = os.MkdirAll(trashFilesDir(), 0o755)
	entry := JournalEntry{
		ID:     fmt.Sprintf("e%d", time.Now().UnixNano()),
		At:     time.Now().UTC().Format(time.RFC3339),
		Action: "clean",
	}
	var failures []map[string]string
	husksRemoved := 0

	for _, rule := range selected {
		log.addf("rule %q (%s, action %s): starting", rule.Title, rule.ID, rule.Action)
		ruleFailures := 0
		switch rule.Action {
		case "command":
			log.addf("running command: %s", rule.Command)
			out, err := runCommand(rule.Command)
			line := rule.Command
			if err != nil {
				log.addf("FAILED command: %v — output: %s", err, truncateStr(out, 200))
				line += " (failed: " + err.Error() + ")"
				ruleFailures++
			} else {
				log.addf("ok — output: %s", truncateStr(out, 200))
			}
			entry.Commands = append(entry.Commands, line+": "+out)
			entry.Rules = append(entry.Rules, rule.ID)
			// journal checkpoint: commands are part of the restorable record
			s.saveJournal(entry)
		default:
			// Enforce the running-app guard here too, not just in the
			// report: a rule the UI shows as skipped must never be
			// cleanable, even via a direct API call. A machine that cannot
			// check (process list failed) is refused the same way — fail safe.
			if len(rule.RunningApps) > 0 {
				running, ok := runningApps(rule.RunningApps)
				if !ok {
					log.addf("REFUSED: cannot verify running apps (process list unavailable) — rule skipped")
					failures = append(failures, map[string]string{"rule": rule.ID, "path": "-", "error": "cannot verify running apps (process list unavailable) — rescan and retry"})
					ruleFailures++
					continue
				}
				if len(running) > 0 {
					log.addf("REFUSED: app running (%s) — rule skipped", strings.Join(running, ", "))
					failures = append(failures, map[string]string{"rule": rule.ID, "path": "-", "error": "app running: " + strings.Join(running, ", ")})
					ruleFailures++
					continue
				}
			}
			c, err := collect(rule, vars, home)
			if err != nil {
				log.addf("FAILED collect: %v", err)
				failures = append(failures, map[string]string{"rule": rule.ID, "path": "-", "error": err.Error()})
				ruleFailures++
				continue
			}
			if (c.blocked > 0 && c.count == 0) || (rule.TrashRoots && len(c.notes) > 0) {
				// Refuse a whole-root move if any part of the tree was unreadable.
				// Discovery notes unreadable folders it passed (TCC walls on
				// TV/Music/Photos are routine) but only refuses when nothing
				// readable was found — see scanRule.
				log.addf("REFUSED: targets unreadable (%s) — fix access, rescan and retry", strings.Join(dedupe(c.notes), "; "))
				failures = append(failures, map[string]string{"rule": rule.ID, "path": "-",
					"error": "targets unreadable (" + strings.Join(dedupe(c.notes), "; ") + ") — fix access, rescan and retry"})
				ruleFailures++
				continue
			}
			var movedBytes int64
			var moved int
			if rule.TrashRoots || rule.isDiscover() {
				// Whole-directory Trash moves: a trashRoots rule targets one
				// exact directory; a discovery rule may match several
				// (node_modules here, node_modules there) — each is a unit,
				// each journalled individually with its own size and count.
				if rule.TrashRoots && len(c.roots) > 1 {
					err := errors.New("whole-root Trash rule matched more than one target")
					log.addf("REFUSED trash — %v", err)
					failures = append(failures, map[string]string{"rule": rule.ID, "path": "-", "error": err.Error()})
					ruleFailures++
				}
				for i, root := range c.roots {
					info, err := os.Lstat(root)
					if err != nil {
						log.addf("FAILED stat %s — %v", root, err)
						failures = append(failures, map[string]string{"rule": rule.ID, "path": root, "error": err.Error()})
						ruleFailures++
						continue
					}
					if !info.IsDir() {
						err := errors.New("whole-root Trash target is not a directory")
						log.addf("REFUSED trash %s — %v", root, err)
						failures = append(failures, map[string]string{"rule": rule.ID, "path": root, "error": err.Error()})
						ruleFailures++
						continue
					}
					dst, err := trashTo(trashDir, root)
					if err != nil {
						log.addf("FAILED trash %s — %v", root, err)
						failures = append(failures, map[string]string{"rule": rule.ID, "path": root, "error": err.Error()})
						ruleFailures++
						continue
					}
					entry.Items = append(entry.Items, JournalItem{Path: root, Trash: filepath.Base(dst)})
					movedBytes += c.rootBytes[i]
					moved++
					entry.Bytes += c.rootBytes[i]
					entry.Files += c.rootCounts[i]
				}
			} else {
				for _, f := range c.files {
					info, err := os.Lstat(f)
					if err != nil {
						log.addf("FAILED stat %s — %v", f, err)
						failures = append(failures, map[string]string{"rule": rule.ID, "path": f, "error": err.Error()})
						ruleFailures++
						continue
					}
					if rule.Action == "delete" {
						if err := forceRemove(f); err != nil {
							log.addf("FAILED delete %s — %v", f, err)
							failures = append(failures, map[string]string{"rule": rule.ID, "path": f, "error": err.Error()})
							ruleFailures++
							continue
						}
					} else {
						dst, err := trashTo(trashDir, f)
						if err != nil {
							log.addf("FAILED trash %s — %v", f, err)
							failures = append(failures, map[string]string{"rule": rule.ID, "path": f, "error": err.Error()})
							ruleFailures++
							continue
						}
						entry.Items = append(entry.Items, JournalItem{Path: f, Trash: filepath.Base(dst)})
					}
					movedBytes += info.Size()
					moved++
					entry.Bytes += info.Size()
					entry.Files++
				}
			}
			// Husk cleanup: emptying a directory leaves the directory
			// itself behind, so Empty-the-Trash piled up hollow shells
			// (an .app with an empty Contents/, the .d-collision copies)
			// that the next scan still finds at 0 B with nothing left to
			// clean. Drop each matched root whose tree is now nothing but
			// empty directories — never one that still holds a file
			// anywhere, and never a protected location. Not journalled:
			// empty directories hold nothing restorable.
			for _, root := range c.roots {
				if criticalReason(root) == "" && removeTreeIfEmpty(root) {
					husksRemoved++
				}
			}
			entry.Rules = append(entry.Rules, rule.ID)
			_ = movedBytes
			_ = moved
			log.addf("rule %q: moved %d file(s) (%s), %d husk(s) removed, %d failed",
				rule.Title, moved, fmtBytes(movedBytes), husksRemoved, ruleFailures)
			// Journal checkpoint per rule: everything that has actually
			// moved so far is on disk as restorable NOW, so a crash between
			// rules (or a refused later rule) never loses an earlier rule's
			// undo record. The entry is complete:false until the final save.
			s.saveJournal(entry)
		}
	}
	entry.Complete = true
	if entry.Files > 0 || len(entry.Items) > 0 || len(entry.Commands) > 0 {
		s.saveJournal(entry)
		log.addf("journal %s saved (%d item(s), %s) — restorable", entry.ID, entry.Files, fmtBytes(entry.Bytes))
	} else {
		log.addf("nothing moved — journal skipped")
	}

	summary := fmt.Sprintf("cleaned %d file(s) · %s → Trash · %d husk(s) · %d failed",
		entry.Files, fmtBytes(entry.Bytes), husksRemoved, len(failures))
	logPath := s.saveOpLog("clean", log.steps, summary)
	if logPath != "" {
		log.addf("log saved: %s", logPath)
	}
	return map[string]any{
		"ok":        true,
		"journalId": entry.ID,
		"bytes":     entry.Bytes,
		"files":     entry.Files,
		"husks":     husksRemoved,
		"failed":    failures,
		"commands":  entry.Commands,
		"log":       log.steps,
		"logPath":   logPath,
	}, nil
}

// trashTo moves src into trashDir (the Trash) and returns the destination
// path. A plain rename is tried first — atomic and instant on the same
// volume. A copy-to-Trash fallback is used only when rename reports a
// cross-device move; permission failures are returned directly. We deliberately do not ask
// Finder to perform the move: Finder can trigger a Touch ID/password
// authorization prompt for each protected item, outside wPurge's control.
// The copy fallback handles cross-volume moves (EXDEV: the app lives on a
// second disk/external volume) without leaving copies behind when the
// original cannot be removed.
//
// A failed fallback never leaves a half-state silently: if the copy landed
// but the original could not be removed, that exact situation is returned
// as the error (the Trash copy exists; the app is still installed).
func trashTo(trashDir, src string) (string, error) {
	filesDir := trashFilesDir()
	dst := filepath.Join(filesDir, filepath.Base(src))
	if _, err := os.Lstat(dst); err == nil {
		dst = filepath.Join(filesDir, fmt.Sprintf("%s.d%d", filepath.Base(src), time.Now().UnixNano()))
	}
	err := os.Rename(src, dst)
	if err == nil {
		writeTrashInfo(trashDir, filepath.Base(dst), src)
		return dst, nil
	}
	renameErr := err
	if !errors.Is(renameErr, syscall.EXDEV) {
		return "", renameErr
	}
	if cerr := copyTree(src, dst); cerr != nil {
		return "", fmt.Errorf("%v (copy-to-Trash fallback also failed: %v)", renameErr, cerr)
	}
	if rmErr := os.RemoveAll(src); rmErr != nil {
		return "", fmt.Errorf("a copy is in the Trash, but the original could not be removed: %v", rmErr)
	}
	writeTrashInfo(trashDir, filepath.Base(dst), src)
	return dst, nil
}

// copyTree recursively copies src to dst (dirs, files, symlinks; modes
// preserved on files). Used by trashTo's cross-volume fallback.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		default:
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode().Perm())
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, in); err != nil {
				out.Close()
				return err
			}
			return out.Close()
		}
	})
}

// StepLog is one timestamped line of a detailed operation log. Uninstall
// and deletion endpoints return their full step list so the dashboard can
// show exactly what happened — a "1 failed" must never be a dead end.
type StepLog struct {
	At  string `json:"at"`
	Msg string `json:"msg"`
}

type stepLogger struct{ steps []StepLog }

func (l *stepLogger) addf(format string, args ...any) {
	l.steps = append(l.steps, StepLog{
		At:  time.Now().Format("15:04:05"),
		Msg: fmt.Sprintf(format, args...),
	})
}

// failWithLog answers an error that carries the operation's step log, so
// even a refused request shows its trail in the dashboard.
func failWithLog(w http.ResponseWriter, code int, msg string, steps []StepLog) {
	writeJSON(w, code, map[string]any{"error": msg, "log": steps})
}

// writeJSONFile marshals v and lands it at path via a temp file + rename.
// Every state file (settings, exclusions, rules, the journal, …) goes
// through this one implementation.
func writeJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// movePath renames from→to; across volumes (the Trash may live on another
// one) rename fails, so fall back to copy + delete.
func movePath(from, to string) error {
	if err := os.Rename(from, to); err == nil {
		return nil
	}
	if _, statErr := os.Lstat(from); statErr != nil {
		return statErr // source vanished mid-move: report that, not a copy error
	}
	if err := copyTree(from, to); err != nil {
		return err
	}
	return os.RemoveAll(from)
}

// truncateStr caps a command-output line for the step log.
func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// saveOpLog persists an operation's step trail as a text file inside the
// APP FOLDER (<app root>/logs/<kind>-<timestamp>.log), pruned to the newest
// keepOpLogs. Returns the app-relative path ("" on failure — logging must
// never break the operation it describes). The dashboard shows the trail
// live; the file is the durable record for "what did that clean do".
const keepOpLogs = 50

func (s *server) saveOpLog(kind string, steps []StepLog, summary string) string {
	dir := filepath.Join(s.root, "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	name := fmt.Sprintf("%s-%s.log", kind, time.Now().Format("20060102-150405"))
	var b strings.Builder
	for _, st := range steps {
		fmt.Fprintf(&b, "%s  %s\n", st.At, st.Msg)
	}
	if summary != "" {
		fmt.Fprintf(&b, "SUMMARY  %s\n", summary)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o644); err != nil {
		return ""
	}
	s.pruneOpLogs()
	return filepath.Join("logs", name)
}

func (s *server) logsDir() string {
	return filepath.Join(s.root, "logs")
}

// pruneOpLogs deletes operation logs older than logRetentionDays() (when > 0)
// and caps the remaining files at keepOpLogs.
func (s *server) pruneOpLogs() {
	dir := s.logsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	retention := logRetentionDays()
	var cutoff time.Time
	if retention > 0 {
		cutoff = time.Now().Add(-time.Duration(retention) * 24 * time.Hour)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if retention > 0 {
			if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
				if os.Remove(filepath.Join(dir, e.Name())) == nil {
					continue
				}
			}
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for len(names) > keepOpLogs {
		if os.Remove(filepath.Join(dir, names[0])) != nil {
			break
		}
		names = names[1:]
	}
}

func (s *server) opLogCount() int {
	entries, err := os.ReadDir(s.logsDir())
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() {
			count++
		}
	}
	return count
}

func (s *server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	dir := s.logsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"deleted": 0})
			return
		}
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	deleted := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err == nil {
			deleted++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// forceRemove removes path, retrying once after adding owner write permission
// to the target and its parent directory when the OS refuses with permission
// denied (e.g. Go module cache 0555 directories or read-only files on Windows).
func forceRemove(path string) error {
	err := os.Remove(path)
	if err == nil || !errors.Is(err, os.ErrPermission) {
		return err
	}
	if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
		if info.Mode()&0o200 == 0 {
			_ = os.Chmod(path, info.Mode()|0o200)
		}
	}
	parent := filepath.Dir(path)
	if pinfo, perr := os.Stat(parent); perr == nil && pinfo.Mode()&0o200 == 0 {
		_ = os.Chmod(parent, pinfo.Mode()|0o200)
	}
	return os.Remove(path)
}

// removeTreeIfEmpty deletes root and its directory tree bottom-up, but
// only while every level is empty: the first file found anywhere stops
// that branch, so a clean can only ever clear husks it has emptied (or
// that were already empty) and never a directory that still holds data.
// Reports whether root itself was removed.
func removeTreeIfEmpty(root string) bool {
	entries, err := os.ReadDir(root)
	if err != nil {
		return false // gone, unreadable, or not a directory — nothing to do
	}
	for _, e := range entries {
		if !e.IsDir() {
			return false // a live file anchors the tree
		}
		if !removeTreeIfEmpty(filepath.Join(root, e.Name())) {
			return false
		}
	}
	return forceRemove(root) == nil
}

func runCommand(command string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", command)
	} else {
		cmd = exec.Command("sh", "-c", command)
	}
	out, err := combinedOutputTimeout(cmd, 5*time.Minute)
	return strings.TrimSpace(string(out)), err
}

func combinedOutputTimeout(cmd *exec.Cmd, timeout time.Duration) ([]byte, error) {
	done := make(chan error, 1)
	var buf syncBuffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return buf.b, errors.New("timed out")
	case err := <-done:
		return buf.b, err
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, p...)
	return len(p), nil
}

/* ---------- journal ---------- */

func (s *server) journalPath() string {
	return filepath.Join(homeDir(), ".wpurge", "journal.json")
}

// saveJournal upserts one entry: an existing entry with the same ID is
// replaced (the clean loop checkpoints its entry after every rule), a new
// one is appended. Atomic tmp+rename write, 0600.
//
// The parsed journal is cached in memory (guarded by journalMu): a big
// cache clean journals one item per moved file, which made the file tens
// of megabytes — re-reading and re-parsing it on every per-rule checkpoint
// dominated long cleans. The cache is write-through, so the on-disk file
// stays the source of truth across restarts.
func (s *server) saveJournal(entry JournalEntry) {
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	entries := s.readJournal()
	replaced := false
	for i := range entries {
		if entries[i].ID == entry.ID {
			entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, entry)
	}
	if retention := journalRetentionDays(); retention > 0 {
		cutoff := time.Now().Add(-time.Duration(retention) * 24 * time.Hour)
		var fallback time.Time
		if info, err := os.Stat(s.journalPath()); err == nil {
			fallback = info.ModTime()
		}
		entries, _ = filterJournalByCutoff(entries, cutoff, fallback)
	}
	data, err := json.MarshalIndent(entries, "", " ")
	if err != nil {
		return
	}
	path := s.journalPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
	s.journalCache = entries
	s.journalLoaded = true
}

// readJournal returns the parsed journal, from the in-memory cache once it
// is loaded. Callers must hold journalMu (saveJournal, handleJournal,
// handleRestore do).
func (s *server) readJournal() []JournalEntry {
	if s.journalLoaded {
		return s.journalCache
	}
	raw, err := os.ReadFile(s.journalPath())
	if err != nil {
		s.journalLoaded = true
		return nil
	}
	var entries []JournalEntry
	if json.Unmarshal(raw, &entries) != nil {
		entries = nil // corrupt file: start empty rather than fail forever
	}
	s.journalCache = entries
	s.journalLoaded = true
	return entries
}

func (s *server) journalCount() int {
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	return len(s.readJournal())
}

// journalEntryTime extracts the entry's timestamp from At (RFC3339), falling
// back to the nanosecond timestamp in ID ("e<unixNano>") and finally fallback
// (typically journal.json's ModTime) for legacy entries missing dates.
func journalEntryTime(e JournalEntry, fallback time.Time) time.Time {
	if e.At != "" {
		if t, err := time.Parse(time.RFC3339Nano, e.At); err == nil {
			return t
		}
	}
	if strings.HasPrefix(e.ID, "e") && len(e.ID) > 1 {
		if ns, err := strconv.ParseInt(e.ID[1:], 10, 64); err == nil && ns > 0 {
			return time.Unix(0, ns)
		}
	}
	return fallback
}

func filterJournalByCutoff(entries []JournalEntry, cutoff, fallback time.Time) ([]JournalEntry, bool) {
	kept := make([]JournalEntry, 0, len(entries))
	pruned := false
	for _, e := range entries {
		t := journalEntryTime(e, fallback)
		if !t.IsZero() && t.Before(cutoff) {
			pruned = true
			continue
		}
		kept = append(kept, e)
	}
	return kept, pruned
}

// pruneJournal removes entries older than journalRetentionDays() (when > 0)
// and persists the pruned list back to ~/.wpurge/journal.json.
func (s *server) pruneJournal() {
	retention := journalRetentionDays()
	if retention <= 0 {
		return
	}
	cutoff := time.Now().Add(-time.Duration(retention) * 24 * time.Hour)
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	entries := s.readJournal()
	if len(entries) == 0 {
		return
	}
	var fallback time.Time
	if info, err := os.Stat(s.journalPath()); err == nil {
		fallback = info.ModTime()
	}
	kept, pruned := filterJournalByCutoff(entries, cutoff, fallback)
	if !pruned {
		return
	}
	if err := writeJSONFile(s.journalPath(), kept, 0o600); err != nil {
		return
	}
	s.journalCache = kept
	s.journalLoaded = true
}

func (s *server) handleJournalClear(w http.ResponseWriter, r *http.Request) {
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	count := len(s.readJournal())
	if err := os.Remove(s.journalPath()); err != nil && !os.IsNotExist(err) {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.journalCache = nil
	s.journalLoaded = true
	writeJSON(w, http.StatusOK, map[string]any{"deleted": count})
}

// handleJournal serves the journal for the 🧾 tab. The per-item lists are
// stripped from the response: a cache clean records one item per moved
// file (hundreds of thousands), and the UI only renders counts, ids and
// restore buttons — shipping every item made the endpoint tens of
// megabytes per call. Restore works by id and reads the file server-side.
func (s *server) handleJournal(w http.ResponseWriter, r *http.Request) {
	s.journalMu.Lock()
	entries := s.readJournal()
	s.journalMu.Unlock()
	out := make([]JournalEntry, len(entries))
	for i := range entries {
		e := entries[i]
		e.Items = nil
		out[i] = e
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

func (s *server) handleRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || req.ID == "" {
		fail(w, http.StatusBadRequest, "expected {\"id\": \"...\"}")
		return
	}
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	entries := s.readJournal()
	trashDir := trashDirPath()
	for i := range entries {
		if entries[i].ID != req.ID {
			continue
		}
		if entries[i].Restored {
			fail(w, http.StatusConflict, "entry already restored")
			return
		}
		var restored, skipped, failed int
		for _, item := range entries[i].Items {
			if _, err := os.Lstat(item.Path); err == nil {
				// the spot is occupied — usually a fresh husk the app or the
				// OS recreated after the deletion. Keep it aside (restorable
				// under ~/.descale/husks) and put the trashed original back
				// in its place, so a restore never loses either copy.
				husk := filepath.Join(homeDir(), ".wpurge", "husks",
					fmt.Sprintf("%s-%09d-%s", time.Now().Format("20060102-150405"), time.Now().UnixNano()%1e9, filepath.Base(item.Path)))
				if err := os.MkdirAll(filepath.Dir(husk), 0o755); err != nil {
					skipped++
					continue
				}
				if err := movePath(item.Path, husk); err != nil {
					skipped++
					continue
				}
			}
			_ = os.MkdirAll(filepath.Dir(item.Path), 0o755)
			src := filepath.Join(trashFilesDir(), item.Trash)
			err := movePath(src, item.Path)
			if err != nil && adminRestorable(item.Path) {
				// a system-wide startup file left /Library behind the
				// administrator prompt (handleStartupDelete): going back
				// needs the same prompt
				err = adminRestoreStartup(src, item.Path)
			}
			if err != nil {
				failed++
				continue
			}
			removeTrashInfo(trashDir, item.Trash)
			restored++
		}
		// only a fully successful restore counts as restored: a partial one
		// must stay restorable in the journal
		entries[i].Restored = failed == 0 && restored > 0
		_ = writeJSONFile(s.journalPath(), entries, 0o600)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restored": restored, "skipped": skipped, "failed": failed})
		return
	}
	fail(w, http.StatusNotFound, "no such journal entry: "+req.ID)
}

/* ---------- info ---------- */

func (s *server) handleInfo(w http.ResponseWriter, r *http.Request) {
	db, signed, err := s.loadRules()
	if err != nil {
		// A rules file that fails verification must be loud, not silently
		// treated as empty — this is the endpoint the UI greets you with.
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	ruleCount := 0
	if db != nil {
		for i := range db.Rules {
			if db.Rules[i].enabled() && ruleApplies(&db.Rules[i]) {
				ruleCount++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":                "wPurge",
		"version":             appVersion,
		"os":                  runtime.GOOS,
		"arch":                runtime.GOARCH,
		"archLabel":           archLabel(),
		"osVersion":           s.osVersionString(),
		"home":                homeDir(),
		"rulesActive":         ruleCount,
		"rulesSigned":         signed,
		"guardrails":          guardrailsEnabled(),
		"onboarded":           onboardingDone(),
		"downloadsMinAgeDays": downloadsMinAge(),
		"diskFreeBytes":       diskFree(homeDir()),
		"diskTotalBytes":      diskTotal(homeDir()),
	})
}

// handleOnboarded records that the welcome banner was dismissed. The flag
// is persisted server-side because the embedded webview may not keep
// localStorage between launches.
func (s *server) handleOnboarded(w http.ResponseWriter, r *http.Request) {
	setOnboardingDone()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "onboarded": true})
}
