package collectors

import (
	"os"
	"strings"
	"testing"
)

// TestParseTopPowerRealSample runs the top parser over a sample captured
// from a real `top -l 2 -s 1 -n 60 -o power -stats pid,command,cpu,power`
// run (macOS 27, Apple Silicon): two samples, POWER column present, fixed-
// width COMMAND with ragged trailing whitespace, and the key trap -- names
// that fill the whole COMMAND column ("com.apple.AppleU 1.0  1.0") so no
// whitespace separates the name from its %CPU value.
func TestParseTopPowerRealSample(t *testing.T) {
	data, err := os.ReadFile("testdata/top-real-sample.txt")
	if err != nil {
		t.Skip("captured sample not present:", err)
	}
	rows, ok := parseTopPower(string(data))
	if !ok {
		t.Fatal("parser rejected a real sample that has a POWER column")
	}
	if len(rows) != 60 {
		t.Fatalf("want all 60 rows of the second sample, got %d", len(rows))
	}
	// every row must keep its command -- a lost name is the symptom of a
	// broken column split (the name swallowed into the numbers or vice versa)
	for _, r := range rows {
		if r.name == "" {
			t.Errorf("pid %d lost its command name", r.pid)
		}
		if r.power < 0 || r.cpu < 0 {
			t.Errorf("pid %d %q got negative values cpu=%.1f power=%.1f",
				r.pid, r.name, r.cpu, r.power)
		}
	}
	// spot-check rows that a naive whitespace split gets wrong: a full-width
	// COMMAND column runs straight into the %CPU value with no space. Keyed
	// by pid -- many processes share a name (helper processes), so only
	// the pid identifies the exact row.
	byPid := map[int]topRow{}
	for _, r := range rows {
		byPid[r.pid] = r
	}
	want := map[string]struct {
		pid        int
		cpu, power float64
	}{
		"WindowServer":     {406, 37.3, 42.6},
		"ZCode Helper":     {66670, 13.6, 15.7}, // busy row among idle twins
		"com.apple.AppleU": {529, 1.0, 1.0},     // full-width name, no separator
		"com.apple.Driver": {528, 0.9, 1.7},     // full-width name, no separator
	}
	for name, w := range want {
		r, seen := byPid[w.pid]
		if !seen {
			t.Errorf("pid %d (%q) missing from parsed output", w.pid, name)
			continue
		}
		if r.name != name {
			t.Errorf("pid %d parsed name %q, want %q", w.pid, r.name, name)
		}
		if r.cpu != w.cpu || r.power != w.power {
			t.Errorf("pid %d %q parsed cpu=%.1f power=%.1f, want %.1f/%.1f",
				w.pid, name, r.cpu, r.power, w.cpu, w.power)
		}
	}
	t.Logf("parsed %d rows; top: pid=%d %q cpu=%.1f power=%.1f",
		len(rows), rows[0].pid, rows[0].name, rows[0].cpu, rows[0].power)
}

// TestParseTopPowerNoPowerColumn: an older top without energy accounting
// must report ok=false so the caller takes the CPU-share fallback instead of
// silently storing garbage.
func TestParseTopPowerNoPowerColumn(t *testing.T) {
	out := "PID    COMMAND      %CPU\n406    WindowServer 37.3\n"
	if _, ok := parseTopPower(out); ok {
		t.Fatal("a sample with no POWER column must not parse")
	}
}

// TestParseTopPowerUsesSecondSample: the first sample is since-boot
// averages and must never be stored as "now".
func TestParseTopPowerUsesSecondSample(t *testing.T) {
	out := strings.Join([]string{
		"PID    COMMAND  %CPU POWER",
		"1      first    90.0 90.0",
		"",
		"Processes: 3 total",
		"PID    COMMAND  %CPU POWER",
		"2      second   5.0  7.0",
		"3      third    1.0  1.0",
		"",
		"Processes: 2 total",
	}, "\n")
	rows, ok := parseTopPower(out)
	if !ok || len(rows) != 2 {
		t.Fatalf("want 2 rows from the second sample, got %d (ok=%v)", len(rows), ok)
	}
	if rows[0].name != "second" || rows[1].name != "third" {
		t.Fatalf("wrong sample parsed: %+v", rows)
	}
	if rows[0].power != 7.0 || rows[0].cpu != 5.0 {
		t.Fatalf("columns swapped or mis-parsed: %+v", rows[0])
	}
}

// TestBundleAppName: helper processes fold into their parent app so a
// browser's renderers do not each become their own row.
func TestBundleAppName(t *testing.T) {
	cases := map[string]string{
		"/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/Current/Helpers/Brave Browser Helper (Renderer).app/Contents/MacOS/Brave Browser Helper (Renderer)": "Brave Browser",
		"/Applications/ZCode.app/Contents/Frameworks/ZCode Helper (Renderer).app/Contents/MacOS/ZCode Helper (Renderer)":                                                                                    "ZCode",
		"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder":                                                                                                                                     "Finder",
		"/usr/libexec/lsd": "lsd",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent": "com.apple.WebKit.WebContent",
	}
	for in, want := range cases {
		if got := bundleAppName(in); got != want {
			t.Errorf("bundleAppName(%q)\n  got  %q\n  want %q", in, got, want)
		}
	}
}

// TestNormalizeState: every OS's battery-state vocabulary maps onto one set.
func TestNormalizeState(t *testing.T) {
	cases := map[string]string{
		"discharging":      "discharging",
		"AC Power":         "ac",
		"charging":         "charging",
		"Charging":         "charging",
		"charged":          "charged",
		"Full":             "charged",
		"Not charging":     "ac",       // sysfs: resting on AC, NOT charging
		"status 3":         "status 3", // unknown Win32 codes pass through
		"":                 "",
		"unknown":          "",
		"  Discharging  ":  "discharging",
		"finishing charge": "charging",
	}
	for in, want := range cases {
		if got := normalizeState(in); got != want {
			t.Errorf("normalizeState(%q) = %q, want %q", in, got, want)
		}
	}
}
