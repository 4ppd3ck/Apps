//go:build windows

// Windows energy sampler: Windows has no per-process power API (even
// elevated), so attribution is normalized CPU share -- cumulative process
// CPU seconds from Get-Process, differenced between ticks like the Linux
// jiffies sampler. Battery %/state comes from Win32_Battery through one
// PowerShell probe per tick; an elevated process additionally seeds the
// timeline once from `powercfg /batteryreport` (admin-only), which carries
// the machine's recent battery history.
package collectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wtower"
)

func (c *EnergyCollector) samplePlatform(interval float64) *EnergySample {
	apps := c.windowsCPUApps(interval)
	pct, state := windowsBattery()
	if wtower.IsElevated() {
		c.seedWindowsBatteryReport()
	}
	return &EnergySample{
		Percent: pct, State: state,
		Method: MethodCPUShare, Elevated: wtower.IsElevated(),
		Apps: apps,
	}
}

// rePSJSON keeps the first JSON document a one-shot PowerShell prints.
var rePSJSON = regexp.MustCompile(`(?s)(\[.*\])`)

// windowsCPUApps diffs Get-Process CPU seconds between ticks into per-process
// percent, aggregated per app name (bundleAppName strips " Helper" suffixes).
func (c *EnergyCollector) windowsCPUApps(interval float64) []wtower.EnergyDelta {
	_, out, _ := wtower.Run([]string{"powershell.exe", "-NoProfile", "-Command",
		"Get-Process | Where-Object CPU | " +
			"Select-Object Id, ProcessName, CPU | ConvertTo-Json -Compress"},
		20*time.Second)
	m := rePSJSON.FindStringSubmatch(out)
	if m == nil {
		return nil
	}
	type procRow struct {
		Id          int64
		ProcessName string
		CPU         float64
	}
	var rows []procRow
	if err := json.Unmarshal([]byte(m[1]), &rows); err != nil {
		return nil
	}
	now := wtower.Now()
	apps := map[string]wtower.EnergyDelta{}
	for _, r := range rows {
		if r.Id == 0 || r.Id == int64(os.Getpid()) || strings.EqualFold(r.ProcessName, "powershell") {
			continue // system idle, self, and the probe we just spawned
		}
		prev, seen := c.winCPU[int(r.Id)]
		c.winCPU[int(r.Id)] = [2]float64{r.CPU, now}
		if !seen || now-prev[1] < 0.5 || interval <= 0 {
			continue
		}
		cpu := (r.CPU - prev[0]) / interval * 100 // % of one core
		if cpu < 0.5 {
			continue
		}
		name := bundleAppName(r.ProcessName)
		d := apps[name]
		d.App = name
		d.CPU += cpu
		d.Power += cpu // power = cpu share on Windows
		apps[name] = d
	}
	if len(c.winCPU) > 4096 {
		c.winCPU = map[int][2]float64{}
	}
	return deltaList(apps)
}

// windowsBattery reads the gauge via one Win32_Battery probe (the persistent
// battery_psloop stream belongs to the battery collector, not this one).
func windowsBattery() (any, string) {
	_, out, _ := wtower.Run([]string{"powershell.exe", "-NoProfile", "-Command",
		"$b = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | " +
			"Select-Object -First 1; " +
			"if ($b) { \"$($b.EstimatedChargeRemaining)|$($b.BatteryStatus)\" }"},
		15*time.Second)
	line := strings.TrimSpace(out)
	if line == "" {
		return nil, ""
	}
	parts := strings.SplitN(line, "|", 2)
	pct, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, ""
	}
	state := "discharging"
	if len(parts) == 2 && strings.TrimSpace(parts[1]) == "2" {
		state = "charging" // BatteryStatus 2 = on AC (the psloop convention)
	}
	return pct, state
}

// reReportRow pulls (date, percent) rows out of a powercfg battery report's
// "Recent usage" table; the HTML drifts between Windows releases, so the
// seed is best-effort and simply skips rows that do not match.
var reReportRow = regexp.MustCompile(
	`(?s)<td>\s*(\d{4}-\d{2}-\d{2})[^<]*</td>\s*<td>(?:[^<]*</td>\s*<td>){1,6}?\s*(-?\d+)\s*%`)

// seedWindowsBatteryReport runs once per process (elevated ticks only):
// generate the report into the app data dir, parse the capacity history,
// back-fill energy_samples, delete the file. Best-effort throughout.
func (c *EnergyCollector) seedWindowsBatteryReport() {
	if c.seeded {
		return
	}
	c.seeded = true
	report := filepath.Join(os.TempDir(), "wtower-battery-report.html")
	defer os.Remove(report)
	rc, _, _ := wtower.Run([]string{"powercfg", "/batteryreport", "/output", report},
		30*time.Second)
	if rc != 0 {
		return
	}
	data, err := os.ReadFile(report)
	if err != nil {
		return
	}
	cutoff := wtower.Now() - 168*3600
	for _, m := range reReportRow.FindAllStringSubmatch(string(data), -1) {
		t, err := time.ParseInLocation("2006-01-02", m[1], time.Local)
		if err != nil {
			continue
		}
		ts := float64(t.Unix())
		if ts < cutoff {
			continue
		}
		pct, err := strconv.Atoi(m[2])
		if err != nil || pct <= 0 || pct > 100 {
			continue
		}
		_ = c.Ctx.Store.AddEnergySample(ts, pct, "", 0, nil)
	}
}
