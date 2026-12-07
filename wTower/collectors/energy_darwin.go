//go:build darwin

// macOS energy sampler: the capability ladder's darwin legs.
//
// Unelevated: `top -l 2 -stats pid,command,cpu,power` -- the POWER column is
// the per-process energy impact score (the same metric Activity Monitor's
// Energy tab shows); no sudo needed. Elevated (the launcher manages that,
// e.g. a deck run under sudo): `powermetrics --show-process-energy` gives
// the OS's own per-process energy accounting, and a one-time `pmset -g log`
// parse seeds the drain timeline with days of battery history the machine
// logged before wTower ever ran. Both paths read battery %/state from
// `pmset -g batt`, like the battery collector.
package collectors

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wtower"
)

// top prints COMMAND in a FIXED-WIDTH column, and a name that fills it
// leaves no space before the %CPU value ("com.apple.AppleU 1.0  1.0" is
// really "com.apple.AppleU" + "1.0"), so no whitespace split can be right.
// The header names the columns, so its own "%CPU" offset is where the name
// ends; the two numbers are the line's last two tokens.
var (
	rePSComm     = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	rePMHeader   = regexp.MustCompile(`Energy Impact`)
	rePMCombined = regexp.MustCompile(`^\s*[-*]{3,}|^\s*---|^\*`)
)

func (c *EnergyCollector) samplePlatform(_ float64) *EnergySample {
	if wtower.IsElevated() {
		if s := c.samplePowermetrics(); s != nil {
			return s
		}
		// powermetrics unusable (parse miss, restricted build) -- fall
		// through to the unelevated path rather than skip the tick
	}
	return c.sampleTopPower()
}

// sampleTopPower reads the unelevated ladder leg: top's POWER column for
// per-process energy impact, ps for full (untruncated) process names.
func (c *EnergyCollector) sampleTopPower() *EnergySample {
	_, out, _ := wtower.Run([]string{"top", "-l", "2", "-s", "1", "-n", "60",
		"-o", "power", "-stats", "pid,command,cpu,power"}, 45*time.Second)
	rows, ok := parseTopPower(out)
	if !ok {
		// older top without the POWER column: CPU-share fallback keeps the
		// feature alive (method label says so in the panel)
		return c.sampleCPUShare()
	}
	// top truncates COMMAND to ~16 chars; ps carries full paths
	names := psCommNames()
	apps := map[string]wtower.EnergyDelta{}
	for _, row := range rows {
		if row.pid == os.Getpid() ||
			row.name == "kernel_task" || row.name == "top" {
			continue // self and the top(1) child we just spawned
		}
		app := row.name
		if full, ok := names[row.pid]; ok && full != "" {
			app = bundleAppName(full)
		}
		if row.power < 0.5 && row.cpu < 0.5 {
			continue // idle background noise
		}
		prev, ok := apps[app]
		if !ok {
			prev = wtower.EnergyDelta{App: app}
		}
		prev.Power += row.power
		prev.CPU += row.cpu
		apps[app] = prev
	}
	pct, state := pmsetBattery()
	return &EnergySample{
		Percent: pct, State: state,
		Method: MethodEnergyImpact, Elevated: false,
		Apps: deltaList(apps),
	}
}

// topRow is one parsed POWER-column row.
type topRow struct {
	pid   int
	name  string // top's truncated COMMAND
	cpu   float64
	power float64
}

// parseTopPower extracts the process rows of top's SECOND sample (the first
// is since-boot averages) as (pid, command, cpu, power) rows. ok is false
// when the output has no POWER header at all.
func parseTopPower(out string) (rows []topRow, ok bool) {
	lines := strings.Split(out, "\n")
	// locate the last sample's header; a header without POWER means this
	// top build has no energy accounting (caller takes the CPU-share path)
	start := -1
	nameEnd := 0
	for i, line := range lines {
		if !strings.HasPrefix(line, "PID") {
			continue
		}
		cpuIdx := strings.Index(line, "%CPU")
		if cpuIdx < 0 || !strings.Contains(line, "POWER") {
			return nil, false
		}
		start = i + 1
		nameEnd = cpuIdx // the COMMAND column ends where %CPU's does
	}
	if start < 0 {
		return nil, false
	}
	for _, line := range lines[start:] {
		if strings.TrimSpace(line) == "" || reTopRowEnd.MatchString(line) {
			break // sample ended (summary block or blank line)
		}
		// numbers = the last two tokens; everything before them is the
		// fixed-width pid + command columns
		tokens := strings.Fields(line)
		if len(tokens) < 4 {
			continue
		}
		pid, err1 := strconv.Atoi(tokens[0])
		cpu, err2 := strconv.ParseFloat(tokens[len(tokens)-2], 64)
		power, err3 := strconv.ParseFloat(tokens[len(tokens)-1], 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		// the name is the text between the pid and the %CPU column, taken
		// by position from the raw line so a full-width COMMAND survives
		nameCol := line
		if len(nameCol) > nameEnd {
			nameCol = nameCol[:nameEnd]
		}
		if idx := strings.IndexAny(nameCol, "\t "); idx >= 0 {
			nameCol = nameCol[idx:]
		}
		name := strings.TrimSpace(nameCol)
		// a line shorter than the column boundary is a plain token split
		if name == "" && len(tokens) >= 3 {
			name = strings.Join(tokens[1:len(tokens)-2], " ")
		}
		rows = append(rows, topRow{
			pid: pid, name: name, cpu: cpu, power: power})
	}
	return rows, len(rows) > 0
}

// reTopRowEnd marks the end of top's process list ("Processes: 842 total",
// "Load Avg: ...", the timestamp line).
var reTopRowEnd = regexp.MustCompile(`^(Processes|Load Avg|PhysMem|Disks|Networks|SharedLibs|MemRegions|VM):\s|^\d{4}/\d{2}/\d{2}`)

// psCommNames maps pid -> full command path from one ps sweep, so top's
// truncated COMMAND column becomes a real bundle name.
func psCommNames() map[int]string {
	_, out, _ := wtower.Run([]string{"ps", "-axo", "pid=,comm="}, 8*time.Second)
	names := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		m := rePSComm.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pid, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		names[pid] = strings.TrimSpace(m[2])
	}
	return names
}

// pmsetBattery reads the battery gauge the same way the battery collector
// does (shared rePmsetBatt); percent is nil on machines without a battery.
func pmsetBattery() (any, string) {
	_, out, _ := wtower.Run([]string{"pmset", "-g", "batt"}, 6*time.Second)
	if m := rePmsetBatt.FindStringSubmatch(out); m != nil {
		pct, _ := strconv.Atoi(m[1])
		return pct, normalizeState(m[2])
	}
	return nil, ""
}

// samplePowermetrics reads the elevated ladder leg. The process table's
// rightmost numeric column is Energy Impact; column layouts drift between
// macOS releases, so parsing is positional-tolerant and a miss just returns
// nil (the caller falls back to top).
func (c *EnergyCollector) samplePowermetrics() *EnergySample {
	rc, out, _ := wtower.Run([]string{"powermetrics", "-n", "1", "-i", "200",
		"--show-process-energy"}, 15*time.Second)
	if rc != 0 {
		return nil
	}
	apps := map[string]wtower.EnergyDelta{}
	inTable := false
	rows := 0
	for _, line := range strings.Split(out, "\n") {
		if rePMHeader.MatchString(line) && strings.Contains(line, "ID") {
			inTable = true // the header row carrying the Energy Impact column
			continue
		}
		if !inTable {
			continue
		}
		if strings.TrimSpace(line) == "" || rePMCombined.MatchString(line) {
			inTable = false
			continue
		}
		name, impact, ok := parsePowermetricsRow(line)
		if !ok {
			continue
		}
		rows++
		app := bundleAppName(name)
		prev, seen := apps[app]
		if !seen {
			prev = wtower.EnergyDelta{App: app}
		}
		prev.Power += impact
		apps[app] = prev
	}
	if rows == 0 {
		return nil
	}
	pct, state := pmsetBattery()
	c.seedBatteryHistory()
	return &EnergySample{
		Percent: pct, State: state,
		Method: MethodPowermetrics, Elevated: true,
		Apps: deltaList(apps),
	}
}

// parsePowermetricsRow pulls (process name, energy impact) from one table
// row: the name is everything before the numeric ID column, the impact is
// the row's last float.
func parsePowermetricsRow(line string) (string, float64, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return "", 0, false
	}
	impact, err := strconv.ParseFloat(fields[len(fields)-1], 64)
	if err != nil {
		return "", 0, false
	}
	// the ID (int) sits right after the multi-word name (fields[0] is the
	// name's first word)
	idIdx := len(fields) - 2
	if _, err := strconv.Atoi(fields[idIdx]); err != nil {
		// some layouts interleave extra columns -- scan for the int
		idIdx = -1
		for i := 1; i < len(fields)-1; i++ {
			if _, err := strconv.Atoi(fields[i]); err == nil {
				idIdx = i
				break
			}
		}
		if idIdx < 0 {
			return "", 0, false
		}
	}
	name := strings.Join(fields[0:idIdx], " ")
	if name == "" {
		return "", 0, false
	}
	return name, impact, true
}

// sampleCPUShare is the terminal fallback: per-process CPU% from ps,
// normalized to a 0-100 power scale (one busy core = 100).
func (c *EnergyCollector) sampleCPUShare() *EnergySample {
	type entry struct {
		App string
		CPU float64
	}
	var entries []entry
	_, out, _ := wtower.Run([]string{"ps", "-axo", "pid=,%cpu=,comm="}, 8*time.Second)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		cpu, err2 := strconv.ParseFloat(fields[1], 64)
		if err1 != nil || err2 != nil || pid == os.Getpid() {
			continue
		}
		if cpu < 0.5 {
			continue
		}
		entries = append(entries, entry{
			App: bundleAppName(strings.Join(fields[2:], " ")), CPU: cpu})
	}
	apps := map[string]wtower.EnergyDelta{}
	for _, e := range entries {
		prev := apps[e.App]
		prev.App = e.App
		prev.CPU += e.CPU
		prev.Power += e.CPU // power = cpu share on this ladder leg
		apps[e.App] = prev
	}
	pct, state := pmsetBattery()
	return &EnergySample{
		Percent: pct, State: state,
		Method: MethodCPUShare, Elevated: wtower.IsElevated(),
		Apps: deltaList(apps),
	}
}

// ------------------------------------------------- battery history seed ----

// reLogEntry pairs a pmset -g log timestamp line with the battery state it
// reports; reLogCharge is the indented "Charge:" detail under it.
var (
	reLogTimestamp = regexp.MustCompile(
		`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([+-]\d{4}).*?Using (Batt|AC)`)
	reLogCharge = regexp.MustCompile(`^\s+Charge:\s+(\d+)`)
)

const logSeedFormat = "2006-01-02 15:04:05 -0700"

// seedBatteryHistory runs once per process (elevated ticks only): parses
// the machine's own battery log and back-fills the timeline, so the drain
// graph and heatmap have history on the very first elevated run instead of
// after days of sampling. Best-effort -- any error silently skips the seed.
func (c *EnergyCollector) seedBatteryHistory() {
	if c.seeded {
		return
	}
	c.seeded = true
	rc, out, _ := wtower.Run([]string{"pmset", "-g", "log"}, 30*time.Second)
	if rc != 0 {
		return
	}
	cutoff := wtower.Now() - 168*3600 // the heatmap's widest window
	type entry struct {
		ts    float64
		state string
		pct   any
	}
	var entries []entry
	var last *entry
	for _, line := range strings.Split(out, "\n") {
		if m := reLogTimestamp.FindStringSubmatch(line); m != nil {
			t, err := time.Parse(logSeedFormat, m[1]+" "+m[2])
			if err != nil {
				last = nil
				continue
			}
			ts := float64(t.Unix())
			if ts < cutoff {
				last = nil
				continue
			}
			state := "ac"
			if m[3] == "Batt" {
				state = "discharging"
			}
			last = &entry{ts: ts, state: state}
			entries = append(entries, *last)
			continue
		}
		if cm := reLogCharge.FindStringSubmatch(line); cm != nil && last != nil {
			if pct, err := strconv.Atoi(cm[1]); err == nil {
				entries[len(entries)-1].pct = pct
			}
		}
	}
	if len(entries) == 0 {
		return
	}
	for _, e := range entries {
		// deltas empty: history rows carry battery readings, no attribution
		_ = c.Ctx.Store.AddEnergySample(e.ts, e.pct, e.state, 0, nil)
	}
	fmt.Printf("[energy] seeded %d battery-history entries from pmset log\n",
		len(entries))
}
