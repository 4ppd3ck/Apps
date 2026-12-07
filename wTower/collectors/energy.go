// Per-app energy & battery usage collector: the history behind the energy
// panel's drain graph, ranked table and weekday×hour heatmap.
//
//   - battery percent/state each tick (same pmset/sysfs/Win32_Battery sources
//     as the battery collector -- this collector adds the persistence)
//
//   - per-app power in whatever energy metric the platform offers, chosen by
//     a capability ladder checked each tick:
//
//     macOS  root  -> `powermetrics --show-process-energy` (measured mW)
//     macOS  user  -> `top` per-process POWER column (energy impact, the
//     Activity Monitor Energy tab's metric)
//     Linux  root  -> RAPL package energy counter deltas
//     Linux  user  -> normalized per-process CPU share
//     Windows     -> normalized per-process CPU share (no per-process power
//     API exists even elevated); admin adds a one-time
//     battery-history seed from `powercfg /batteryreport`
//
//     The elevation leg mirrors the enforcer's direct/helper switch
//     (wtower.IsElevated): the AppDeck launcher manages elevation for the
//     app (privileges: ["elevated"] card toggle), so the collector only
//     detects what it is allowed to use and never elevates itself.
//
// Each tick publishes one energy_samples row (battery %, state, total power)
// and UPSERTs per-app deltas into the hour buckets of energy_buckets
// (power-seconds and cpu-seconds accumulated -- AppEnergy sums the buckets,
// EnergyByHour folds them into heatmap cells).
//
// Drain attribution (which app drained what % of the battery) is derived at
// query time in the server from the stored timeline: the drain rate over
// discharging spans × the app's share of total power. Keeping it out of the
// collector means the estimate always uses the full window, not one tick.
package collectors

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"wtower"
)

// samplePlatform is defined once per platform by build tag
// (energy_darwin.go / energy_linux.go / energy_windows.go / energy_other.go);
// it returns nil when the platform has no sampler or nothing was readable.

// Energy method labels (surfaced verbatim at /api/energy and labeled by the
// UI -- the panel's badge text maps these to "measured" vs "estimated").
const (
	MethodPowermetrics = "powermetrics"  // macOS root: measured mW per process
	MethodRapl         = "rapl"          // Linux root: package energy deltas
	MethodEnergyImpact = "energy-impact" // macOS user: top POWER column
	MethodCPUShare     = "cpu-share"     // CPU-proportional estimate everywhere
)

// EnergySample is one tick from the per-OS sampler, before scaling.
type EnergySample struct {
	Percent  any                  // battery % (nil without a battery)
	State    string               // discharging | charging | charged | ac | ''
	Method   string               // one of the Method* labels
	Elevated bool                 // process ran elevated this tick
	Apps     []wtower.EnergyDelta // per-app power/cpu, this tick's units
}

// EnergyCollector accumulates per-app energy history.
type EnergyCollector struct {
	*BaseCollector
	linuxJiffies map[int][2]float64 // pid -> (cpu-seconds, ts) -- Linux sampler
	linuxRaplUJ  float64            // last RAPL counter sum (µJ) -- Linux
	linuxRaplTs  float64            // when the RAPL sum was taken
	winCPU       map[int][2]float64 // pid -> (cpu-seconds, ts) -- Windows sampler
	seeded       bool               // one-time battery-history seed done
}

// NewEnergyCollector creates the collector.
func NewEnergyCollector(ctx *wtower.Ctx) *EnergyCollector {
	e := &EnergyCollector{
		BaseCollector: NewBase(ctx, "energy",
			"Per-app energy & battery usage history (drain graph + heatmap)",
			"energy"),
		linuxJiffies: map[int][2]float64{},
		winCPU:       map[int][2]float64{},
	}
	e.setRun(e.run)
	return e
}

// Available: the sampler degrades gracefully everywhere (the macOS top POWER
// column works unelevated; other platforms fall back to CPU share), so the
// collector is always offered -- the panel hides its drain columns on
// machines without a battery.
func (c *EnergyCollector) Available() (bool, string) {
	if runtime.GOOS == "windows" {
		rc, _, errOut := runPowerShellProbe()
		if rc == 127 && strings.Contains(errOut, "not found") {
			return false, "powershell.exe not found"
		}
		return true, ""
	}
	return true, ""
}

func (c *EnergyCollector) run() {
	interval := c.Ctx.Poll("energy", 60.0)
	c.SetStatus("active", "")
	for !c.Stopped() {
		func() {
			defer func() {
				if r := recover(); r != nil {
					c.SetStatus("degraded", fmt.Sprintf("%v", r))
				}
			}()
			c.tick(interval)
		}()
		c.Sleep(interval)
	}
}

// tick samples, scales to energy units (power × interval seconds) and
// persists one sample + the per-app bucket deltas. total_power stays
// instantaneous (the timeline's "system energy now" column); the buckets
// accumulate power-seconds so rankings sum across different tick lengths.
// samplePlatform is the per-OS sampler selected by build tag.
func (c *EnergyCollector) tick(interval float64) {
	sample := c.samplePlatform(interval)
	if c.Stopped() || sample == nil || len(sample.Apps) == 0 {
		return // stopped while sampling, or sampler failed to read anything usable
	}
	total := 0.0
	deltas := make([]wtower.EnergyDelta, 0, len(sample.Apps))
	for _, app := range sample.Apps {
		total += app.Power
		deltas = append(deltas, wtower.EnergyDelta{
			App:   app.App,
			Power: app.Power * interval,
			// cpu% × seconds / 100 = real cpu-seconds (one busy core = 1 s/s),
			// so the panel's "CPU-time" column is plain minutes
			CPU: app.CPU * interval / 100,
		})
	}
	if c.Stopped() {
		return
	}
	if err := c.Ctx.Store.AddEnergySample(wtower.Now(), sample.Percent,
		sample.State, total, deltas); err != nil {
		if !c.Stopped() {
			c.SetStatus("degraded", "store: "+err.Error())
		}
		return
	}
	c.Ctx.SetEnergyStatus(map[string]any{
		"method": sample.Method, "elevated": sample.Elevated})
	if !c.Stopped() {
		c.SetStatus("active", methodDetail(sample))
	}
}

// methodDetail is the status chip's one-line "how" (shown in /api/collectors).
func methodDetail(sample *EnergySample) string {
	switch sample.Method {
	case MethodPowermetrics:
		return "OS energy accounting (powermetrics, elevated)"
	case MethodRapl:
		return "measured package energy (RAPL) + CPU share"
	case MethodEnergyImpact:
		return "per-process energy impact (top POWER)"
	default:
		return "estimated from per-process CPU share"
	}
}

// bundleAppName turns a command path into the aggregated app label: the
// binary's basename, with the generic helper-process suffixes stripped so a
// browser's renderer/GPU/network helpers all fold into one row.
func bundleAppName(comm string) string {
	name := filepath.Base(strings.TrimSpace(comm))
	// helper processes: "X Helper", "X Helper (Renderer)" -> "X"
	if idx := strings.Index(name, " Helper"); idx > 0 {
		name = name[:idx]
	}
	// bare framework helpers ("com.apple.WebKit.WebContent") keep their name
	return name
}

// deltaList orders the aggregated apps heaviest first.
func deltaList(apps map[string]wtower.EnergyDelta) []wtower.EnergyDelta {
	out := make([]wtower.EnergyDelta, 0, len(apps))
	for _, d := range apps {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Power > out[j].Power })
	return out
}

// normalizeState canonicalizes the OS battery-state strings the samplers
// produce (pmset "AC Power", sysfs "Not charging"/"Full", Win32 "status 3",
// ...), so timeline consumers see one vocabulary. Negations are matched
// first: sysfs reports "Not charging" while resting full on AC, and a bare
// substring search would read that as charging.
func normalizeState(state string) string {
	state = strings.ToLower(strings.TrimSpace(state))
	switch {
	case state == "", state == "unknown":
		return ""
	case strings.HasPrefix(state, "not "), strings.Contains(state, "idle"):
		return "ac" // resting on AC, neither charging nor draining
	case strings.Contains(state, "disch"):
		return "discharging"
	case strings.Contains(state, "charged"), strings.Contains(state, "full"):
		return "charged"
	case strings.Contains(state, "charg"):
		return "charging"
	case strings.Contains(state, "ac"), strings.Contains(state, "online"):
		return "ac"
	default:
		return state
	}
}
