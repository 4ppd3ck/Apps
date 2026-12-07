//go:build linux

// Linux energy sampler: battery %/state and the device's own draw (W) come
// from /sys/class/power_supply (readable unelevated); per-app attribution
// scales the shared /proc CPU sampling (linuxProcCPU, battery_unix.go) by
// the best available power basis -- RAPL package energy when elevated, the
// battery's own discharge rate otherwise, raw CPU share as the last resort.
package collectors

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"wtower"
)

func (c *EnergyCollector) samplePlatform(_ float64) *EnergySample {
	pct, state, deviceW := linuxBatteryEnergy()
	samples := linuxProcCPU(c.linuxJiffies)
	// power basis: RAPL package watts (elevated) > battery device watts >
	// none (raw CPU share stays the power metric)
	scale, method := 0.0, MethodCPUShare
	elevated := wtower.IsElevated()
	if elevated {
		if pkgW, ok := c.linuxRaplWatts(); ok {
			scale, method = pkgW, MethodRapl
		}
	}
	if scale == 0 && deviceW > 0 {
		scale = deviceW
	}
	apps := map[string]wtower.EnergyDelta{}
	for _, s := range samples {
		if s.CPU < 0.5 {
			continue
		}
		d := apps[s.Comm]
		d.App = s.Comm
		d.CPU += s.CPU
		if scale > 0 {
			d.Power += s.CPU / 100 * scale // share of the measured watts
		} else {
			d.Power += s.CPU
		}
		apps[s.Comm] = d
	}
	return &EnergySample{
		Percent: pct, State: state,
		Method: method, Elevated: elevated,
		Apps: deltaList(apps),
	}
}

// linuxBatteryEnergy reads percent, state and instantaneous device draw (W,
// 0 when unknown) from the first BATn power supply. power_now (µW) is the
// direct reading; older drivers expose current_now (µA) × voltage_now (µV).
func linuxBatteryEnergy() (pct any, state string, watts float64) {
	bat := linuxBatteryDir()
	if bat == "" {
		return nil, "", 0
	}
	read := func(name string) float64 {
		data, err := os.ReadFile(filepath.Join(bat, name))
		if err != nil {
			return 0
		}
		v, _ := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		return v
	}
	if cap := read("capacity"); cap > 0 {
		pct = int(cap)
	}
	state = normalizeState(readFileString(filepath.Join(bat, "status")))
	if w := read("power_now"); w > 0 {
		watts = w / 1e6 // µW
	} else if a, v := read("current_now"), read("voltage_now"); a > 0 && v > 0 {
		watts = a * v / 1e12 // µA × µV
	}
	return pct, state, watts
}

// linuxRaplWatts sums the top-level RAPL domains' energy_uj counters and
// returns the watt draw since the previous tick (microjoule counters
// overflow at 2^32 on some CPUs, so a backwards jump restarts the window).
func (c *EnergyCollector) linuxRaplWatts() (float64, bool) {
	entries, err := os.ReadDir("/sys/class/powercap")
	if err != nil {
		return 0, false
	}
	sum := 0.0
	found := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "intel-rapl:") || strings.Contains(name[11:], ":") {
			continue // skip subdomains (core/gpu) -- they double-count
		}
		data, err := os.ReadFile("/sys/class/powercap/" + name + "/energy_uj")
		if err != nil {
			continue // unreadable without root -- the ladder handles it
		}
		uj, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil {
			continue
		}
		sum += uj
		found = true
	}
	if !found {
		return 0, false
	}
	now := wtower.Now()
	defer func() { c.linuxRaplUJ, c.linuxRaplTs = sum, now }()
	if c.linuxRaplTs == 0 || sum < c.linuxRaplUJ || now <= c.linuxRaplTs {
		return 0, false // first tick, counter wrap, or clock hiccup
	}
	return (sum - c.linuxRaplUJ) / 1e6 / (now - c.linuxRaplTs), true
}

// readFileString is the tiny os.ReadFile+TrimSpace the sysfs reads want.
func readFileString(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
