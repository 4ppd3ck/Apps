package main

// Per-process CPU and memory: what is eating the machine, sampled on the
// same tick as the process check. The view is read-only — the security
// question it answers is "which process is pinned at 100% CPU or holding
// gigabytes", with alert thresholds the user sets (ResourceConfig below).
//
// Sources, mirroring the process enumeration:
//   darwin/BSD   — a second `ps` with pcpu=,rss= (kernel's decaying CPU
//                  average, as Activity Monitor shows it; a failed call
//                  degrades this view only, never the process check)
//   linux        — /proc/<pid>/stat utime+stime and rss, CPU% computed from
//                  the delta between two scans
//   windows      — the same Get-CimInstance call as the process list, with
//                  KernelModeTime/UserModeTime/WorkingSetSize added

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcRow is one process in the Resources view.
type ProcRow struct {
	Pid    int     `json:"pid"`
	Name   string  `json:"name"`
	CpuPct float64 `json:"cpu_pct"`
	MemMB  float64 `json:"mem_mb"`
}

// ResourceView is one scan's per-process resource picture, served at
// /api/resources.
type ResourceView struct {
	ScannedAt  float64   `json:"scanned_at"`
	Platform   string    `json:"platform"`
	Procs      []ProcRow `json:"procs"` // CPU desc, then memory desc
	TotalMemMB float64   `json:"total_mem_mb,omitempty"`
	Notes      []string  `json:"notes,omitempty"`
}

// resourceThresholds is what a finding must beat, twice in a row.
const resourceSustainedScans = 2 // consecutive scans above the threshold

// deltaPct turns total CPU seconds per pid into percent-of-one-core since
// the previous sample: a process at 100 has one full core, 400 means four.
// A pid sampled for the first time has no delta (its lifetime total spread
// over one scan window would be nonsense) and reads 0 until the next scan;
// a negative delta (pid reuse) reads as 0. Dead pids drop out when the
// caller replaces prev with cur.
func deltaPct(cur, prev map[int]float64, elapsed float64) map[int]float64 {
	out := map[int]float64{}
	if elapsed <= 0 {
		return out
	}
	for pid, t := range cur {
		base, ok := prev[pid]
		if !ok {
			continue
		}
		d := t - base
		if d < 0 {
			d = 0
		}
		out[pid] = d / elapsed * 100
	}
	return out
}

// collectResources builds the view from a fresh process list, updating the
// engine's delta state. Called from the processes check (scanMu-serialised);
// the result is stored under e.mu by the caller.
func (e *Engine) collectResources(procs []Proc, now float64) ResourceView {
	view := ResourceView{
		ScannedAt: now,
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Procs:     []ProcRow{},
		Notes:     []string{},
	}
	rows := make([]ProcRow, 0, len(procs))
	for _, p := range procs {
		rows = append(rows, ProcRow{Pid: p.Pid, Name: p.Name,
			CpuPct: p.CpuPct, MemMB: float64(p.RssBytes) / (1 << 20)})
	}

	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd":
		out, err := runPSResources()
		cpu, rss, perr := parsePSResources(out, err)
		if perr != nil {
			view.Notes = append(view.Notes,
				"CPU and memory could not be sampled this scan ("+FmtErr(perr)+").")
		}
		for i := range rows {
			if v, ok := cpu[rows[i].Pid]; ok {
				rows[i].CpuPct = v
			}
			if kb, ok := rss[rows[i].Pid]; ok {
				rows[i].MemMB = float64(kb) / (1 << 10)
			}
		}
	case "linux":
		cur := map[int]float64{}
		for _, p := range procs {
			cur[p.Pid] = p.CpuTime
		}
		if e.resPrevTs > 0 {
			pcts := deltaPct(cur, e.resPrev, now-e.resPrevTs)
			for i := range rows {
				rows[i].CpuPct = pcts[rows[i].Pid]
			}
		} else {
			view.Notes = append(view.Notes,
				"CPU percentages start on the second scan (memory is current).")
		}
		e.resPrev, e.resPrevTs = cur, now
	case "windows":
		cur := map[int]float64{}
		for _, p := range procs {
			cur[p.Pid] = p.CpuTime
		}
		if e.resPrevTs > 0 {
			pcts := deltaPct(cur, e.resPrev, now-e.resPrevTs)
			for i := range rows {
				rows[i].CpuPct = pcts[rows[i].Pid]
			}
		} else {
			view.Notes = append(view.Notes,
				"CPU percentages start on the second scan (memory is current).")
		}
		e.resPrev, e.resPrevTs = cur, now
	}

	view.TotalMemMB = totalMemMB()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].CpuPct != rows[j].CpuPct {
			return rows[i].CpuPct > rows[j].CpuPct
		}
		if rows[i].MemMB != rows[j].MemMB {
			return rows[i].MemMB > rows[j].MemMB
		}
		return rows[i].Name < rows[j].Name
	})
	view.Procs = rows
	return view
}

// runPSResources is the darwin/BSD sampling call. Kept separate from the
// process list's ps so a system whose ps lacks a column loses only this
// view, not the process check.
func runPSResources() (string, error) {
	return RunOut(10*time.Second, "ps", "-axo", "pid=,pcpu=,rss=")
}

// parsePSResources reads `ps -axo pid=,pcpu=,rss=` output: pid → CPU percent
// and RSS in KB (ps's unit on every platform that ships this column).
func parsePSResources(out string, err error) (cpu map[int]float64, rssKB map[int]int64, errOut error) {
	cpu, rssKB = map[int]float64{}, map[int]int64{}
	if err != nil {
		return cpu, rssKB, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		pct, err2 := strconv.ParseFloat(f[1], 64)
		kb, err3 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		cpu[pid], rssKB[pid] = pct, kb
	}
	return cpu, rssKB, nil
}

// totalMemMB is the machine's physical RAM in MiB, where the OS reports it
// cheaply (read once — it does not change). 0 where it does not.
var totalMemMB = sync.OnceValue(func() float64 {
	switch runtime.GOOS {
	case "darwin":
		out, err := RunOut(5*time.Second, "sysctl", "-n", "hw.memsize")
		if err != nil {
			return 0
		}
		if b, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil && b > 0 {
			return float64(b) / (1 << 20)
		}
	case "linux":
		raw, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return 0
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
				f := strings.Fields(rest)
				if len(f) >= 2 {
					if kb, err := strconv.ParseFloat(f[0], 64); err == nil && kb > 0 {
						return kb / (1 << 10)
					}
				}
				break
			}
		}
	}
	return 0
})

// resourceAlertFindings raises the threshold alerts from one scan's view: a
// process over the CPU percent or memory threshold on two consecutive scans
// (the same "seen twice" rule as zombies — one hot sample is noise). The
// fingerprint is per kind and process name, so the alert dedupes while it
// lasts and the 30-minute re-notify window applies like every other check.
func resourceAlertFindings(view ResourceView, cfg ResourceConfig,
	state map[string]float64, now float64) []Finding {
	findings := []Finding{}
	if !cfg.Enabled || (cfg.CpuPct <= 0 && cfg.MemMB <= 0) {
		return findings
	}
	live := map[string]bool{}
	for _, r := range view.Procs {
		if r.Name == "" || strings.Contains(strings.ToLower(r.Name), "whawk") {
			continue // never alert on itself
		}
		if isNoiseProcess(r.Name) {
			continue // indexers and backup services are heavy by design
		}
		kind, value, threshold := "", 0.0, 0.0
		switch {
		case cfg.CpuPct > 0 && r.CpuPct >= cfg.CpuPct:
			kind, value, threshold = "cpu", r.CpuPct, cfg.CpuPct
		case cfg.MemMB > 0 && r.MemMB >= cfg.MemMB:
			kind, value, threshold = "memory", r.MemMB, cfg.MemMB
		default:
			continue
		}
		fp := FingerprintOf("resources", kind+"|"+strings.ToLower(r.Name))
		live[fp] = true
		if _, known := state[fp]; !known {
			state[fp] = now // first scan over the line: recorded, not yet alerted
			continue
		}
		title, detail := "", ""
		ev := map[string]any{"app": r.Name, "pid": r.Pid, "kind": kind, "threshold": threshold}
		if kind == "cpu" {
			title = fmt.Sprintf("%s is using %.0f%% CPU", r.Name, value)
			detail = fmt.Sprintf("Over the %.0f%% alert threshold on %d consecutive scans "+
				"(now %.1f%%, pid %d). A process pinned near a full core for minutes is how "+
				"crypto-miners and encryption bursts look — if you did not start it, investigate. "+
				"Compilers and video exports look the same; check what it is first.",
				threshold, resourceSustainedScans, value, r.Pid)
			ev["cpu_pct"] = value
		} else {
			title = fmt.Sprintf("%s holds %s of memory", r.Name, memHuman(value))
			detail = fmt.Sprintf("Over the %s alert threshold on %d consecutive scans "+
				"(resident, pid %d). Memory bloat alone is rarely an intrusion sign — it is here "+
				"because a sudden jump can mean data being gathered. Check what the process is.",
				memHuman(threshold), resourceSustainedScans, r.Pid)
			ev["mem_mb"] = value
		}
		findings = append(findings, Finding{
			Check: "resources", Severity: SevMedium,
			Title: title, Detail: detail, Evidence: ev,
			Fingerprint: fp,
		})
	}
	// below threshold or gone: forget it, so a later spike alerts again
	for fp := range state {
		if !live[fp] {
			delete(state, fp)
		}
	}
	return findings
}

// memHuman reads the way the threshold was set: MB under a gigabyte, GB above.
func memHuman(mb float64) string {
	if mb >= 1024 {
		return fmt.Sprintf("%.1f GB", mb/1024)
	}
	return fmt.Sprintf("%.0f MB", mb)
}
