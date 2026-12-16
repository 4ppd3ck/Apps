package main

// Engine: schedules the checks, converts findings into deduplicated alerts,
// pushes desktop notifications, and keeps the last scan snapshot for the API.

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type checkDef struct {
	def Check
	fn  func() []Finding
}

type Engine struct {
	rules      atomic.Pointer[Rules]
	store      *Store
	monitor    *Monitor
	intel      *Intel
	exclusions *Exclusions
	hub        *Hub

	mu        sync.Mutex
	scanMu    sync.Mutex // serializes runOnce: the scheduler and a manual trigger must never scan concurrently
	set       []checkDef
	statuses  map[string]*CheckStatus
	lastScan  map[string][]Finding // check -> latest findings (all, incl. transient)
	zombie    map[int]float64
	// watchEventAt is the newest wTower file event already raised as a
	// watch_paths alert (a time cursor — see watchedEvents)
	watchEventAt float64
	sensitive    SensitiveSnapshot // latest Live Access scan (served at /api/sensitive)
	ports     PortScan          // latest local port inventory (served at /api/ports)
	// res is the served Resources view (under mu); resPrev/resPrevTs (the
	// CPU-delta baseline) and resState (which threshold findings are
	// sustained) are per-scan state, scanMu-serialised like e.zombie
	res       ResourceView
	resPrev   map[int]float64
	resPrevTs float64
	resState  map[string]float64
	power     *PowerReader      // battery/low-power state behind the adaptive ticks
	started   time.Time
	stopCh    chan struct{}
}

func NewEngine(rules *Rules, store *Store, monitor *Monitor, intel *Intel,
	exclusions *Exclusions, hub *Hub) *Engine {
	e := &Engine{
		store: store, monitor: monitor, intel: intel,
		exclusions: exclusions, hub: hub,
		statuses: map[string]*CheckStatus{},
		lastScan: map[string][]Finding{},
		zombie:   map[int]float64{},
		resPrev:  map[int]float64{},
		resState: map[string]float64{},
		power:    NewPowerReader(),
		started:  time.Now(),
		stopCh:   make(chan struct{}),
	}
	e.rules.Store(rules)
	e.defineChecks()
	return e
}

// ruleSet is the live configuration. Reads get a consistent snapshot: the
// server swaps the pointer atomically on POST /api/rules, never mutating a
// struct a scan is reading.
func (e *Engine) ruleSet() *Rules { return e.rules.Load() }

func (e *Engine) defineChecks() {
	e.set = []checkDef{
		{Check{Name: "processes", Description: "Zombies, orphans, known attack-tool names, temp-dir execution, sustained CPU/memory use", Interval: "fast"},
			func() []Finding {
				procs, err := listProcs()
				if err != nil {
					return []Finding{{Check: "processes", Severity: SevInfo,
						Title: "Process scan unavailable", Detail: FmtErr(err)}}
				}
				now := NowF()
				view := e.collectResources(procs, now)
				e.mu.Lock()
				e.res = view
				e.mu.Unlock()
				out := procFindings(e.ruleSet(), procs, e.zombie, now)
				return append(out, resourceAlertFindings(view, e.ruleSet().Resources, e.resState, now)...)
			}},
		{Check{Name: "network", Description: "RAT/backdoor listeners, rogue remotes, beacon callbacks (uses wTower)", Interval: "fast"},
			func() []Finding {
				socks, err := listeningSocks()
				if err != nil {
					return []Finding{{Check: "network", Severity: SevInfo,
						Title: "Socket scan unavailable", Detail: FmtErr(err)}}
				}
				sortSocks(socks)
				procs, _ := listProcs()
				_, lastErr, _, events, conns := e.monitor.Snapshot()
				_, monAnoms := e.monitor.TrafficAndAnomalies()
				out := netFindings(e.ruleSet(), socks, procs, conns, NowF())
				out = append(out, e.trackEndpoints(events)...)
				out = append(out, lanNewDeviceFindings(events)...)
				out = append(out, portScanAndLateralFindings(conns, e.ruleSet())...)
				out = append(out, monitorAnomalyFindings(monAnoms)...)
				if !e.monitor.up {
					out = append(out, Finding{
						Check: "network", Severity: SevInfo,
						Title: "wTower offline — rogue-remote scope reduced",
						Detail: "Connection table and privacy correlation come from " +
							"wTower (" + strings.TrimSpace(lastErr) +
							"). Start it from AppDeck for full coverage; listener and " +
							"process checks still run.",
					})
				}
				if e.ruleSet().IntelMode() != "off" {
					if up, intelErr, _, _, _ := e.intel.Snapshot(); !up {
						out = append(out, Finding{
							Check: "network", Severity: SevInfo,
							Title: "WGrid offline — known-provider labelling disabled",
							Detail: "Known-provider ranges come from WGrid (" +
								strings.TrimSpace(intelErr) +
								"). Endpoints count as unknown until it answers; " +
								"detection itself is unaffected.",
						})
					}
				}
				return out
			}},
		{Check{Name: "ports", Description: "Local TCP listeners and bound UDP ports, with service guidance and exposure risk", Interval: "fast"},
			func() []Finding {
				scan := scanLocalPorts()
				e.mu.Lock()
				e.ports = scan
				e.mu.Unlock()
				return localPortFindings(scan)
			}},
		{Check{Name: "mitm", Description: "Gateway MAC change, ARP conflicts/spoofing, DNS resolver change, rebinding probe", Interval: "fast"},
			func() []Finding { return mitmFindings(e.store, e.ruleSet()) }},
		{Check{Name: "persistence", Description: "New launch agents/daemons, cron, autostart, systemd units, Run keys, startup folders", Interval: "slow"},
			func() []Finding { return persistFindings(e.store) }},
		{Check{Name: "firewall", Description: "Firewall state, default policies and per-app allow rules (socketfilterfw / Windows firewall / firewalld / pf)", Interval: "slow"},
			func() []Finding { return firewallFindings(e.store) }},
		{Check{Name: "exfil", Description: "TCC permission grants (macOS), keylogger names, camera/mic/file + outbound correlation", Interval: "slow"},
			func() []Finding {
				procs, err := listProcs()
				if err != nil {
					procs = nil
				}
				_, _, _, events, conns := e.monitor.Snapshot()
				extRates, _ := e.monitor.TrafficAndAnomalies()
				e.mu.Lock()
				sensSnap := e.sensitive
				e.mu.Unlock()
				out := exfilFindings(e.store, e.ruleSet(), procs, events, conns, NowF(), e.intel)
				out = append(out, fileUploadCorrelationFindings(events, sensSnap, extRates, e.ruleSet(), NowF())...)
				return out
			}},
		{Check{Name: "sensitive", Description: "Live access watch: apps holding or attempting mic/camera devices, password-manager data, sensitive files or your watched paths (lsof · /proc · TCC · CapabilityAccessManager)", Interval: "fast"},
			func() []Finding {
				snap := scanSensitive(e.ruleSet())
				_, _, _, events, conns := e.monitor.Snapshot()
				mergeMonitorPrivacy(&snap, events, NowF())
				snap.Access = e.filterLiveExcluded(snap.Access)
				e.setSensitive(snap)
				out := sensitiveFindings(e.ruleSet(), snap, conns, NowF(), e.intel)
				return append(out, e.watchedEvents(events)...)
			}},
	}
}

// set holds the ordered check list (declared above).

func (e *Engine) Run() {
	fastTick := time.NewTicker(time.Duration(e.effectiveFast()) * time.Second)
	defer fastTick.Stop()
	slowTick := time.NewTicker(time.Duration(e.effectiveSlow()) * time.Second)
	defer slowTick.Stop()

	e.intel.Poll() // prime the known-IP tables before the first scan
	e.runOnce("fast")
	e.runOnce("slow")
	curFactor := e.powerFactorNow()
	for {
		select {
		case <-e.stopCh:
			return
		case <-fastTick.C:
			e.runOnce("fast")
			// Adaptive ticks: on battery / Low Power Mode the cadence
			// stretches (rules.fixed_ticks opts out). Power state is re-read
			// on every fast fire, so plugging in restores full speed within
			// one interval. Both tickers re-phase together.
			if f := e.powerFactorNow(); f != curFactor {
				curFactor = f
				fastTick.Reset(time.Duration(e.effectiveFast()*f) * time.Second)
				slowTick.Reset(time.Duration(e.effectiveSlow()*f) * time.Second)
				e.broadcastPower(f)
			}
		case <-slowTick.C:
			e.intel.Poll() // refresh known-IP tables on the slow cadence
			e.runOnce("slow")
		}
	}
}

// powerFactorNow is the live scan-interval multiplier for the current power
// state — 1 when rules.fixed_ticks disables adaptivity (or the reader is
// absent, e.g. hand-built engines in tests).
func (e *Engine) powerFactorNow() int {
	if e.ruleSet().FixedTicks || e.power == nil {
		return 1
	}
	return e.power.Snapshot().Factor
}

// broadcastPower tells the dashboard the scan cadence changed with power.
func (e *Engine) broadcastPower(f int) {
	st := e.power.Snapshot()
	e.hub.Broadcast(map[string]any{
		"type": "power", "mode": string(st.Mode), "factor": f,
		"tick_s": e.effectiveFast() * f, "slow_s": e.effectiveSlow() * f,
	})
}

// effectiveFast/effectiveSlow are the tick lengths Run() schedules with —
// config values clamped to their minimums. Exposed via Status() so the
// dashboard shows the real cadence.
func (e *Engine) effectiveFast() int {
	s := e.ruleSet().TickSeconds
	if s < 5 {
		s = 5
	}
	return s
}

func (e *Engine) effectiveSlow() int {
	m := e.ruleSet().SlowMinutes
	if m < 1 {
		m = 1
	}
	return m * 60
}

// pollMonitor refreshes AppScope Monitor data; called at the start of every
// fast scan so the network/exfil checks see a live connection table.
func (e *Engine) pollMonitor() { e.monitor.Poll() }

// trackEndpoints runs the event-based endpoint/beacon tracker with the
// baseline's ID cursor and learning window, persisting the updated map.
func (e *Engine) trackEndpoints(events []MonitorEvent) []Finding {
	now := NowF()
	started, _ := e.store.BaselineKey("started_at", now)
	learnUntil := AnyFloat(started) + float64(e.ruleSet().LearnMinutes)*60
	cursorVal, _ := e.store.BaselineKey("last_event_id", int64(0))

	batch := EventsAfterID(events, int64(AnyFloat(cursorVal)))
	if len(batch) == 0 {
		return nil
	}
	findings, endpoints := TrackEndpoints(e.ruleSet(), batch, e.store.Endpoints(),
		learnUntil, now, e.intel)
	e.store.SaveEndpoints(endpoints)
	maxID := int64(0)
	for _, ev := range batch {
		if ev.ID > maxID {
			maxID = ev.ID
		}
	}
	e.store.BaselineUpdate("last_event_id", maxID)
	return findings
}

func (e *Engine) Stop() { close(e.stopCh) }

// runOnceExport powers `sentinel --once`: one full scan, findings on stdout.
func (e *Engine) runOnceExport() {
	e.runOnce("fast")
	e.runOnce("slow")
	fmt.Println()
	findings := e.Findings()
	if len(findings) == 0 {
		fmt.Println("no findings — machine looks quiet")
		return
	}
	for _, f := range findings {
		fmt.Printf("[%s] %s\n  %s\n", strings.ToUpper(f.Severity), f.Title, f.Detail)
	}
	alerts := e.store.Alerts(0, "")
	fmt.Printf("\n%d finding(s), %d alert(s) recorded\n", len(findings), len(alerts))
}

func (e *Engine) runOnce(interval string) {
	// one scan at a time: the fast/slow scheduler and TriggerManualScan both
	// land here, and the checks mutate shared state (e.zombie, the endpoint
	// baseline) that does not tolerate interleaving
	e.scanMu.Lock()
	defer e.scanMu.Unlock()
	e.exclusions.MaybeReload() // on-disk changes (other processes, edits) apply immediately
	if interval == "fast" {
		e.pollMonitor()
		e.intel.RetryIfDown(10) // re-try a starting/offline wGrid (loopback: cheap)
	} else {
		e.intel.Poll() // slow tick keeps the known-IP tables fresh
	}
	now := NowF()
	for _, cd := range e.set {
		if cd.def.Interval != interval {
			continue
		}
		t0 := time.Now()
		findings := cd.fn()
		// plain-English layer: badge + one-sentence explanation on every
		// finding — alerts and notifications inherit both via Record
		for i := range findings {
			findings[i].Verdict = verdictFor(findings[i])
			findings[i].Plain = plainFor(findings[i])
		}
		ms := time.Since(t0).Milliseconds()

		e.mu.Lock()
		st, ok := e.statuses[cd.def.Name]
		if !ok {
			st = &CheckStatus{Name: cd.def.Name, Description: cd.def.Description}
			e.statuses[cd.def.Name] = st
		}
		st.LastRun = now
		st.LastMs = ms
		unavailable := false
		for _, f := range findings {
			if f.Title == "Process scan unavailable" || f.Title == "Socket scan unavailable" ||
				f.Title == "Network baseline unavailable" || f.Title == "Persistence scan unavailable" ||
				f.Title == "Permission database not readable" || f.Title == "Firewall scan unavailable" ||
				f.Title == "Sensitive access scan unavailable" ||
				f.Title == "Local port scan unavailable" || f.Title == "Local port scan incomplete" {
				unavailable = true
				st.Reason = f.Detail
			}
		}
		if unavailable {
			st.Status = "unavailable"
		} else {
			st.Status = "ok"
			st.Reason = ""
		}
		kept := make([]Finding, 0, len(findings))
		for _, f := range findings {
			if f.Title == "wTower offline — rogue-remote scope reduced" ||
				f.Title == "WGrid offline — known-provider labelling disabled" ||
				e.exclusions.ExcludedByWatchdog(f) {
				continue // excluded apps never surface in findings…
			}
			kept = append(kept, ownEvidence(f))
		}
		e.lastScan[cd.def.Name] = kept
		e.mu.Unlock()

		// …and never become alerts or notifications
		filtered := e.exclusions.filterWatchdogExcluded(findings)
		_, _, _, evs, _ := e.monitor.Snapshot()
		filtered = append(filtered, KillChainCorrelate(filtered, evs, NowF())...)
		e.dispatch(filtered)
	}
	e.hub.Broadcast(map[string]any{"type": "scan", "interval": interval, "ts": now})
}

// dispatch turns findings into alerts (deduped) and desktop notifications.
func (e *Engine) dispatch(findings []Finding) {
	// one notification policy per dispatch: a change mid-way applies from
	// the next scan
	notify := e.ruleSet().Notify
	for _, f := range findings {
		if f.Fingerprint == "" {
			continue
		}
		elevateThreatFinding(&f, e.intel)
		// auto-ack decides INSIDE Record, so the alert is stored, broadcast
		// and counted pre-acked — an auto-acked alert never triggers the SSE
		// beep or an acked:false flash on the dashboard
		autoAck := e.exclusions.ExcludedByAutoAck(f) ||
			FmtAny(f.Evidence["intel_known"]) != "" // intel "autoack" mode: known providers stay history-only
		alert, reNotify := e.store.Record(f, 30*time.Minute, autoAck)
		if autoAck {
			reNotify = false
		}
		if alert != nil && reNotify && !autoAck {
			applyAutoResponse(e.ruleSet(), e.intel, e.monitor, e.store, alert)
		}
		// what the user chose to be told about — pop-up and webhook alike.
		// The snooze silences both, but the alert still records and shows:
		// muting is "don't interrupt me", not "don't watch".
		if alert != nil && reNotify && notify.Notifies(f.Severity) && !notify.MutedNow() {
			if notify.Desktop {
				notifyUser(alert, notify.Sound)
			}
			NotifyWebhook(alert, &notify)
		}
	}
}

// API views --------------------------------------------------------------

func (e *Engine) Status() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	// power state behind the adaptive ticks (safe under e.mu: the reader
	// carries its own lock and never calls back)
	f := e.powerFactorNow()
	st := e.power.Snapshot()
	// The API marshals this snapshot after the lock is gone, so everything
	// returned must be private: the live lastScan map and *CheckStatus
	// structs keep mutating under mu every scan, and sharing them made the
	// marshal a concurrent map read/write — the "fatal error: concurrent
	// map iteration and map write" crash in whawk.log.
	infos := []CheckStatus{}
	scan := make(map[string][]Finding, len(e.lastScan))
	for name, fs := range e.lastScan {
		scan[name] = append([]Finding(nil), fs...)
	}
	for _, cd := range e.set {
		if st, ok := e.statuses[cd.def.Name]; ok {
			infos = append(infos, *st) // value copy: runOnce keeps mutating the live one
		} else {
			infos = append(infos, CheckStatus{Name: cd.def.Name,
				Description: cd.def.Description, Status: "ok"})
		}
	}
	return map[string]any{
		"platform": runtime.GOOS + "/" + runtime.GOARCH,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
		"go":       runtime.Version(),
		"uptime_s": int(time.Since(e.started).Seconds()),
		"checks":   infos,
		"scan":     scan,
		"notify":   e.ruleSet().Notify,
		"wgrid":    e.intel.Summary(),
		// effective tick lengths including the power factor — the dashboard
		// shows what the scanner really does right now, not the raw config
		"tick_s":       e.effectiveFast() * f,
		"tick_seconds": e.ruleSet().TickSeconds,
		"slow_s":       e.effectiveSlow() * f,
		"power": map[string]any{
			"mode":     string(st.Mode),
			"factor":   f,
			"detail":   st.Detail,
			"adaptive": !e.ruleSet().FixedTicks,
		},
	}
}

// ownEvidence returns f with a private copy of its Evidence map. The scan
// snapshot stored in lastScan (served by /api/status and /api/findings)
// must never share the map with the raw finding list: dispatch below keeps
// writing Evidence on the originals (elevateThreatFinding) after the
// snapshot is stored, and a shared map turned the API's marshal into a
// concurrent map read/write crash.
func ownEvidence(f Finding) Finding {
	if f.Evidence == nil {
		return f
	}
	ev := make(map[string]any, len(f.Evidence))
	for k, v := range f.Evidence {
		ev[k] = v
	}
	f.Evidence = ev
	return f
}

func (e *Engine) Findings() []Finding {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []Finding{}
	for _, fs := range e.lastScan {
		out = append(out, fs...)
	}
	return out
}

func (e *Engine) TriggerManualScan() {
	go func() {
		e.runOnce("fast")
		e.runOnce("slow")
	}()
}

// watchedEvents raises watch_paths alerts for wTower file events newer than
// the last fast scan. A time cursor rather than the event ID: the monitor's
// IDs restart with its store, and a scan gap must not swallow alerts.
func (e *Engine) watchedEvents(events []MonitorEvent) []Finding {
	var out []Finding
	newest := e.watchEventAt
	for _, ev := range events {
		if ev.Ts <= e.watchEventAt {
			continue
		}
		if ev.Ts > newest {
			newest = ev.Ts
		}
		out = append(out, watchedEventFindings(ev, e.ruleSet())...)
	}
	e.watchEventAt = newest
	return out
}

// filterLiveExcluded drops Live Access rows for apps carrying the "live"
// exclusion (the whole app disappears from the tab, not just one row), and
// single rows carrying their own per-target "live" exclusion.
func (e *Engine) filterLiveExcluded(access []SensitiveAccess) []SensitiveAccess {
	if e.exclusions == nil {
		return access
	}
	out := access[:0]
	for _, a := range access {
		if e.exclusions.Excludes("live", a.App) ||
			e.exclusions.ExcludesTarget("live", a.App, a.Target) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// setSensitive stores the latest Live Access snapshot for the API.
func (e *Engine) setSensitive(snap SensitiveSnapshot) {
	e.mu.Lock()
	e.sensitive = snap
	e.mu.Unlock()
}

// SensitiveSnapshot returns the latest Live Access scan (zero value before
// the first fast scan completes).
func (e *Engine) SensitiveSnapshot() SensitiveSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sensitive
}

// PortSnapshot returns the latest local socket inventory.
func (e *Engine) PortSnapshot() PortScan {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ports
}

// ResourceView returns the latest per-process CPU/memory picture (zero
// value before the first fast scan completes).
func (e *Engine) ResourceView() ResourceView {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.res
}
