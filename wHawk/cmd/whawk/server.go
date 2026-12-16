package main

// wHawk HTTP API + embedded dashboard. Loopback by default (AppDeck hands
// us APPDECK_HOST); no auth layer beyond loopback + the DNS-rebinding Host
// guard (hostguard.go), matching wTower.

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed web
var webFS embed.FS

type Server struct {
	engine     *Engine
	store      *Store
	monitor    *Monitor
	rules      atomic.Pointer[Rules]
	hub        *Hub
	dataDir    string
	exclusions *Exclusions
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	return mux
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := r.URL.Path
	if path == "/" || path == "/index.html" {
		raw, _ := webFS.ReadFile("web/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// the dashboard is embedded in the binary; never let a rebuild be
		// masked by a cached copy after the app restarts
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(raw)
		return
	}
	if strings.HasPrefix(path, "/web/") {
		raw, err := webFS.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(path, ".js"):
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case strings.HasSuffix(path, ".css"):
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(raw)
		return
	}

	switch path {
	case "/api/status":
		s.json(w, s.apiStatus())
	case "/api/permissions":
		s.json(w, s.exclusions.filterPermissionInventory(permissionInventory()))
	case "/api/exclusions":
		if r.Method == http.MethodPost {
			var req struct {
				App     string   `json:"app"`
				Aliases []string `json:"aliases"`
				Target string `json:"target"`
				Field  string `json:"field"`
				Value  bool   `json:"value"`
				Remove bool   `json:"remove"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || req.App == "" {
				s.json(w, map[string]any{"error": "app is required"}, 400)
				return
			}
			switch {
			case req.Remove && req.Target != "":
				s.exclusions.RemoveTarget(req.App, req.Target, req.Aliases...)
			case req.Remove:
				s.exclusions.Remove(req.App, req.Aliases...)
			case req.Target != "":
				if req.Field == "" {
					s.json(w, map[string]any{"error": "field is required"}, 400)
					return
				}
				s.exclusions.SetTarget(req.App, req.Target, req.Field, req.Value, req.Aliases...)
			default:
				if req.Field == "" {
					s.json(w, map[string]any{"error": "field is required"}, 400)
					return
				}
				s.exclusions.Set(req.App, req.Field, req.Value, req.Aliases...)
			}
			// enabling a silencing scope also quiets what is already on
			// the board: its outstanding unacked rows are pre-acked (new
			// findings from watchdog-excluded apps are never recorded
			// anyway; auto-ack apps' findings land acked from now on).
			// This converges state, so rows excluded earlier — before
			// this auto-ack existed — are picked up on the next toggle.
			switch req.Field {
			case "watchdog":
				if req.Value {
					s.store.AckExcluded(s.exclusions.ExcludedByWatchdog)
				}
			case "auto_ack":
				if req.Value {
					s.store.AckExcluded(s.exclusions.ExcludedByAutoAck)
				}
			}
			s.json(w, map[string]any{"ok": true, "exclusions": s.exclusions.List()})
			return
		}
		s.json(w, map[string]any{"exclusions": s.exclusions.List()})
	case "/api/sensitive":
		s.json(w, s.engine.SensitiveSnapshot())
	case "/api/ports":
		ports := s.engine.PortSnapshot()
		up, _, _, _, conns := s.monitor.Snapshot()
		ports.ConnectionsAvailable = up
		if up {
			ports.Connections = portConnectionsFromMonitor(conns)
		} else {
			ports.Connections = []PortConnection{}
		}
		s.json(w, ports)
	case "/api/resources":
		// the per-process CPU/memory picture plus the alert thresholds —
		// the Resources tab loads both in one round trip
		if r.Method == http.MethodGet {
			view := s.engine.ResourceView()
			cfg := s.rules.Load().Resources
			s.json(w, map[string]any{
				"scanned_at": view.ScannedAt, "platform": view.Platform,
				"procs": view.Procs, "total_mem_mb": view.TotalMemMB,
				"notes": view.Notes,
				"alert": map[string]any{
					"enabled": cfg.Enabled, "cpu_pct": cfg.CpuPct, "mem_mb": cfg.MemMB,
				},
			})
			return
		}
		s.json(w, map[string]any{"error": "POST /api/resources/alerts to save the thresholds"}, 405)
	case "/api/resources/alerts":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Enabled *bool   `json:"enabled"`
			CpuPct  float64 `json:"cpu_pct"`
			MemMB   float64 `json:"mem_mb"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.CpuPct != 0 && (req.CpuPct < 1 || req.CpuPct > 100) {
			s.json(w, map[string]any{"error": "cpu_pct must be between 1 and 100 (a process can exceed 100 — the threshold is per core)"}, 400)
			return
		}
		if req.MemMB != 0 && (req.MemMB < 16 || req.MemMB > 1<<20) {
			s.json(w, map[string]any{"error": "mem_mb must be between 16 and 1048576"}, 400)
			return
		}
		overlay := map[string]any{}
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "rules.user.json")); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
		res, _ := overlay["resources"].(map[string]any)
		if res == nil {
			res = map[string]any{}
		}
		if req.Enabled != nil {
			res["enabled"] = *req.Enabled
		}
		if req.CpuPct != 0 {
			res["cpu_pct"] = req.CpuPct
		}
		if req.MemMB != 0 {
			res["mem_mb"] = req.MemMB
		}
		overlay["resources"] = res
		if err := SaveJSON(filepath.Join(s.dataDir, "rules.user.json"), overlay); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		next := LoadRules(s.dataDir)
		s.rules.Store(next)
		if s.engine != nil {
			s.engine.rules.Store(next)
		}
		cfg := next.Resources
		s.json(w, map[string]any{"ok": true, "alert": map[string]any{
			"enabled": cfg.Enabled, "cpu_pct": cfg.CpuPct, "mem_mb": cfg.MemMB}})
	case "/api/permissions/remove":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Client, Service string
			Override        bool
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.Client == "" || req.Service == "" {
			s.json(w, map[string]any{"error": "client and service are required"}, 400)
			return
		}
		msg, err := tccRemove(s.dataDir, req.Client, req.Service, req.Override)
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "message": msg})
	case "/api/daemon/remove":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Path     string
			Override bool
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.Path == "" {
			s.json(w, map[string]any{"error": "path is required"}, 400)
			return
		}
		msg, err := daemonRemove(req.Path, req.Override)
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "message": msg})
	case "/api/firewall/rule":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Action, Dir, Path string
			Override          bool
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.Action == "" || req.Path == "" {
			s.json(w, map[string]any{"error": "action and path are required"}, 400)
			return
		}
		if req.Dir == "" {
			req.Dir = "in"
		}
		msg, err := firewallSetRule(req.Action, req.Dir, req.Path, req.Override)
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "message": msg})
	case "/api/firewall/remove-many", "/api/firewall/batch":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Action   string         `json:"action"`
			Items    []FirewallItem `json:"items"`
			Override bool           `json:"override"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.Action == "" {
			req.Action = "remove"
		}
		n, msg, err := firewallBatchAction(req.Action, req.Items, req.Override)
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "count": n, "removed": n, "message": msg})
	case "/api/alerts":
		if r.Method == http.MethodDelete {
			var req struct {
				ID       int64 `json:"id"`
				AllAcked bool  `json:"allAcked"`
			}
			if !s.readJSON(w, r, &req) {
				return
			}
			removed := s.store.Delete(req.ID, req.AllAcked)
			s.json(w, map[string]any{"ok": true, "removed": removed})
			return
		}
		since, _ := strconv.ParseFloat(r.URL.Query().Get("since"), 64)
		sev := r.URL.Query().Get("severity")
		s.json(w, map[string]any{"alerts": s.store.Alerts(since, sev)})
	case "/api/findings":
		s.json(w, map[string]any{"findings": s.engine.Findings()})
	case "/api/ack":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			ID  int64 `json:"id"`
			All bool  `json:"all"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		s.store.Ack(req.ID, req.All)
		s.json(w, map[string]any{"ok": true})
	case "/api/rules":
		if r.Method == http.MethodPost {
			var overlay Rules
			if !s.readJSON(w, r, &overlay) {
				return
			}
			if err := SaveJSON(s.dataDir+"/rules.user.json", &overlay); err != nil {
				s.json(w, map[string]any{"error": FmtErr(err)}, 500)
				return
			}
			// atomic swap: scans keep running against the old snapshot while
			// LoadRules reads the file, then every reader sees the new set
			next := LoadRules(s.dataDir)
			s.rules.Store(next)
			if s.engine != nil {
				s.engine.rules.Store(next)
			}
			s.json(w, map[string]any{"ok": true, "rules": next})
			return
		}
		s.json(w, s.rules.Load())
	case "/api/posture":
		if r.Method == http.MethodGet {
			cur := s.rules.Load()
			s.json(w, map[string]any{"posture": cur.PostureMode(), "auto_response": cur.AutoResponse})
			return
		}
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Posture string `json:"posture"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		cur := s.rules.Load()
		overlay := map[string]any{}
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "rules.user.json")); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
		ar := map[string]any{
			"enabled":        false,
			"default_ttl":    "1h",
			"override_intel": cur.AutoResponse.OverrideIntel,
		}
		minSev := "medium"
		switch strings.ToLower(strings.TrimSpace(req.Posture)) {
		case "monitor":
			ar["enabled"] = false
			ar["by_severity"] = map[string]string{"critical": "alert_only", "high": "alert_only", "medium": "alert_only", "low": "alert_only"}
		case "balanced":
			ar["enabled"] = true
			ar["default_ttl"] = "1h"
			ar["by_severity"] = map[string]string{"critical": "block_ip", "high": "alert_only", "medium": "alert_only", "low": "alert_only"}
		case "strict":
			ar["enabled"] = true
			ar["default_ttl"] = "24h"
			ar["by_severity"] = map[string]string{"critical": "block_ip", "high": "block_ip", "medium": "alert_only", "low": "alert_only"}
			minSev = "low"
		default:
			s.json(w, map[string]any{"error": "posture must be monitor, balanced, or strict"}, 400)
			return
		}
		overlay["auto_response"] = ar
		notifyMap, _ := overlay["notify"].(map[string]any)
		if notifyMap == nil {
			notifyMap = map[string]any{}
		}
		// the posture's notification threshold, as the list it stands for. It
		// follows the posture only while the set is still the posture's own:
		// once the user has picked severities in Settings, that choice stays.
		curMin := "medium"
		if cur.PostureMode() == "strict" {
			curMin = "low"
		}
		if slices.Equal(cur.Notify.Severities, severitiesAbove(curMin)) {
			notifyMap["severities"] = severitiesAbove(minSev)
			notifyMap["min_severity"] = minSev
		}
		overlay["notify"] = notifyMap
		if err := SaveJSON(filepath.Join(s.dataDir, "rules.user.json"), overlay); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		next := LoadRules(s.dataDir)
		// LoadRules only flips Enabled=true when overlay sets it; ensure monitor turns it off.
		if req.Posture == "monitor" {
			next.AutoResponse.Enabled = false
		}
		s.rules.Store(next)
		if s.engine != nil {
			s.engine.rules.Store(next)
		}
		s.json(w, map[string]any{"ok": true, "posture": next.PostureMode(), "rules": next})
	case "/api/watch":
		// the watch_paths rule on its own: the short list of folders and
		// files the user wants to be told about, saved from the Rules tab
		// without rewriting the rest of rules.user.json
		if r.Method == http.MethodGet {
			s.json(w, map[string]any{"watch_paths": s.rules.Load().WatchPaths})
			return
		}
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Paths []string `json:"paths"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		overlay := map[string]any{}
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "rules.user.json")); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
		overlay["watch_paths"] = cleanWatchPaths(req.Paths)
		if err := SaveJSON(filepath.Join(s.dataDir, "rules.user.json"), overlay); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		next := LoadRules(s.dataDir)
		s.rules.Store(next)
		if s.engine != nil {
			s.engine.rules.Store(next)
		}
		s.json(w, map[string]any{"ok": true, "watch_paths": next.WatchPaths})
	case "/api/baseline":
		if r.Method == http.MethodPost {
			s.store.BaselineReset()
			s.json(w, map[string]any{"ok": true})
			return
		}
		s.json(w, s.store.BaselineList())
	case "/api/monitor":
		s.json(w, s.monitor.Summary())
	case "/api/wtower/block":
		// user-initiated remediation: queue a block rule for this IP in
		// wTower ("wHawk finds it, you approve, AppScope cuts
		// it"). The monitor re-validates everything and its own guardrails
		// still apply; the same protected-range filter here keeps obviously
		// dangerous targets (your router, the LAN, loopback) from ever
		// reaching it.
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			IP string `json:"ip"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		ip := strings.TrimSpace(req.IP)
		if !blockableRemoteIP(ip) {
			s.json(w, map[string]any{"error": "not a blockable public IPv4: " + ip}, 400)
			return
		}
		out, err := s.monitor.BlockIP(ip)
		if err != nil {
			s.json(w, map[string]any{
				"error": FmtErr(err),
				"hint":  "is wTower running? Its dashboard can block this IP directly",
			}, 502)
			return
		}
		s.json(w, map[string]any{"ok": true, "ip": ip, "monitor": out})
	case "/api/wtower/unblock":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			AlertID *int64 `json:"alert_id"`
			Kind    string `json:"kind"`
			RuleID  int64  `json:"rule_id"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.RuleID <= 0 {
			s.json(w, map[string]any{"error": "rule_id must be positive"}, 400)
			return
		}
		var err error
		if req.Kind == "dns" {
			_, err = s.monitor.UnblockDNSRule(req.RuleID)
		} else {
			_, err = s.monitor.UnblockIPRule(req.RuleID)
		}
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 502)
			return
		}
		if req.AlertID != nil {
			s.store.MarkAlertRolledBack(*req.AlertID)
		}
		s.json(w, map[string]any{"ok": true, "rule_id": req.RuleID})
	case "/api/scan":
		if r.Method == http.MethodPost {
			s.engine.TriggerManualScan()
			s.json(w, map[string]any{"ok": true})
			return
		}
		s.json(w, map[string]any{"error": "POST required"}, 405)
	case "/api/scan/interval":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			TickSeconds int `json:"tick_seconds"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		if req.TickSeconds < 5 || req.TickSeconds > 3600 {
			s.json(w, map[string]any{"error": "tick_seconds must be between 5 and 3600"}, 400)
			return
		}
		overlay := map[string]any{}
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "rules.user.json")); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
		overlay["tick_seconds"] = req.TickSeconds
		if err := SaveJSON(filepath.Join(s.dataDir, "rules.user.json"), overlay); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		next := LoadRules(s.dataDir)
		s.rules.Store(next)
		if s.engine != nil {
			s.engine.rules.Store(next)
		}
		s.json(w, map[string]any{"ok": true, "tick_seconds": next.TickSeconds})
	case "/api/export":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename="+exportFileName(time.Now()))
		w.Write(s.exportPayload())
	case "/api/export/save":
		// the page in a launcher tab takes this road: wHawk writes the file
		// itself (see export.go)
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		path, err := saveExport(s.dataDir, s.exportPayload())
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "path": path, "display": displayPath(path)})
	case "/api/export/reveal":
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		path, err := exportPath(s.dataDir, req.Path)
		if err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 400)
			return
		}
		if err := revealExport(path); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true})
	case "/api/notify":
		// the notification switches on their own: saved the moment a box in
		// Settings changes, without rewriting the rest of rules.user.json
		if r.Method == http.MethodGet {
			s.json(w, s.notifySettings())
			return
		}
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		var req struct {
			Desktop     *bool     `json:"desktop"`
			Sound       *bool     `json:"sound"`
			Severities  *[]string `json:"severities"`
			MuteMinutes *float64  `json:"mute_minutes"`
		}
		if !s.readJSON(w, r, &req) {
			return
		}
		overlay := map[string]any{}
		if raw, err := os.ReadFile(filepath.Join(s.dataDir, "rules.user.json")); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
		notifyMap, _ := overlay["notify"].(map[string]any)
		if notifyMap == nil {
			notifyMap = map[string]any{}
		}
		if req.Desktop != nil {
			notifyMap["desktop"] = *req.Desktop
		}
		if req.Sound != nil {
			notifyMap["sound"] = *req.Sound
		}
		if req.MuteMinutes != nil {
			// the snooze: mute_minutes minutes from now, 0 unmutes. Kept as
			// an absolute timestamp, so a restart or clock change can't
			// stretch the silence unnoticed.
			if *req.MuteMinutes > 0 {
				notifyMap["mute_until"] = float64(time.Now().UnixNano())/1e9 + *req.MuteMinutes*60
			} else {
				notifyMap["mute_until"] = 0.0
			}
		}
		if req.Severities != nil {
			// an empty list is "none of them", and is kept as one
			sevs := cleanSeverities(*req.Severities)
			notifyMap["severities"] = sevs
			if min := minSeverityOf(sevs); min != "" {
				// the older threshold follows, so anything still reading it agrees
				notifyMap["min_severity"] = min
			}
		}
		overlay["notify"] = notifyMap
		if err := SaveJSON(filepath.Join(s.dataDir, "rules.user.json"), overlay); err != nil {
			s.json(w, map[string]any{"error": FmtErr(err)}, 500)
			return
		}
		next := LoadRules(s.dataDir)
		s.rules.Store(next)
		if s.engine != nil {
			s.engine.rules.Store(next)
		}
		s.json(w, s.notifySettings())
	case "/api/notify/test":
		// one pop-up by the road the alerts take, to see it work here — and
		// to hear from a tool that refused, and why
		if r.Method != http.MethodPost {
			s.json(w, map[string]any{"error": "POST required"}, 405)
			return
		}
		res := sendTestNotification(s.rules.Load().Notify.Sound)
		if res.Err != nil {
			s.json(w, map[string]any{"ok": false, "method": res.Method, "refused": res.Refused,
				"error": FmtErr(res.Err)}, 500)
			return
		}
		s.json(w, map[string]any{"ok": true, "method": res.Method, "refused": res.Refused})
	case "/api/events":
		// structured log export: every alert as one JSON line (JSONL/ndjson),
		// oldest first, ready for jq / SIEMs / scripts. ?since_id=N returns
		// only newer alerts, so incremental pulls stay cheap.
		sinceID := int64(0)
		if v, err := strconv.ParseInt(r.URL.Query().Get("since_id"), 10, 64); err == nil && v > 0 {
			sinceID = v
		}
		alerts := s.store.Alerts(0, "") // newest-first; walk backwards
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition",
			"attachment; filename=whawk-events-"+time.Now().Format("20060102-150405")+".jsonl")
		enc := json.NewEncoder(w)
		for i := len(alerts) - 1; i >= 0; i-- {
			a := alerts[i]
			if a.ID <= sinceID {
				continue
			}
			_ = enc.Encode(a)
		}
	case "/api/stream":
		s.serveSSE(w, r)
	default:
		s.json(w, map[string]any{"error": "not found"}, 404)
	}
}

func (s *Server) apiStatus() map[string]any {
	status := s.engine.Status()
	status["version"] = Version // peers (wGrid's wiring page) detect drift
	st := s.store.Summary()
	status["alerts"] = st
	status["wtower"] = s.monitor.Summary()
	status["data_dir"] = s.dataDir
	return status
}

// notifySettings is what the Settings tab shows: the switches, the chosen
// severities, and the pop-up road on this system.
func (s *Server) notifySettings() map[string]any {
	n := s.rules.Load().Notify
	return map[string]any{
		"desktop": n.Desktop, "sound": n.Sound,
		"severities": n.Severities, "min_severity": n.MinSeverity,
		"mute_until": n.MuteUntil, "muted": n.MutedNow(),
		"notifier": notifierInfo(),
	}
}

// readJSON decodes a small JSON request body into v (1 MiB cap) and answers
// the request itself when it does not parse; false means "response sent".
func (s *Server) readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		s.json(w, map[string]any{"error": "invalid JSON body"}, 400)
		return false
	}
	return true
}

func (s *Server) json(w http.ResponseWriter, v any, code ...int) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, FmtErr(err), 500)
		return
	}
	// before WriteHeader: after it, net/http silently drops the header and
	// error bodies go out as text/plain
	w.Header().Set("Content-Type", "application/json")
	if len(code) > 0 {
		w.WriteHeader(code[0])
	}
	w.Write(raw)
}

func (s *Server) serveSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(200)
	flusher, ok := w.(http.Flusher)
	if !ok {
		return
	}
	q := s.hub.Subscribe()
	defer s.hub.Unsubscribe(q)
	fmt.Fprint(w, "retry: 3000\n\n")
	flusher.Flush()
	for {
		select {
		case payload := <-q:
			if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		case <-time.After(15 * time.Second):
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}
