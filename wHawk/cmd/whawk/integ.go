package main

// Client for AppScope Monitor (the "appscan" source). wHawk keeps its own
// host checks running even when the monitor is offline; monitor data adds
// event correlation (camera/mic/file + connections) and a live connection
// table with per-app attribution.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type MonitorEvent struct {
	ID        int64   `json:"id"`
	Ts        float64 `json:"ts"`
	Category  string  `json:"category"`
	Kind      string  `json:"kind"`
	App       any     `json:"app"`
	Pid       any     `json:"pid"`
	User      any     `json:"user"`
	Device    any     `json:"device"`
	Path      any     `json:"path"`
	Remote    any     `json:"remote"`
	Local     any     `json:"local"`
	Proto     any     `json:"proto"`
	Direction any     `json:"direction"`
	Detail    any     `json:"detail"`
}

type MonitorConn struct {
	App        string `json:"app"`
	Pid        any    `json:"pid"`
	Proto      string `json:"proto"`
	State      string `json:"state"`
	LocalIP    string `json:"local_ip"`
	LocalPort  any    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort any    `json:"remote_port"`
	Scope      string `json:"scope"`
	Service    string `json:"service"`
	Direction  string `json:"direction"`
	Host       string `json:"host"`
}

func (c *MonitorConn) RemotePortInt() int { return AnyInt(c.RemotePort) }
func (c *MonitorConn) LocalPortInt() int  { return AnyInt(c.LocalPort) }

func AnyInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		var i int
		fmt.Sscanf(n, "%d", &i)
		return i
	}
	return 0
}

type MonitorAnomaly struct {
	Kind     string  `json:"kind"`
	Severity string  `json:"severity"`
	App      string  `json:"app"`
	Target   string  `json:"target"`
	Detail   string  `json:"detail"`
	Metric   float64 `json:"metric"`
}

// Monitor wraps a polling client against the AppScope Monitor HTTP API.
type Monitor struct {
	baseURL string
	hc      *http.Client
	mu      sync.Mutex

	up        bool
	lastErr   string
	lastPoll  float64
	platform  string
	events    []MonitorEvent // ring of recent events (last ~15 min)
	conns     []MonitorConn
	extOutBps map[string]float64
	anomalies []MonitorAnomaly
	lastSince float64
}

func NewMonitor(baseURL string) *Monitor {
	return &Monitor{
		baseURL: strings.TrimRight(baseURL, "/"),
		hc:      &http.Client{Timeout: 4 * time.Second},
	}
}

func (m *Monitor) get(path string, out any) error {
	resp, err := m.hc.Get(m.baseURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("monitor %s -> %d", path, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// Poll refreshes events + connections. Cheap enough for the fast tick.
func (m *Monitor) Poll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := NowF()

	// connections
	var cs struct {
		Connections []MonitorConn `json:"connections"`
		UpdatedAt   float64       `json:"updated_at"`
	}
	if err := m.get("/api/connections", &cs); err != nil {
		m.up = false
		m.lastErr = FmtErr(err)
		return
	}
	m.up = true
	m.lastErr = ""
	m.lastPoll = now
	if cs.Connections != nil {
		m.conns = cs.Connections
	}

	// events since the last cursor (with a small overlap window)
	var es struct {
		Events []MonitorEvent `json:"events"`
	}
	path := fmt.Sprintf("/api/events?since=%.0f&limit=500", m.lastSince-30)
	if err := m.get(path, &es); err != nil {
		return // connections still worked; events are best-effort
	}
	m.lastSince = now
	if len(es.Events) > 0 {
		m.events = append(m.events, es.Events...)
	}
	cut := now - 15*60
	keep := m.events[:0]
	for _, e := range m.events {
		if e.Ts >= cut {
			keep = append(keep, e)
		}
	}
	m.events = keep

	// scoped external outbound byte rates (/api/traffic) for upload-spike correlation
	var tr struct {
		ByScope map[string]map[string]struct {
			OutBps float64 `json:"out_bps"`
		} `json:"app_rates_by_scope"`
	}
	if err := m.get("/api/traffic", &tr); err == nil {
		ext := map[string]float64{}
		for app, r := range tr.ByScope["external"] {
			if r.OutBps > 0 {
				ext[app] = r.OutBps
			}
		}
		m.extOutBps = ext
	}

	// network/DNS anomalies (/api/anomalies)
	var an struct {
		Anomalies []MonitorAnomaly `json:"anomalies"`
	}
	if err := m.get("/api/anomalies", &an); err == nil {
		m.anomalies = an.Anomalies
	}
}

// TrafficAndAnomalies returns copies of wTower's external outbound byte rates
// per app and any reported network/DNS anomalies.
func (m *Monitor) TrafficAndAnomalies() (map[string]float64, []MonitorAnomaly) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rates := make(map[string]float64, len(m.extOutBps))
	for k, v := range m.extOutBps {
		rates[k] = v
	}
	return rates, append([]MonitorAnomaly(nil), m.anomalies...)
}

// Snapshot returns copies of the event ring and connection table: Poll
// keeps mutating its internal slices (append, re-slice) while consumers
// walk what this returned.
func (m *Monitor) Snapshot() (up bool, lastErr string, lastPoll float64,
	events []MonitorEvent, conns []MonitorConn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.up, m.lastErr, m.lastPoll,
		append([]MonitorEvent(nil), m.events...),
		append([]MonitorConn(nil), m.conns...)
}

func (m *Monitor) Summary() map[string]any {
	up, lastErr, lastPoll, events, conns := m.Snapshot()
	return map[string]any{
		"url":         m.baseURL,
		"up":          up,
		"last_error":  lastErr,
		"last_poll":   lastPoll,
		"events":      len(events),
		"connections": len(conns),
	}
}

// BlockIP queues one IP block rule in AppScope Monitor (user-initiated
// remediation from an alert's "block in AppScope" button). The rule lands
// in the monitor's store as "queued" behind its own guardrails (argument
// validation, protected-range filtering, the one-time Grant) — wHawk
// never touches the firewall itself. Loopback only by construction: the
// monitor URL is a local peer address.
func (m *Monitor) BlockIP(ip string) (map[string]any, error) {
	return m.BlockIPWithMeta(ip, "", "", "")
}

func (m *Monitor) postJSON(path string, body any) (map[string]any, error) {
	payload, _ := json.Marshal(body)
	resp, err := m.hc.Post(m.baseURL+path, "application/json",
		strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("monitor %s -> %d (unparseable reply)", path, resp.StatusCode)
	}
	if resp.StatusCode != 200 {
		if msg, ok := out["error"].(string); ok && msg != "" {
			return out, fmt.Errorf("%s", msg)
		}
		return out, fmt.Errorf("monitor %s -> %d", path, resp.StatusCode)
	}
	return out, nil
}

// BlockIPWithMeta queues an IP block in wTower with optional TTL and alert provenance.
func (m *Monitor) BlockIPWithMeta(ip, ttl, reason, alertID string) (map[string]any, error) {
	body := map[string]any{"ip": ip, "source": "whawk"}
	if ttl != "" {
		body["ttl"] = ttl
	}
	if reason != "" {
		body["reason"] = reason
	}
	if alertID != "" {
		body["alert_id"] = alertID
	}
	return m.postJSON("/api/wtower/block", body)
}

// BlockDomainWithMeta adds a temporary or permanent domain block in wTower's DNS shield.
func (m *Monitor) BlockDomainWithMeta(domain, ttl, reason, alertID string) (map[string]any, error) {
	body := map[string]any{
		"action":      "add_rule",
		"type":        "domain",
		"rule_action": "block",
		"value":       domain,
		"source":      "whawk",
	}
	if ttl != "" {
		body["ttl"] = ttl
	}
	if reason != "" {
		body["reason"] = reason
	}
	if alertID != "" {
		body["alert_id"] = alertID
	}
	return m.postJSON("/api/dns", body)
}

// UnblockIPRule removes a firewall block rule from wTower by rule ID.
func (m *Monitor) UnblockIPRule(ruleID int64) (map[string]any, error) {
	return m.postJSON("/api/blocks", map[string]any{"action": "remove", "id": ruleID})
}

// UnblockDNSRule removes a DNS shield rule from wTower by rule ID.
func (m *Monitor) UnblockDNSRule(ruleID int64) (map[string]any, error) {
	return m.postJSON("/api/dns", map[string]any{"action": "remove_rule", "id": ruleID})
}
