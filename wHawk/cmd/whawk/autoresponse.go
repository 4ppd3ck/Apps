package main

import (
	"fmt"
	"strings"
)

// elevateThreatFinding checks an outbound finding's remote IP(s) against
// wGrid's threat feeds (kind == "threat"). On a match it raises the finding's
// severity (to at least high, or critical if already high) and annotates
// Evidence["threat_feed"].
func elevateThreatFinding(f *Finding, intel *Intel) {
	if f == nil || intel == nil || len(f.Evidence) == 0 {
		return
	}
	for _, ip := range findingIPs(f.Evidence) {
		if prov, ok := intel.LookupThreat(ip); ok {
			f.Evidence["threat_feed"] = prov
			f.Evidence["threat_ip"] = ip
			switch f.Severity {
			case SevInfo, SevLow, SevMedium:
				f.Severity = SevHigh
			case SevHigh:
				f.Severity = SevCritical
			}
			tag := fmt.Sprintf(" [Threat feed: %s]", prov)
			if !strings.Contains(f.Title, tag) {
				f.Title += tag
			}
			return
		}
	}
}

func findingIPs(ev map[string]any) []string {
	var ips []string
	for _, k := range []string{"remote", "remote_ip", "ip"} {
		if s := strings.TrimSpace(FmtAny(ev[k])); s != "" {
			ips = append(ips, s)
		}
	}
	if list, ok := ev["endpoints"].([]any); ok {
		for _, item := range list {
			switch v := item.(type) {
			case string:
				if host, _, ok := strings.Cut(v, ":"); ok {
					ips = append(ips, host)
				} else {
					ips = append(ips, v)
				}
			case map[string]any:
				if s := strings.TrimSpace(FmtAny(v["ip"])); s != "" {
					ips = append(ips, s)
				}
			}
		}
	}
	return ips
}

func autoResponseApp(ev map[string]any) string {
	for _, k := range []string{"app", "proc", "process"} {
		if s := strings.TrimSpace(FmtAny(ev[k])); s != "" {
			return s
		}
	}
	return ""
}

func findingDomain(ev map[string]any) string {
	for _, k := range []string{"host", "domain"} {
		s := strings.TrimSpace(FmtAny(ev[k]))
		if s != "" && !strings.ContainsAny(s, " /:") {
			return s
		}
	}
	return ""
}

// resolveAutoAction picks the configured policy for a finding:
// by_check[check] -> by_severity[severity] -> "alert_only".
func resolveAutoAction(cfg AutoResponseConfig, check, severity string) string {
	if a := strings.ToLower(strings.TrimSpace(cfg.ByCheck[check])); a == "block_ip" || a == "block_dns" || a == "alert_only" {
		return a
	}
	if a := strings.ToLower(strings.TrimSpace(cfg.BySeverity[severity])); a == "block_ip" || a == "block_dns" || a == "alert_only" {
		return a
	}
	return "alert_only"
}

// applyAutoResponse evaluates the policy + safety guardrails for a newly
// recorded alert and, when enabled, pushes a TTL block to wTower.
func applyAutoResponse(rules *Rules, intel *Intel, mon *Monitor, store *Store, alert *Alert) {
	if rules == nil || alert == nil {
		return
	}
	action := resolveAutoAction(rules.AutoResponse, alert.Check, alert.Severity)
	if action == "alert_only" {
		return
	}
	ttl := strings.TrimSpace(rules.AutoResponse.DefaultTTL)
	if ttl == "" {
		ttl = "1h"
	}
	if !rules.AutoResponse.Enabled {
		if store != nil {
			store.SetAlertAutoResponse(alert.ID, map[string]any{
				"action": action,
				"ttl":    ttl,
				"status": "dry_run",
			})
		}
		return
	}

	app := autoResponseApp(alert.Evidence)
	if app != "" && (isQuietApp(app, rules) || StrHasAny(app, rules.ProcessAllow)) {
		if store != nil {
			store.SetAlertAutoResponse(alert.ID, map[string]any{
				"action": action,
				"status": "skipped",
				"reason": "protected app (" + app + ")",
			})
		}
		return
	}

	alertRef := fmt.Sprintf("whawk-%d", alert.ID)
	if action == "block_dns" {
		domain := findingDomain(alert.Evidence)
		if domain == "" {
			return
		}
		if mon == nil {
			return
		}
		res, err := mon.BlockDomainWithMeta(domain, ttl, alert.Title, alertRef)
		ar := map[string]any{
			"action": "block_dns",
			"kind":   "dns",
			"target": domain,
			"ttl":    ttl,
		}
		if err != nil {
			ar["status"] = "error"
			ar["error"] = FmtErr(err)
		} else {
			ar["status"] = "applied"
			ar["rule_id"] = AnyInt(res["id"])
			ar["expires_at"] = res["expires_at"]
		}
		if store != nil {
			store.SetAlertAutoResponse(alert.ID, ar)
		}
		return
	}

	// action == "block_ip"
	ips := findingIPs(alert.Evidence)
	var targetIP string
	for _, ip := range ips {
		if blockableRemoteIP(ip) {
			targetIP = ip
			break
		}
	}
	if targetIP == "" {
		return
	}
	if intel != nil && !rules.AutoResponse.OverrideIntel {
		if prov, known := intel.Lookup(targetIP); known {
			if store != nil {
				store.SetAlertAutoResponse(alert.ID, map[string]any{
					"action": action,
					"target": targetIP,
					"status": "skipped",
					"reason": "wGrid known-good provider (" + prov + ")",
				})
			}
			return
		}
	}
	if mon == nil {
		return
	}
	res, err := mon.BlockIPWithMeta(targetIP, ttl, alert.Title, alertRef)
	ar := map[string]any{
		"action": "block_ip",
		"kind":   "ip",
		"target": targetIP,
		"ttl":    ttl,
	}
	if err != nil {
		ar["status"] = "error"
		ar["error"] = FmtErr(err)
	} else {
		ar["status"] = "applied"
		ar["rule_id"] = AnyInt(res["id"])
		ar["expires_at"] = res["expires_at"]
	}
	if store != nil {
		store.SetAlertAutoResponse(alert.ID, ar)
	}
}
