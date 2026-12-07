// Behavioral & network anomaly detection rules over live connections,
// scoped byte rates (app_rates_by_scope.external), and DNS queries.
package wtower

import (
	"math"
	"strings"
	"sync"
)

type NetworkAnomaly struct {
	Kind     string  `json:"kind"`     // port_scan | lateral_movement | exfil_spike | dns_tunneling
	Severity string  `json:"severity"` // high | medium
	App      string  `json:"app"`
	Target   string  `json:"target,omitempty"`
	Detail   string  `json:"detail"`
	Metric   float64 `json:"metric,omitempty"`
}

// DetectPortScanAndLateral flags a process probing >= 12 distinct ports on one
// remote IP (port_scan) or >= 8 distinct LAN IPs (lateral_movement).
func DetectPortScanAndLateral(conns []map[string]any) []NetworkAnomaly {
	type appTarget struct{ app, ip string }
	portsByAppIP := map[appTarget]map[int]bool{}
	lanIPsByApp := map[string]map[string]bool{}

	for _, c := range conns {
		app := strings.TrimSpace(StrOf(c["app"]))
		ip := strings.TrimSpace(StrOf(c["remote_ip"]))
		scope := strings.TrimSpace(StrOf(c["scope"]))
		if app == "" || ip == "" {
			continue
		}
		port, _ := ToInt(c["remote_port"])
		if port > 0 {
			k := appTarget{app, ip}
			if portsByAppIP[k] == nil {
				portsByAppIP[k] = map[int]bool{}
			}
			portsByAppIP[k][port] = true
		}
		if scope == "lan" {
			if lanIPsByApp[app] == nil {
				lanIPsByApp[app] = map[string]bool{}
			}
			lanIPsByApp[app][ip] = true
		}
	}

	var out []NetworkAnomaly
	for k, ports := range portsByAppIP {
		if len(ports) >= 12 {
			out = append(out, NetworkAnomaly{
				Kind:     "port_scan",
				Severity: "high",
				App:      k.app,
				Target:   k.ip,
				Metric:   float64(len(ports)),
				Detail:   "Probing many ports on " + k.ip,
			})
		}
	}
	for app, ips := range lanIPsByApp {
		if len(ips) >= 8 {
			out = append(out, NetworkAnomaly{
				Kind:     "lateral_movement",
				Severity: "high",
				App:      app,
				Metric:   float64(len(ips)),
				Detail:   "Connecting to many distinct LAN hosts",
			})
		}
	}
	return out
}

type rateBaseline struct {
	mu   sync.Mutex
	ewma map[string]float64
}

var extOutBaseline = &rateBaseline{ewma: map[string]float64{}}

// DetectExfilSpikes checks per-app external outbound byte rates against a
// rolling EWMA baseline (or an absolute 2 MB/s threshold).
func DetectExfilSpikes(ratesByScope map[string]map[string]any, bl *rateBaseline) []NetworkAnomaly {
	if bl == nil {
		bl = extOutBaseline
	}
	ext, _ := ratesByScope["external"]
	if len(ext) == 0 {
		return nil
	}
	bl.mu.Lock()
	defer bl.mu.Unlock()
	var out []NetworkAnomaly
	for app, raw := range ext {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		outBps, _ := ToFloat(m["out_bps"])
		if outBps <= 0 {
			continue
		}
		prev := bl.ewma[app]
		if (prev > 0 && outBps >= 5*prev && outBps >= 512*1024) || outBps >= 2*1024*1024 {
			out = append(out, NetworkAnomaly{
				Kind:     "exfil_spike",
				Severity: "high",
				App:      app,
				Metric:   outBps,
				Detail:   "Sustained external outbound byte-rate spike",
			})
		}
		if prev == 0 {
			bl.ewma[app] = outBps
		} else {
			bl.ewma[app] = 0.8*prev + 0.2*outBps
		}
	}
	return out
}

// ShannonEntropy computes the bit-entropy per character of a string.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range strings.ToLower(s) {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// DetectDNSTunneling inspects queried domain names for high-entropy long
// labels (DGA / DNS tunneling).
func DetectDNSTunneling(domains []string) []NetworkAnomaly {
	seen := map[string]bool{}
	var out []NetworkAnomaly
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || seen[d] {
			continue
		}
		labels := strings.Split(d, ".")
		for _, lbl := range labels {
			if len(lbl) >= 18 {
				ent := ShannonEntropy(lbl)
				if ent >= 3.7 {
					seen[d] = true
					out = append(out, NetworkAnomaly{
						Kind:     "dns_tunneling",
						Severity: "medium",
						Target:   d,
						Metric:   ent,
						Detail:   "High-entropy DNS label (possible DGA or DNS tunneling)",
					})
					break
				}
			}
		}
	}
	return out
}

func buildAnomaliesResponse(ctx *Ctx) map[string]any {
	var out []NetworkAnomaly
	if ctx != nil && ctx.Net != nil {
		snap := ctx.Net.Snapshot()
		if conns, ok := snap["connections"].([]map[string]any); ok {
			out = append(out, DetectPortScanAndLateral(conns)...)
		}
		if byScope, ok := snap["app_rates_by_scope"].(map[string]map[string]any); ok {
			out = append(out, DetectExfilSpikes(byScope, extOutBaseline)...)
		}
	}
	if ctx != nil && ctx.DNSShield != nil {
		entries := ctx.DNSShield.RecentQueries(200)
		domains := make([]string, 0, len(entries))
		for _, e := range entries {
			domains = append(domains, e.Name)
		}
		out = append(out, DetectDNSTunneling(domains)...)
	}
	if out == nil {
		out = []NetworkAnomaly{}
	}
	return map[string]any{"anomalies": out}
}
