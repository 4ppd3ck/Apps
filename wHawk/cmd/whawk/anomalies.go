package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// BinaryIdentity holds cryptographic & code-signature verification for an executable.
type BinaryIdentity struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Signed    bool   `json:"signed"`
	Authority string `json:"authority,omitempty"`
}

var binIDCache = struct {
	mu    sync.Mutex
	items map[string]struct {
		mtime int64
		id    BinaryIdentity
	}
}{items: map[string]struct {
	mtime int64
	id    BinaryIdentity
}{}}

// VerifyBinaryIdentity computes the SHA-256 hash and (on macOS) code-signature
// status of exePath, cached by path + mtime.
func VerifyBinaryIdentity(exePath string) (BinaryIdentity, error) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return BinaryIdentity{}, fmt.Errorf("empty path")
	}
	st, err := os.Stat(exePath)
	if err != nil {
		return BinaryIdentity{}, err
	}
	mtime := st.ModTime().UnixNano()
	binIDCache.mu.Lock()
	if hit, ok := binIDCache.items[exePath]; ok && hit.mtime == mtime {
		binIDCache.mu.Unlock()
		return hit.id, nil
	}
	binIDCache.mu.Unlock()

	f, err := os.Open(exePath)
	if err != nil {
		return BinaryIdentity{}, err
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, io.LimitReader(f, 64<<20))
	f.Close()
	if copyErr != nil {
		return BinaryIdentity{}, copyErr
	}
	id := BinaryIdentity{
		Path:   exePath,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out, err := exec.CommandContext(ctx, "codesign", "-dv", "--verbose=2", exePath).CombinedOutput()
		cancel()
		if err == nil {
			id.Signed = true
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "Authority=") {
					id.Authority = strings.TrimPrefix(line, "Authority=")
					break
				}
			}
		}
	}

	binIDCache.mu.Lock()
	binIDCache.items[exePath] = struct {
		mtime int64
		id    BinaryIdentity
	}{mtime: mtime, id: id}
	binIDCache.mu.Unlock()
	return id, nil
}

// lanNewDeviceFindings converts wTower's `lan_new_device` events into alerts.
func lanNewDeviceFindings(events []MonitorEvent) []Finding {
	var out []Finding
	for _, ev := range events {
		if ev.Kind != "lan_new_device" {
			continue
		}
		ip := strings.TrimSpace(FmtAny(ev.Remote))
		detail := strings.TrimSpace(FmtAny(ev.Detail))
		if detail == "" {
			detail = "Unknown device joined the local network: " + ip
		}
		out = append(out, Finding{
			Check:    "lan_new_device",
			Severity: SevMedium,
			Title:    "New LAN device detected (" + ip + ")",
			Detail:   detail,
			Evidence: map[string]any{
				"remote": ip,
				"host":   FmtAny(ev.App),
			},
			Fingerprint: FingerprintOf("lan_new_device", ip+"|"+detail),
		})
	}
	return out
}

// portScanAndLateralFindings detects port scans and lateral LAN movement
// over wTower's live connection table.
func portScanAndLateralFindings(conns []MonitorConn, rules *Rules) []Finding {
	type appIP struct{ app, ip string }
	ports := map[appIP]map[int]bool{}
	lanIPs := map[string]map[string]bool{}

	for _, c := range conns {
		if c.App == "" || c.RemoteIP == "" {
			continue
		}
		if rules != nil && StrHasAny(c.App, rules.ProcessAllow) {
			continue
		}
		p := c.RemotePortInt()
		if p > 0 {
			k := appIP{c.App, c.RemoteIP}
			if ports[k] == nil {
				ports[k] = map[int]bool{}
			}
			ports[k][p] = true
		}
		if c.Scope == "lan" {
			if lanIPs[c.App] == nil {
				lanIPs[c.App] = map[string]bool{}
			}
			lanIPs[c.App][c.RemoteIP] = true
		}
	}

	var out []Finding
	for k, ps := range ports {
		if len(ps) >= 12 {
			out = append(out, Finding{
				Check:    "port_scan",
				Severity: SevHigh,
				Title:    fmt.Sprintf("Port scan behavior by %s (%d ports on %s)", k.app, len(ps), k.ip),
				Detail:   fmt.Sprintf("%s has %d distinct destination ports open against %s.", k.app, len(ps), k.ip),
				Evidence: map[string]any{"app": k.app, "remote": k.ip, "port_count": len(ps)},
				Fingerprint: FingerprintOf("port_scan", k.app+"|"+k.ip),
			})
		}
	}
	for app, ips := range lanIPs {
		if len(ips) >= 8 {
			out = append(out, Finding{
				Check:    "lateral_movement",
				Severity: SevHigh,
				Title:    fmt.Sprintf("Lateral LAN probing by %s (%d hosts)", app, len(ips)),
				Detail:   fmt.Sprintf("%s is connecting to %d distinct LAN IP addresses.", app, len(ips)),
				Evidence: map[string]any{"app": app, "lan_hosts": len(ips)},
				Fingerprint: FingerprintOf("lateral_movement", app),
			})
		}
	}
	return out
}

// monitorAnomalyFindings surfaces wTower's /api/anomalies (e.g. DNS tunneling,
// exfil_spike) as wHawk findings.
func monitorAnomalyFindings(anoms []MonitorAnomaly) []Finding {
	var out []Finding
	for _, a := range anoms {
		if a.Kind == "" {
			continue
		}
		sev := SevMedium
		if a.Severity == "high" {
			sev = SevHigh
		}
		title := a.Detail
		if a.App != "" {
			title = fmt.Sprintf("%s (%s)", a.Detail, a.App)
		} else if a.Target != "" {
			title = fmt.Sprintf("%s (%s)", a.Detail, a.Target)
		}
		out = append(out, Finding{
			Check:    a.Kind,
			Severity: sev,
			Title:    title,
			Detail:   a.Detail,
			Evidence: map[string]any{
				"app":    a.App,
				"target": a.Target,
				"domain": a.Target,
				"metric": a.Metric,
			},
			Fingerprint: FingerprintOf(a.Kind, a.App+"|"+a.Target),
		})
	}
	return out
}

// fileUploadCorrelationFindings correlates sensitive file/credential/keychain
// reads (wTower file events + wHawk Live Access) with external outbound upload
// spikes (wTower app_rates_by_scope.external) from the same process.
func fileUploadCorrelationFindings(events []MonitorEvent, sens SensitiveSnapshot,
	extOutBps map[string]float64, rules *Rules, now float64) []Finding {

	const uploadThresholdBps = 512 * 1024 // 512 KB/s sustained external outbound
	if len(extOutBps) == 0 {
		return nil
	}

	sensApps := map[string]SensitiveAccess{} // lower(app) -> the row that matched
	for _, a := range sens.Access {
		if a.Kind == KindSensitiveFile || a.Kind == KindPasswordManager || a.Kind == KindWatched {
			if k := strings.ToLower(strings.TrimSpace(a.App)); k != "" {
				sensApps[k] = a
			}
		}
	}
	for _, ev := range events {
		if ev.Category != "file" || now-ev.Ts > 900 {
			continue
		}
		app := strings.ToLower(strings.TrimSpace(FmtAny(ev.App)))
		path := strings.ToLower(FmtAny(ev.Path))
		if app == "" || path == "" {
			continue
		}
		if rules != nil && StrHasAny(path, rules.SensitivePaths) {
			sensApps[app] = SensitiveAccess{
				App: FmtAny(ev.App), Kind: KindSensitiveFile, Target: FmtAny(ev.Path)}
		}
	}

	var out []Finding
	for app, bps := range extOutBps {
		if bps < uploadThresholdBps {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(app))
		row, matched := sensApps[low]
		if !matched {
			continue
		}
		// the same holders sensitiveFindings never alerts for (quiet apps,
		// the manager family, an app on its own data) are no upload story either
		if rules != nil && (isQuietApp(app, rules) || StrHasAny(app, rules.ProcessAllow) ||
			exemptHolder(row, rules)) {
			continue
		}
		out = append(out, Finding{
			Check:    "exfil_upload_spike",
			Severity: SevCritical,
			Title:    fmt.Sprintf("Sensitive file read + external upload spike (%s)", app),
			Detail: fmt.Sprintf("%s accessed sensitive data (%s) and is uploading externally at %.0f KB/s.",
				app, row.Target, bps/1024),
			Evidence: map[string]any{
				"app":         app,
				"path":        row.Target,
				"ext_out_bps": bps,
			},
			Fingerprint: FingerprintOf("exfil_upload_spike", low),
		})
	}
	return out
}

// KillChainCorrelate joins multi-stage signals for the same process within a
// scan window (persistence/new binary + sensitive access + external network/exfil)
// into a single high-confidence incident.
func KillChainCorrelate(findings []Finding, events []MonitorEvent, now float64) []Finding {
	type stages struct {
		persist bool
		sens    bool
		net     bool
		titles  []string
		app     string
	}
	byApp := map[string]*stages{}
	ensure := func(app string) *stages {
		k := strings.ToLower(strings.TrimSpace(app))
		if k == "" {
			return nil
		}
		if byApp[k] == nil {
			byApp[k] = &stages{app: app}
		}
		return byApp[k]
	}

	for _, f := range findings {
		app := autoResponseApp(f.Evidence)
		st := ensure(app)
		if st == nil {
			continue
		}
		switch f.Check {
		case "persistence", "launch_agent", "temp_exec":
			st.persist = true
			st.titles = append(st.titles, f.Check)
		case "sensitive", "file_exfil", "watched_path", // the checks the file/credential findings carry
			"sensitive_file", "password_manager", "exfil_file", "exfil_upload_spike":
			st.sens = true
			st.titles = append(st.titles, f.Check)
		case "new_endpoint", "beacon", "conn_badport", "port_scan":
			st.net = true
			st.titles = append(st.titles, f.Check)
		}
	}
	for _, ev := range events {
		if now-ev.Ts > 900 {
			continue
		}
		st := ensure(FmtAny(ev.App))
		if st == nil {
			continue
		}
		if ev.Category == "file" {
			st.sens = true
		} else if ev.Category == "network" {
			st.net = true
		}
	}

	var out []Finding
	for k, st := range byApp {
		count := 0
		if st.persist {
			count++
		}
		if st.sens {
			count++
		}
		if st.net {
			count++
		}
		if count >= 2 && st.sens && st.net && st.persist {
			out = append(out, Finding{
				Check:    "kill_chain",
				Severity: SevCritical,
				Title:    fmt.Sprintf("Multi-stage kill-chain incident (%s)", st.app),
				Detail: fmt.Sprintf("Correlated persistence + sensitive data access + external network activity for %s (%s).",
					st.app, strings.Join(st.titles, ", ")),
				Evidence: map[string]any{
					"app":    st.app,
					"stages": st.titles,
				},
				Fingerprint: FingerprintOf("kill_chain", k),
			})
		}
	}
	return out
}
