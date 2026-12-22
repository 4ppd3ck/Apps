package main

/* Disk Footprint: per-application install sizes for the Uninstall tab's
 * treemap strip. The footprint measures what an uninstall would free from
 * the app's own install location (uninstallBundlePath — the whole
 * Apps/<name> folder for AppDeck apps), not its scattered leftovers:
 * those are per-app hunts that cost far more and belong to the detail card.
 *
 * Sizing walks every bundle, so the result is cached (footprintTTL) and
 * invalidated with the app list — an uninstall changes both.
 */

import (
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

// footprintTTL bounds the size cache. Sizes change slowly (an app updates
// rarely), so this is much longer than appsListTTL; the Uninstall tab
// re-renders often but re-walks at most this often.
const footprintTTL = 10 * time.Minute

// FootprintApp is one application's install size, as the treemap renders it.
type FootprintApp struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Scope string `json:"scope,omitempty"`
	Bytes int64  `json:"bytes"`
}

type footprintResult struct {
	Apps       []FootprintApp `json:"apps"`
	TotalBytes int64          `json:"totalBytes"`
	At         string         `json:"at"`
}

// appInstallSize sizes one app's install location; 0 when the path does not
// exist (Windows registry entries have no folder to walk).
func appInstallSize(app AppInfo) int64 {
	p := uninstallBundlePath(app)
	fi, err := os.Lstat(p)
	if err != nil {
		return 0
	}
	return dirSize(p, fi)
}

// appScope mirrors the UI's scope split: AppDeck kind or scope flag, else
// the system inventory.
func appScope(a AppInfo) string {
	if a.Scope == "appdeck" || a.Kind == "appdeck" {
		return "appdeck"
	}
	return "system"
}

// buildFootprint sizes every app in the given inventory, biggest first.
// The walks run 8 at a time — the same concurrency listAppsMac uses.
func buildFootprint(apps []AppInfo) footprintResult {
	out := make([]FootprintApp, len(apps))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, a := range apps {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, a AppInfo) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = FootprintApp{
				Path:  a.Path,
				Name:  a.Name,
				Scope: appScope(a),
				Bytes: appInstallSize(a),
			}
		}(i, a)
	}
	wg.Wait()
	var total int64
	for _, f := range out {
		total += f.Bytes
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	return footprintResult{
		Apps:       out,
		TotalBytes: total,
		At:         time.Now().UTC().Format(time.RFC3339),
	}
}

// footprint (like appsList) is the shared cached read for /api/app/footprint.
// It re-uses the app list's cached enumeration and pays only the walks.
func (s *server) footprint() footprintResult {
	s.footprintMu.Lock()
	defer s.footprintMu.Unlock()
	if s.footprintCache != nil && time.Since(s.footprintAt) < footprintTTL {
		return *s.footprintCache
	}
	res := buildFootprint(s.appsList().Apps)
	s.footprintCache = &res
	s.footprintAt = time.Now()
	return res
}

func (s *server) handleAppFootprint(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.footprint())
}
