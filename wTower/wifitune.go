package wtower

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// WifiTuneRow represents one benchmark row from wifi-results.csv.
type WifiTuneRow struct {
	Time       string  `json:"time"`
	OS         string  `json:"os"`
	Arch       string  `json:"arch"`
	Band       string  `json:"band"`
	Channel    int     `json:"channel"`
	Width      int     `json:"width"`
	Signal     int     `json:"signal"`
	Noise      int     `json:"noise"`
	RouterMs   float64 `json:"router_ms"`
	InternetMs float64 `json:"internet_ms"`
	JitterMs   float64 `json:"jitter_ms"`
	LossPct    float64 `json:"loss_pct"`
	DownMbps   float64 `json:"down_mbps"`
	UpMbps     float64 `json:"up_mbps"`
	RPM        int     `json:"rpm"`
	Score      float64 `json:"score"`
}

func wifiCSVPath(ctx *Ctx) string {
	if ctx != nil && ctx.Cfg != nil {
		return filepath.Join(ctx.Cfg.DataDir(), "wifi-results.csv")
	}
	return filepath.Join("data", "wifi-results.csv")
}

func wifiScriptPath(ctx *Ctx) string {
	if ctx != nil && ctx.Cfg != nil && ctx.Cfg.Path != "" {
		p := filepath.Join(filepath.Dir(ctx.Cfg.Path), "scripts", "wifi-tune.sh")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join("scripts", "wifi-tune.sh")
}

// readWifiResults reads wifi-results.csv (newest first) and finds the best-scoring row.
func readWifiResults(csvPath string) ([]WifiTuneRow, *WifiTuneRow, error) {
	f, err := os.Open(csvPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []WifiTuneRow{}, nil, nil
		}
		return nil, nil, err
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, nil, err
	}
	if len(records) <= 1 {
		return []WifiTuneRow{}, nil, nil
	}
	rows := make([]WifiTuneRow, 0, len(records)-1)
	var best *WifiTuneRow
	for _, rec := range records[1:] {
		if len(rec) < 16 {
			continue
		}
		r := WifiTuneRow{
			Time:       rec[0],
			OS:         rec[1],
			Arch:       rec[2],
			Band:       rec[3],
			Channel:    atoiDef(rec[4], 0),
			Width:      atoiDef(rec[5], 0),
			Signal:     atoiDef(rec[6], 0),
			Noise:      atoiDef(rec[7], 0),
			RouterMs:   atofDef(rec[8], 0),
			InternetMs: atofDef(rec[9], 0),
			JitterMs:   atofDef(rec[10], 0),
			LossPct:    atofDef(rec[11], 0),
			DownMbps:   atofDef(rec[12], 0),
			UpMbps:     atofDef(rec[13], 0),
			RPM:        atoiDef(rec[14], 0),
			Score:      atofDef(rec[15], 0),
		}
		rows = append(rows, r)
		if best == nil || r.Score > best.Score {
			cp := r
			best = &cp
		}
	}
	// reverse so newest appears first in the UI table
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	return rows, best, nil
}

func atoiDef(s string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return v
}

func atofDef(s string, def float64) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return def
	}
	return v
}

// wifiRecommendations derives actionable tuning advice from the latest run and history.
func wifiRecommendations(rows []WifiTuneRow) []string {
	if len(rows) == 0 {
		return []string{"Run a Wi-Fi test to benchmark your current channel, latency, jitter, and throughput."}
	}
	cur := rows[0] // newest first
	var recs []string
	if cur.Band == "2GHz" {
		recs = append(recs, "Switch to your router's 5 GHz or 6 GHz network if available.")
		if cur.Width != 20 {
			recs = append(recs, "Set 2.4 GHz channel width to 20 MHz to reduce neighbor overlap.")
		}
	}
	if cur.Signal < -67 {
		recs = append(recs, fmt.Sprintf("Weak signal (%d dBm): move closer or reposition the router/AP.", cur.Signal))
	}
	if cur.RouterMs > 20 || cur.JitterMs > 10 || cur.LossPct > 0 {
		recs = append(recs, fmt.Sprintf("Slow, jittery, or lossy router link (%.1f ms, jitter %.1f ms, loss %.1f%%): check interference or distance.",
			cur.RouterMs, cur.JitterMs, cur.LossPct))
	}
	if cur.RPM > 0 && cur.RPM < 200 {
		recs = append(recs, fmt.Sprintf("Laggy under load (%d RPM): enable SQM/QoS on the router and pause background backups.", cur.RPM))
	}
	chans, width := []int{36, 40, 44, 48, 149, 153, 157, 161}, 80
	switch cur.Band {
	case "2GHz":
		chans, width = []int{1, 6, 11}, 20
	case "6GHz":
		chans, width = []int{5, 21, 37, 53, 69, 85}, 160
	}
	sumByCh := map[int]float64{}
	cntByCh := map[int]int{}
	for _, r := range rows {
		if r.Band == cur.Band && r.Width == width {
			sumByCh[r.Channel] += r.Score
			cntByCh[r.Channel]++
		}
	}
	nextCh := 0
	bestCh, bestAvg := 0, -1.0
	for _, c := range chans {
		if cntByCh[c] == 0 {
			nextCh = c
			break
		}
		avg := sumByCh[c] / float64(cntByCh[c])
		if avg > bestAvg {
			bestAvg = avg
			bestCh = c
		}
	}
	if nextCh != 0 {
		recs = append(recs, fmt.Sprintf("Next test: set the router to %s channel %d, %d MHz.", cur.Band, nextCh, width))
	} else if bestCh == cur.Channel && width == cur.Width {
		recs = append(recs, fmt.Sprintf("All tested %s channels complete: you are on the best one (ch %d, %d MHz).", cur.Band, bestCh, width))
	} else if bestCh != 0 {
		recs = append(recs, fmt.Sprintf("All tested %s channels complete: switch to channel %d, %d MHz.", cur.Band, bestCh, width))
	}
	return recs
}

func getWifiTune(ctx *Ctx) map[string]any {
	csvPath := wifiCSVPath(ctx)
	rows, best, err := readWifiResults(csvPath)
	ctx.wifiMu.Lock()
	running := ctx.wifiRunning
	lastErr := ctx.wifiLastErr
	cachedRecs := ctx.wifiRecs
	ctx.wifiMu.Unlock()

	if err != nil && lastErr == "" {
		lastErr = err.Error()
	}
	recs := wifiRecommendations(rows)
	if len(cachedRecs) > 0 && len(rows) > 0 {
		recs = cachedRecs
	}
	return map[string]any{
		"rows":            rows,
		"best":            best,
		"recommendations": recs,
		"running":         running,
		"last_error":      lastErr,
		"csv_path":        csvPath,
	}
}

// wifiTunePlatformRunner allows Windows to run the Wi-Fi benchmark natively
// without requiring bash or external scripts; nil keeps the bash runner.
var wifiTunePlatformRunner func(ctx context.Context, wctx *Ctx, csvPath string) ([]string, error)

func runWifiTuneBash(runCtx context.Context, script, csvPath string) ([]string, string) {
	cmd := exec.CommandContext(runCtx, "bash", script, "--once", "--json", "--csv", csvPath)
	out, err := cmd.Output()

	var recs []string
	var errMsg string
	if len(out) > 0 {
		var parsed struct {
			OK              bool     `json:"ok"`
			Error           string   `json:"error"`
			Recommendations []string `json:"recommendations"`
		}
		if jerr := json.Unmarshal(out, &parsed); jerr == nil {
			recs = parsed.Recommendations
			if !parsed.OK && parsed.Error != "" {
				errMsg = parsed.Error
			}
		}
	}
	if err != nil && errMsg == "" {
		errMsg = err.Error()
	}
	return recs, errMsg
}

func postWifiTuneRun(ctx *Ctx) (map[string]any, int) {
	ctx.wifiMu.Lock()
	if ctx.wifiRunning {
		ctx.wifiMu.Unlock()
		return map[string]any{"ok": false, "running": true, "error": "Wi-Fi test already running"}, 409
	}
	ctx.wifiRunning = true
	ctx.wifiLastErr = ""
	ctx.wifiMu.Unlock()

	script := wifiScriptPath(ctx)
	csvPath := wifiCSVPath(ctx)
	_ = os.MkdirAll(filepath.Dir(csvPath), 0o755)

	go func() {
		runCtx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()

		var recs []string
		var errMsg string
		if wifiTunePlatformRunner != nil {
			var err error
			recs, err = wifiTunePlatformRunner(runCtx, ctx, csvPath)
			if err != nil {
				errMsg = err.Error()
			}
		} else {
			recs, errMsg = runWifiTuneBash(runCtx, script, csvPath)
		}

		ctx.wifiMu.Lock()
		ctx.wifiRunning = false
		ctx.wifiLastErr = errMsg
		if len(recs) > 0 {
			ctx.wifiRecs = recs
		}
		ctx.wifiMu.Unlock()
	}()

	return map[string]any{"ok": true, "running": true}, 202
}

func deleteWifiResults(ctx *Ctx, rowTime string, all bool) error {
	csvPath := wifiCSVPath(ctx)
	if all {
		if err := os.Remove(csvPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		ctx.wifiMu.Lock()
		ctx.wifiRecs = nil
		ctx.wifiMu.Unlock()
		return nil
	}
	if strings.TrimSpace(rowTime) == "" {
		return fmt.Errorf("time or all=true required")
	}
	f, err := os.Open(csvPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	records, err := csv.NewReader(f).ReadAll()
	f.Close()
	if err != nil {
		return err
	}
	if len(records) <= 1 {
		return nil
	}
	kept := make([][]string, 0, len(records))
	kept = append(kept, records[0])
	for _, rec := range records[1:] {
		if len(rec) > 0 && rec[0] == rowTime {
			continue
		}
		kept = append(kept, rec)
	}
	tmp, err := os.CreateTemp(filepath.Dir(csvPath), "wifi-results-*.csv")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	w := csv.NewWriter(tmp)
	if err := w.WriteAll(kept); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, csvPath); err != nil {
		os.Remove(tmpName)
		return err
	}
	ctx.wifiMu.Lock()
	ctx.wifiRecs = nil
	ctx.wifiMu.Unlock()
	return nil
}
