//go:build windows

package wtower

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func init() {
	wifiTunePlatformRunner = runWifiTuneWindows
}

type winWifiInfo struct {
	Connected bool
	Band      string
	Channel   int
	Width     int
	Signal    int
	Noise     int
}

var (
	winPingStatsRe = regexp.MustCompile(`Minimum\s*=\s*(\d+)\s*ms,\s*Maximum\s*=\s*(\d+)\s*ms,\s*Average\s*=\s*(\d+)\s*ms`)
	winPingLossRe  = regexp.MustCompile(`\((\d+)%\s*loss\)`)
)

func parseWinNetshWifi(out string) winWifiInfo {
	info := winWifiInfo{Noise: -92}
	var radioType, bandRaw string
	var pct int
	hasPct := false
	hasRSSI := false

	for _, line := range strings.Split(out, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(strings.TrimSuffix(line[idx+1:], "\r"))
		switch strings.ToLower(key) {
		case "state":
			info.Connected = strings.EqualFold(val, "connected")
		case "radio type":
			radioType = val
		case "band":
			bandRaw = val
		case "channel":
			if ch, err := strconv.Atoi(val); err == nil {
				info.Channel = ch
			}
		case "signal":
			if v, err := strconv.Atoi(strings.TrimSuffix(val, "%")); err == nil {
				pct = v
				hasPct = true
			}
		case "rssi":
			if v, err := strconv.Atoi(val); err == nil {
				info.Signal = v
				hasRSSI = true
			}
		}
	}

	if !hasRSSI {
		if hasPct {
			info.Signal = (pct / 2) - 100
		} else {
			info.Signal = -65
		}
	}

	bandLower := strings.ToLower(bandRaw)
	switch {
	case strings.Contains(bandLower, "6"):
		info.Band = "6GHz"
	case strings.Contains(bandLower, "5"):
		info.Band = "5GHz"
	case strings.Contains(bandLower, "2.4"), strings.Contains(bandLower, "2"):
		info.Band = "2GHz"
	case info.Channel > 200:
		info.Band = "6GHz"
	case info.Channel > 14:
		info.Band = "5GHz"
	case info.Channel > 0:
		info.Band = "2GHz"
	case strings.Contains(radioType, "802.11ac"), strings.Contains(radioType, "802.11a"):
		info.Band = "5GHz"
	default:
		info.Band = "2GHz"
	}

	switch info.Band {
	case "6GHz":
		info.Width = 160
	case "5GHz":
		if strings.Contains(radioType, "802.11ac") || strings.Contains(radioType, "802.11ax") || strings.Contains(radioType, "802.11be") {
			info.Width = 80
		} else {
			info.Width = 20
		}
	default:
		info.Width = 20
	}
	return info
}

func parseWinPing(out string) (avgMs, jitterMs, lossPct float64) {
	avgMs = 9999
	lossPct = 100
	if m := winPingLossRe.FindStringSubmatch(out); len(m) == 2 {
		if l, err := strconv.ParseFloat(m[1], 64); err == nil {
			lossPct = l
		}
	}
	if m := winPingStatsRe.FindStringSubmatch(out); len(m) == 4 {
		mn, _ := strconv.ParseFloat(m[1], 64)
		mx, _ := strconv.ParseFloat(m[2], 64)
		av, _ := strconv.ParseFloat(m[3], 64)
		avgMs = av
		jitterMs = math.Round(((mx-mn)/2.0)*10) / 10
	}
	return avgMs, jitterMs, lossPct
}

func runWinPing(ctx context.Context, host string, count int) (avgMs, jitterMs, lossPct float64) {
	pctx, cancel := context.WithTimeout(ctx, time.Duration(count+10)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(pctx, "ping.exe", "-n", strconv.Itoa(count), host)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, _ := cmd.Output()
	return parseWinPing(string(out))
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func runWinSpeedTest(ctx context.Context) (downMbps, upMbps float64, rpm int, err error) {
	client := &http.Client{Timeout: 25 * time.Second}

	type pingRes struct {
		avg float64
	}
	pingCh := make(chan pingRes, 1)
	go func() {
		av, _, _ := runWinPing(ctx, "1.1.1.1", 8)
		pingCh <- pingRes{avg: av}
	}()

	reqDown, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=20000000", nil)
	if err != nil {
		return 0, 0, 0, err
	}
	t0 := time.Now()
	respDown, err := client.Do(reqDown)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("download test failed: %w", err)
	}
	downBytes, derr := io.Copy(io.Discard, respDown.Body)
	respDown.Body.Close()
	dlElapsed := time.Since(t0).Seconds()
	if derr != nil || downBytes <= 0 || dlElapsed <= 0 {
		return 0, 0, 0, fmt.Errorf("download test failed")
	}
	downMbps = math.Round((float64(downBytes)*8/dlElapsed/1e6)*10) / 10

	const uploadBytes = 4 * 1024 * 1024
	reqUp, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://speed.cloudflare.com/__up", io.LimitReader(zeroReader{}, uploadBytes))
	if err == nil {
		reqUp.ContentLength = uploadBytes
		t1 := time.Now()
		respUp, uerr := client.Do(reqUp)
		if uerr == nil {
			_, _ = io.Copy(io.Discard, respUp.Body)
			respUp.Body.Close()
			if ulElapsed := time.Since(t1).Seconds(); ulElapsed > 0 {
				upMbps = math.Round((float64(uploadBytes)*8/ulElapsed/1e6)*10) / 10
			}
		}
	}

	pr := <-pingCh
	loadedMs := pr.avg
	if loadedMs <= 0 || loadedMs >= 9999 {
		loadedMs = 100
	}
	rpm = int(math.Round(60000.0 / math.Max(loadedMs, 1.0)))
	return downMbps, upMbps, rpm, nil
}

const wifiTuneCSVHeader = "time,os,arch,band,channel,width,signal,noise,router_ms,internet_ms,jitter_ms,loss_pct,down_mbps,up_mbps,rpm,score"

func appendWifiResultRow(csvPath string, r WifiTuneRow) error {
	if err := os.MkdirAll(filepath.Dir(csvPath), 0o755); err != nil {
		return err
	}
	needHeader := false
	if st, err := os.Stat(csvPath); os.IsNotExist(err) || (err == nil && st.Size() == 0) {
		needHeader = true
	}
	f, err := os.OpenFile(csvPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if needHeader {
		if err := w.Write(strings.Split(wifiTuneCSVHeader, ",")); err != nil {
			return err
		}
	}
	rec := []string{
		r.Time, r.OS, r.Arch, r.Band,
		strconv.Itoa(r.Channel), strconv.Itoa(r.Width), strconv.Itoa(r.Signal), strconv.Itoa(r.Noise),
		fmt.Sprintf("%.1f", r.RouterMs), fmt.Sprintf("%.1f", r.InternetMs),
		fmt.Sprintf("%.1f", r.JitterMs), fmt.Sprintf("%.1f", r.LossPct),
		fmt.Sprintf("%.1f", r.DownMbps), fmt.Sprintf("%.1f", r.UpMbps),
		strconv.Itoa(r.RPM), fmt.Sprintf("%.1f", r.Score),
	}
	if err := w.Write(rec); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

func runWifiTuneWindows(ctx context.Context, _ *Ctx, csvPath string) ([]string, error) {
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	cmd := exec.CommandContext(wctx, "netsh.exe", "wlan", "show", "interfaces")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	cancel()
	if err != nil {
		return nil, fmt.Errorf("netsh wlan failed: %w", err)
	}
	wifi := parseWinNetshWifi(string(out))
	gw := windowsDefaultGatewayIP()
	if !wifi.Connected || wifi.Channel == 0 || gw == "" {
		return nil, fmt.Errorf("Not connected to Wi-Fi or gateway unavailable")
	}

	routerMs, _, _ := runWinPing(ctx, gw, 20)
	internetMs, internetJitter, internetLoss := runWinPing(ctx, "8.8.8.8", 20)
	downMbps, upMbps, rpm, err := runWinSpeedTest(ctx)
	if err != nil {
		return nil, err
	}

	score := math.Round(((downMbps+upMbps+float64(rpm)/10.0)*(100.0-internetLoss)/100.0)*10) / 10
	row := WifiTuneRow{
		Time:       time.Now().Format("2006-01-02 15:04:05"),
		OS:         "windows",
		Arch:       runtime.GOARCH,
		Band:       wifi.Band,
		Channel:    wifi.Channel,
		Width:      wifi.Width,
		Signal:     wifi.Signal,
		Noise:      wifi.Noise,
		RouterMs:   math.Round(routerMs*10) / 10,
		InternetMs: math.Round(internetMs*10) / 10,
		JitterMs:   internetJitter,
		LossPct:    internetLoss,
		DownMbps:   downMbps,
		UpMbps:     upMbps,
		RPM:        rpm,
		Score:      score,
	}
	if err := appendWifiResultRow(csvPath, row); err != nil {
		return nil, err
	}
	rows, _, _ := readWifiResults(csvPath)
	return wifiRecommendations(rows), nil
}
