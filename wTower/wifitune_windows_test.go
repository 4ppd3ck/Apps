//go:build windows

package wtower

import (
	"path/filepath"
	"testing"
)

func TestParseWinNetshWifi(t *testing.T) {
	sample := `
    Name                   : Wi-Fi
    State                  : connected
    Band                   : 5 GHz
    Channel                : 36
    Radio type             : 802.11ac
    Signal                 : 82%
    Rssi                   : -59
`
	got := parseWinNetshWifi(sample)
	if !got.Connected || got.Band != "5GHz" || got.Channel != 36 || got.Width != 80 || got.Signal != -59 {
		t.Fatalf("parseWinNetshWifi = %+v", got)
	}

	win10Sample := `
    State                  : connected
    Radio type             : 802.11ax
    Channel                : 149
    Signal                 : 84%
`
	got10 := parseWinNetshWifi(win10Sample)
	if got10.Band != "5GHz" || got10.Channel != 149 || got10.Width != 80 || got10.Signal != -58 {
		t.Fatalf("win10 parseWinNetshWifi = %+v", got10)
	}
}

func TestParseWinPing(t *testing.T) {
	sample := `
Ping statistics for 192.168.1.1:
    Packets: Sent = 20, Received = 20, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 2ms, Maximum = 10ms, Average = 5ms
`
	avg, jit, loss := parseWinPing(sample)
	if avg != 5 || jit != 4.0 || loss != 0 {
		t.Fatalf("parseWinPing = (%v, %v, %v), want (5, 4.0, 0)", avg, jit, loss)
	}
}

func TestAppendWifiResultRowRoundTrip(t *testing.T) {
	csvPath := filepath.Join(t.TempDir(), "wifi-results.csv")
	want := WifiTuneRow{
		Time: "2026-12-18 20:15:00", OS: "windows", Arch: "amd64",
		Band: "5GHz", Channel: 36, Width: 80, Signal: -59, Noise: -92,
		RouterMs: 1.5, InternetMs: 18.2, JitterMs: 1.0, LossPct: 0,
		DownMbps: 145.3, UpMbps: 38.4, RPM: 420, Score: 225.7,
	}
	if err := appendWifiResultRow(csvPath, want); err != nil {
		t.Fatal(err)
	}
	rows, best, err := readWifiResults(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || best == nil || rows[0].OS != "windows" || rows[0].Score != 225.7 {
		t.Fatalf("roundtrip rows=%+v best=%+v", rows, best)
	}
}
