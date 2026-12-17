package collectors

import "testing"

func TestThermalStatus(t *testing.T) {
	cases := []struct {
		name    string
		thermal map[string]any
		want    string
	}{
		{"nil block", nil, ""},
		{"empty block", map[string]any{}, "nominal"},
		{"battery hot", map[string]any{"battery_temp_c": 46.2}, "hot"},
		{"battery warm", map[string]any{"battery_temp_c": 41.0}, "warm"},
		{"battery nominal", map[string]any{"battery_temp_c": 33.0}, "nominal"},
		{"cpu hot", map[string]any{"cpu_temp_c": 88.0}, "hot"},
		{"cpu warm", map[string]any{"cpu_temp_c": 80.0}, "warm"},
		{"throttle means hot", map[string]any{"throttle_percent": 80}, "hot"},
		{"full throttle is fine", map[string]any{"throttle_percent": 100}, "nominal"},
		{"macos warning means hot", map[string]any{"thermal_warning": true}, "hot"},
		{"string temperatures parse", map[string]any{"battery_temp_c": "47.5"}, "hot"},
	}
	for _, tc := range cases {
		if got := thermalStatus(tc.thermal); got != tc.want {
			t.Errorf("%s: thermalStatus = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFinalizeThermalStampsStatus(t *testing.T) {
	thermal := finalizeThermal(map[string]any{
		"battery_temp_c": 48.0, "throttle_percent": 75,
	})
	if thermal["status"] != "hot" {
		t.Errorf("status = %v, want hot", thermal["status"])
	}
	if got := thermalDetail(thermal); got != "battery 48.0°C, CPU throttled to 75%" {
		t.Errorf("detail = %q", got)
	}
	if finalizeThermal(nil) != nil {
		t.Error("finalizeThermal(nil) should stay nil")
	}
}

func TestThermalDetailPending(t *testing.T) {
	thermal := finalizeThermal(map[string]any{
		"cpu_temp_c": 91.4, "zone": "acpitz 1", "thermal_warning": true})
	if got := thermalDetail(thermal); got != "acpitz 1 91.4°C, macOS thermal warning active" {
		t.Errorf("detail = %q", got)
	}
}
