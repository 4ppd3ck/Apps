package wtower

import (
	"encoding/json"
	"testing"
	"time"
)

// hourFloor truncates an epoch to its hour bucket (the energy_buckets key).
func hourFloor(ts float64) int64 { return int64(ts / 3600) }

// TestEnergyStoreRoundTrip: samples persist, buckets accumulate per (hour,
// app), rankings order heaviest-first, and the heatmap folds to weekday×hour
// cells carrying the top app.
func TestEnergyStoreRoundTrip(t *testing.T) {
	ctx, store := testCtx(t)
	_ = ctx
	now := time.Now()
	// two ticks in the same hour bucket, one app seen twice, one once
	base := float64(now.Unix())
	if err := store.AddEnergySample(base, 50, "discharging", 30.0, []EnergyDelta{
		{App: "Brave Browser", Power: 20, CPU: 12},
		{App: "WindowServer", Power: 10, CPU: 6},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddEnergySample(base+60, 49, "discharging", 15.0, []EnergyDelta{
		{App: "Brave Browser", Power: 15, CPU: 9},
	}); err != nil {
		t.Fatal(err)
	}

	timeline, err := store.EnergyTimeline(base - 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline) != 2 {
		t.Fatalf("want 2 timeline points, got %d", len(timeline))
	}
	if timeline[0].Percent == nil || *timeline[0].Percent != 50 {
		t.Fatalf("timeline[0] percent = %v, want 50", timeline[0].Percent)
	}
	if timeline[0].State != "discharging" || timeline[0].TotalPower != 30 {
		t.Fatalf("timeline[0] = %+v", timeline[0])
	}

	apps, err := store.AppEnergy(hourFloor(base - 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 {
		t.Fatalf("want 2 app rows, got %d", len(apps))
	}
	if apps[0].App != "Brave Browser" || apps[0].Power != 35 {
		t.Fatalf("heaviest app = %+v, want Brave Browser 35 (accumulated)", apps[0])
	}
	if apps[0].CPU != 21 {
		t.Fatalf("accumulated cpu = %v, want 21", apps[0].CPU)
	}

	buckets, err := store.EnergyByHour(hourFloor(base - 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(buckets) != 1 {
		t.Fatalf("want 1 heatmap cell, got %d", len(buckets))
	}
	cell := buckets[0]
	if cell.Power != 35+10 {
		t.Fatalf("cell power = %v, want 45", cell.Power)
	}
	if cell.TopApp != "Brave Browser" {
		t.Fatalf("top app = %q, want Brave Browser", cell.TopApp)
	}
	// the cell is labeled by the bucket's local midpoint (in half-hour
	// offset timezones an epoch hour spans two wall-clock hours)
	bucket := hourFloor(base)
	mid := time.Unix(bucket*3600+1800, 0).Local()
	if cell.Dow != int(mid.Weekday()) || cell.Hour != mid.Hour() {
		t.Fatalf("cell dow/hour = %d/%d, want %d/%d (bucket midpoint local)",
			cell.Dow, cell.Hour, int(mid.Weekday()), mid.Hour())
	}

	// Filtering by #2 app ("WindowServer", power 10) still returns that hour cell
	// with WindowServer's own power instead of dropping the cell because Brave was #1.
	filtered, err := store.EnergyByHourForApp(hourFloor(base-1), "window")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].Power != 10 || filtered[0].TopApp != "WindowServer" {
		t.Fatalf("EnergyByHourForApp(window) = %+v, want 1 cell power=10 topApp=WindowServer", filtered)
	}
}

// TestEnergyScopedPurge: the "older than N hours" purge drops old buckets
// but keeps current ones, and DeleteEnergyAll wipes everything.
func TestEnergyScopedPurge(t *testing.T) {
	_, store := testCtx(t)
	now := float64(time.Now().Unix())
	old := now - 3*3600
	if err := store.AddEnergySample(old, 80, "discharging", 0, []EnergyDelta{
		{App: "old-app", Power: 5}}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddEnergySample(now, 50, "discharging", 0, []EnergyDelta{
		{App: "new-app", Power: 7}}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteEnergyBucketsBefore(now - 2*3600); err != nil {
		t.Fatal(err)
	}
	apps, err := store.AppEnergy(hourFloor(now - 4*3600))
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].App != "new-app" {
		t.Fatalf("scoped purge left %+v, want only new-app", apps)
	}
	if err := store.DeleteEnergyAll(); err != nil {
		t.Fatal(err)
	}
	if apps, _ := store.AppEnergy(0); len(apps) != 0 {
		t.Fatalf("DeleteEnergyAll left %+v", apps)
	}
}

// TestEnergyEndpointDrainMath: two discharging samples 10% apart over 600s
// => 60%/h; that measured drop splits across apps by energy share
// (60/40 => 6%/4%), and charging spans contribute nothing.
func TestEnergyEndpointDrainMath(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)
	now := float64(time.Now().Unix())
	ins := []struct {
		ts     float64
		pct    int
		state  string
		deltas []EnergyDelta
	}{
		{now - 1200, 100, "discharging", []EnergyDelta{{App: "Game", Power: 60}, {App: "Idle", Power: 40}}},
		{now - 600, 90, "discharging", []EnergyDelta{{App: "Game", Power: 60}, {App: "Idle", Power: 40}}},
		{now - 300, 90, "ac", nil}, // charging span: no attribution
		{now, 91, "ac", nil},
	}
	for _, s := range ins {
		if err := store.AddEnergySample(s.ts, s.pct, s.state, 0, s.deltas); err != nil {
			t.Fatal(err)
		}
	}
	ctx.SetBattery(map[string]any{"percent": 91, "state": "ac"})
	ctx.SetEnergyStatus(map[string]any{"method": "energy-impact", "elevated": false})

	rec := get(t, handler, "/api/energy?hours=24")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Available  bool    `json:"available"`
		HasBattery bool    `json:"has_battery"`
		DrainRate  float64 `json:"drain_rate"`
		SteepSpans []struct {
			Rate float64 `json:"rate"`
		} `json:"steep_spans"`
		Apps []struct {
			App      string   `json:"app"`
			Power    float64  `json:"power"`
			Share    float64  `json:"share"`
			DrainPct *float64 `json:"drain_pct"`
		} `json:"apps"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Available || !out.HasBattery {
		t.Fatalf("available=%v has_battery=%v", out.Available, out.HasBattery)
	}
	if out.Method != "energy-impact" {
		t.Fatalf("method = %q", out.Method)
	}
	// one 10%-drop span over 600s = 60%/h
	if out.DrainRate != 60 {
		t.Fatalf("drain_rate = %v, want 60", out.DrainRate)
	}
	if len(out.SteepSpans) != 1 || out.SteepSpans[0].Rate != 60 {
		t.Fatalf("steep_spans = %+v, want one 60%%/h span", out.SteepSpans)
	}
	byApp := map[string]struct {
		share float64
		drain *float64
	}{}
	for _, a := range out.Apps {
		byApp[a.App] = struct {
			share float64
			drain *float64
		}{a.Share, a.DrainPct}
	}
	g, ok := byApp["Game"]
	if !ok || g.share != 60 || g.drain == nil || *g.drain != 6 {
		t.Fatalf("Game attribution = %+v, want share 60 drain 6", g)
	}
	i, ok := byApp["Idle"]
	if !ok || i.share != 40 || i.drain == nil || *i.drain != 4 {
		t.Fatalf("Idle attribution = %+v, want share 40 drain 4", i)
	}
}

// TestEnergyEndpointEmpty: a fresh store answers available=false with empty
// arrays (not nulls) so the UI renders its "waiting" states.
func TestEnergyEndpointEmpty(t *testing.T) {
	ctx, _ := testCtx(t)
	handler := NewHandler(ctx)
	rec := get(t, handler, "/api/energy")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["available"] != false {
		t.Fatalf("available = %v, want false", out["available"])
	}
	for _, key := range []string{"timeline", "apps", "heatmap"} {
		arr, ok := out[key].([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("%s = %v, want an empty array", key, out[key])
		}
	}
}
