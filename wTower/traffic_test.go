package wtower

import (
	"path/filepath"
	"testing"
)

func TestTrafficSummaryUsesStoredBaselines(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := Now()
	for _, sample := range []TrafficSample{
		{Ts: now - 4000, RxBytes: 10, TxBytes: 5},
		{Ts: now - 3601, RxBytes: 100, TxBytes: 50},
		{Ts: now - 50, RxBytes: 800, TxBytes: 400},
	} {
		if err := store.InsertTrafficSample(sample.Ts, sample.RxBytes, sample.TxBytes); err != nil {
			t.Fatal(err)
		}
	}
	state := NewNetState(10)
	state.sessionStart = now - 60
	state.UpdateTraffic(nil, map[string]Rate{
		"eth0": {TotalIn: 1000, TotalOut: 600},
	}, 0, 0, 0, 0)
	got, err := state.TrafficSummary(store)
	if err != nil {
		t.Fatal(err)
	}
	assertCounters := func(name string, wantRX, wantTX int64) {
		t.Helper()
		entry := got[name].(map[string]any)
		if entry["available"] != true || entry["rx"] != wantRX || entry["tx"] != wantTX {
			t.Errorf("%s totals = %#v, want rx=%d tx=%d and available", name, entry, wantRX, wantTX)
		}
	}
	assertCounters("hour", 900, 550)
	assertCounters("six_hours", 990, 595)
	assertCounters("day", 990, 595)
	assertCounters("session", 200, 200)
	assertCounters("retained", 990, 595)
	assertCounters("since_boot", 1000, 600)
}
