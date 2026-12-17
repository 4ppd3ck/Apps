package main

// Regression tests for the engine/status data races. The production crash
// (whawk.log 2026-12-06, "fatal error: concurrent map iteration and map
// write") came from /api/status marshalling the live lastScan map while a
// scan wrote it; the concurrent test below reproduces that pairing and is
// only meaningful under -race.

import (
	"encoding/json"
	"testing"
)

func TestOwnEvidenceCopies(t *testing.T) {
	src := map[string]any{"k": "v"}
	f := ownEvidence(Finding{Evidence: src})
	f.Evidence["k"] = "changed"
	if src["k"] != "v" {
		t.Fatal("ownEvidence must not share the Evidence map with the raw finding")
	}
	if ownEvidence(Finding{}).Evidence != nil {
		t.Fatal("nil Evidence must stay nil")
	}
}

// TestStatusVsScanConcurrentMarshal drives a scan loop and a status
// marshalling loop (what /api/status does) against one engine. The stub
// check stores the SAME Evidence map on every scan and the scan goroutine
// keeps writing it after runOnce returns — dispatch's elevateThreatFinding
// does exactly that in production. Status() must hand the marshal a private
// snapshot; the old code raced the live map and the shared Evidence map.
func TestStatusVsScanConcurrentMarshal(t *testing.T) {
	store, err := NewStore(t.TempDir(), NewHub())
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(DefaultRules(), store, NewMonitor(""),
		NewIntel(""), LoadExclusions(t.TempDir()), NewHub())
	// power stays the default reader: Snapshot() caches 30 s, so Status()
	// costs one pmset exec at most — but it must not be nil, Status()
	// dereferences it unconditionally.
	evidence := map[string]any{"pid": 1, "names": []string{"demo"}}
	e.set = []checkDef{{
		Check{Name: "stub", Interval: "fast"},
		func() []Finding {
			return []Finding{{Check: "stub", Severity: SevLow, Title: "stub finding",
				Evidence: evidence}}
		},
	}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 300; i++ {
			e.runOnce("fast")
			// same goroutine, same timing as dispatch writing a finding's
			// Evidence after the snapshot is stored
			evidence["intel_known"] = i
		}
	}()
	for {
		select {
		case <-done:
			b, err := json.Marshal(e.Status())
			if err != nil {
				t.Fatal(err)
			}
			if len(b) == 0 {
				t.Fatal("empty status payload")
			}
			return
		default:
			b, err := json.Marshal(e.Status())
			if err != nil {
				t.Fatal(err)
			}
			_ = b
		}
	}
}
