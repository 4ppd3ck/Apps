package main

import (
	"encoding/json"
	"testing"
)

// The API returns these slices as JSON and the client spreads/iterates them
// directly — a nil Go slice marshals to null and crashes the page.
func TestLeftoversFromNeverReturnsNil(t *testing.T) {
	out := leftoversFrom(nil)
	if out == nil {
		t.Fatal("leftoversFrom(nil) must return an empty slice, not nil")
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("empty leftovers must marshal to [], got %s", b)
	}
}

func TestScanTracesNeverReturnsNil(t *testing.T) {
	// runs against the real home dir, so only the non-nil contract is
	// asserted — the contents depend on the machine
	if out := scanTraces(); out == nil {
		t.Fatal("scanTraces must return an empty slice, not nil")
	}
}
