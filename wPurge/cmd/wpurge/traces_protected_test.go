package main

/* Regression guard for the 2026-10-21 incident: the Traces scan proposed
 * BraveSoftware (browser profiles) and a batch of Apple daemon folders
 * (FaceTime, CloudDocs, CloudKit…) as "leftovers" and a delete trashed
 * them. None of those names may ever appear in a scan proposal again. */

import (
	"strings"
	"testing"
)

func TestScanNeverProposesProtectedNames(t *testing.T) {
	if testing.Short() {
		t.Skip("live scan walks the real home Library")
	}
	banned := []string{
		"bravesoftware", "google", "firefox", "microsoft edge", "vivaldi",
		"opera software", "chromium",
		"clouddocs", "cloudkit", "fileprovider", "knowledge", "geoservices",
		"facetime", "differentialprivacy", "crashreporter", "icdd",
		"homeenergyd", "networkserviceproxy", "familycircled",
	}
	for _, tr := range scanTraces() {
		p := strings.ToLower(tr.Path)
		for _, b := range banned {
			// path segment match only, not substring-in-filename
			for _, seg := range strings.Split(p, "/") {
				if seg == b {
					t.Errorf("scan proposed protected folder %q: %s", b, tr.Path)
				}
			}
		}
	}
}
