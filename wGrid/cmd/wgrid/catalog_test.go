package main

import (
	"testing"
)

func TestCatalogMatches(t *testing.T) {
	tests := []struct {
		rule string
		app  wPurgeApp
		want bool
	}{
		{"bid:com.google.", wPurgeApp{ID: "com.google.Chrome"}, true},
		{"bid:com.google.", wPurgeApp{ID: "org.mozilla.firefox"}, false},
		{"bid:com.google.", wPurgeApp{Name: "Google Drive"}, false}, // bid rules never match a name
		{"name:chrome", wPurgeApp{Name: "Google Chrome"}, true},
		{"name:chrome", wPurgeApp{Name: "Chromium"}, false},
		{"name:teams", wPurgeApp{Name: "Microsoft Teams", ID: "com.microsoft.teams"}, true},
	}
	for _, tc := range tests {
		e := &CatalogEntry{Match: []string{tc.rule}}
		if got := catalogMatches(e, tc.app); got != tc.want {
			t.Errorf("catalogMatches(%q, %q/%q) = %v, want %v", tc.rule, tc.app.Name, tc.app.ID, got, tc.want)
		}
	}
	// entries without match rules never match (they are list-only offerings)
	if catalogMatches(&CatalogEntry{}, wPurgeApp{Name: "Anything"}) {
		t.Error("rule-less entry matched an app")
	}
}

func TestMatchCatalog(t *testing.T) {
	it := NewIntelFeed(t.TempDir(), 0)
	apps := []wPurgeApp{
		{Name: "Google Chrome", ID: "com.google.Chrome"},
		{Name: "WhatsApp", ID: "net.whatsapp.WhatsApp"},
		{Name: "SomeUnknownApp"},
	}
	matches, unmatched := it.MatchCatalog(apps)
	if len(unmatched) != 1 || unmatched[0].Name != "SomeUnknownApp" {
		t.Errorf("unmatched = %v, want only SomeUnknownApp", unmatched)
	}
	if len(matches) == 0 {
		t.Fatal("no catalog entries returned")
	}
	if matches[0].Vendor != "Google" || !matches[0].Installed || len(matches[0].Apps) != 1 {
		t.Errorf("first entry = %+v, want installed Google first", matches[0])
	}
	// every catalog entry is offered, installed ones first
	for i := 1; i < len(matches); i++ {
		if matches[i-1].Installed != matches[i].Installed && matches[i].Installed {
			t.Errorf("entry %d (%s) breaks the installed-first order", i, matches[i].Vendor)
		}
	}
}
