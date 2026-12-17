package main

import "testing"

func TestContainsAppTermAndExcludes(t *testing.T) {
	ex := LoadExclusions(t.TempDir())
	ex.Set("awk", "auto_ack", true)

	if !ex.Excludes("auto_ack", "awk") {
		t.Fatal("expected exact app 'awk' to be excluded")
	}
	if !ex.Excludes("auto_ack", "/usr/bin/awk") {
		t.Fatal("expected '/usr/bin/awk' to match 'awk' exclusion")
	}
	if ex.Excludes("auto_ack", "whawk") {
		t.Fatal("expected 'awk' exclusion not to match 'whawk'")
	}
	if ex.Excludes("auto_ack", "com.appdeck.whawk") {
		t.Fatal("expected 'awk' exclusion not to match 'com.appdeck.whawk'")
	}

	ex.Set("Brave Browser He", "watchdog", true)
	if !ex.Excludes("watchdog", "Brave Browser Helper") {
		t.Fatal("expected truncated 'Brave Browser He' to match 'Brave Browser Helper'")
	}

	ex.Set("ZCode", "live", true)
	if !ex.Excludes("live", "dev.zcode.app") {
		t.Fatal("expected 'ZCode' to match 'dev.zcode.app'")
	}

	ex.Set("cut", "watchdog", true)
	if ex.Excludes("watchdog", "Shortcuts") {
		t.Fatal("expected 'cut' not to match 'Shortcuts'")
	}
}

func TestSetAndRemoveFoldAliases(t *testing.T) {
	ex := LoadExclusions(t.TempDir())
	ex.Set("AppDeck", "auto_ack", true)
	ex.Set("whawk", "watchdog", true)

	// Toggling auto_ack off via the grouped row's primary name + aliases
	// must fold both AppDeck and whawk rather than leaving AppDeck behind.
	list := ex.Set("wgauge", "auto_ack", false, "wgauge", "whawk", "AppDeck", "com.appdeck.whawk")
	if len(list) != 1 {
		t.Fatalf("expected 1 folded exclusion row, got %d: %+v", len(list), list)
	}
	if list[0].AutoAck {
		t.Fatalf("expected auto_ack to be false after untick, got %+v", list[0])
	}
	if !list[0].Watchdog {
		t.Fatalf("expected watchdog to remain true after folding, got %+v", list[0])
	}

	if !ex.Remove("wgauge", "wgauge", "whawk", "AppDeck", "com.appdeck.whawk") {
		t.Fatal("expected Remove with aliases to drop the folded row")
	}
	if got := ex.List(); len(got) != 0 {
		t.Fatalf("expected empty exclusion list after Remove, got %+v", got)
	}
}
