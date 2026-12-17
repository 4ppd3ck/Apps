package main

import (
	"os"
	"testing"
)

// The composed-destination rule must keep ordinary downloads working — any
// folder, any normal file name, project dotfiles included — while refusing
// exactly the persistence spots: dotfiles dropped into the home directory,
// dot-directories, and the system/persistence roots.
func TestProtectedSaveTarget(t *testing.T) {
	home := mustHome(t)
	cases := []struct {
		path   string
		refuse bool
		note   string
	}{
		{home + "/Downloads/appdeck-v1.zip", false, "plain download into Downloads"},
		{home + "/Documents/report.pdf", false, "plain download into Documents"},
		{home + "/Projects/myapp/.gitignore", false, "project dotfile stays allowed"},
		{home + "/Projects/myapp/.npmrc", false, "project dotfile stays allowed"},
		{home + "/.zshrc", true, "shell startup file in home"},
		{home + "/.gitconfig", true, "git config in home"},
		{home + "/.ssh/authorized_keys", true, "dot-directory"},
		{home + "/.config/foo/bar", true, "dot-directory nested"},
		{home + "/Library/LaunchAgents/x.plist", true, "macOS persistence"},
		{"/etc/hosts", true, "system root"},
		{home + "/Downloads/.zshrc", false, "dotfile outside home is harmless"},
	}
	for _, c := range cases {
		if got := protectedSaveTarget(c.path); got != c.refuse {
			t.Errorf("protectedSaveTarget(%s) = %v, want %v (%s)", c.path, got, c.refuse, c.note)
		}
	}
}

// The uniquifier must never become the bypass: with ~/.zshrc already
// present, uniquePath turns name ".zshrc" into base " (1).zshrc" (Ext() eats
// the whole leading-dot name as extension), so the guard has to fire on the
// pre-uniquification name.
func TestDotfileInHome(t *testing.T) {
	home := mustHome(t)
	if !dotfileInHome(home, ".zshrc") {
		t.Error("dotfile into home must be refused before uniquification")
	}
	if !dotfileInHome(home, ".gitconfig") {
		t.Error("dotfile into home must be refused before uniquification")
	}
	if dotfileInHome(home, "README.md") {
		t.Error("plain file into home is fine")
	}
	if dotfileInHome("/tmp/rl-downloads", ".gitignore") {
		t.Error("project dotfile outside home is fine")
	}
}

func TestFetchToFileRefusesComposedDotfile(t *testing.T) {
	// dir+name is checked as a unit: the dir passes, the composed target must
	// not slip a dotfile into home. fetchToFile needs a GitHub host for the
	// download, so assert on the guard the handler now runs before os.Create.
	home := mustHome(t)
	if !protectedSaveTarget(home + "/.zshrc") {
		t.Fatal("composed dotfile-into-home must be refused")
	}
}

func mustHome(t *testing.T) string {
	t.Helper()
	h, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home dir: %v", err)
	}
	return h
}
