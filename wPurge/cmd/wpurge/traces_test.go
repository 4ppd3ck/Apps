package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVendorInUseMatchesInstalledVendorName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "NVIDIA")
	ids := map[string]bool{"nvidia graphics driver": true}

	if !vendorInUse(dir, ids) {
		t.Fatal("expected NVIDIA folder to be protected by installed NVIDIA app")
	}
}

func TestVendorInUseRequiresNameBoundary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "NVIDIA")
	ids := map[string]bool{"nvidiaish utility": true}

	if vendorInUse(dir, ids) {
		t.Fatal("unrelated identity sharing a prefix must not protect folder")
	}
}

func TestVendorInUseMatchesInstalledChild(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "Chrome"), 0o755); err != nil {
		t.Fatal(err)
	}

	if !vendorInUse(dir, map[string]bool{"chrome": true}) {
		t.Fatal("expected installed child identity to protect vendor folder")
	}
}
