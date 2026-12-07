package main

// wHawk writes its own export.
//
// A browser download is saved by whichever process shows the page — the
// browser, or the launcher when the page sits in one of its tabs — so there
// the write lands under the launcher's folder permissions, not wHawk's, and
// a launcher without them fails the download. The save below needs nobody's
// leave: the file goes into wHawk's own data folder, which wHawk already
// owns, and revealExport shows it from there.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// exportPayload is the alert record as one JSON document — what /api/export
// streams to a browser and what saveExport writes to disk.
func (s *Server) exportPayload() []byte {
	raw, _ := json.MarshalIndent(s.store.Alerts(0, ""), "", "  ")
	return raw
}

func exportFileName(at time.Time) string {
	return "whawk-alerts-" + at.Format("20060102-150405") + ".json"
}

// saveExport writes the alert record into <dataDir>/exports and returns its
// absolute path. 0600: the record names local paths and endpoints.
func saveExport(dataDir string, raw []byte) (string, error) {
	dir, err := filepath.Abs(filepath.Join(dataDir, "exports"))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, exportFileName(time.Now()))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// displayPath shortens the home folder to "~" for the page.
func displayPath(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	rel, err := filepath.Rel(home, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return path
	}
	return "~/" + filepath.ToSlash(rel)
}

// exportPath vets the path the page asks to reveal: an existing file directly
// under this data folder's exports/. Symlinks are resolved on both sides, so
// a link planted there cannot send the file manager elsewhere.
func exportPath(dataDir, path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("path required")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("not an export of this wHawk: %s", path)
	}
	dir, err := filepath.Abs(filepath.Join(dataDir, "exports"))
	if err != nil {
		return "", err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", errors.New("no export has been saved yet")
	}
	full, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Dir(full) != dir {
		return "", fmt.Errorf("not an export of this wHawk: %s", path)
	}
	if st, err := os.Stat(full); err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a saved export: %s", path)
	}
	return path, nil
}

// revealExport shows a saved export in the file manager: selected in its
// Finder window on macOS, its folder elsewhere.
func revealExport(path string) error {
	switch runtime.GOOS {
	case "darwin":
		// open answers once Finder has the request — or refuses at once when
		// there is no GUI session, which the page should hear
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "open", "-R", path).Run()
	case "windows":
		dir, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return err
		}
		go func() { _ = exec.Command("rundll32", "url.dll,FileProtocolHandler", dir).Run() }()
		return nil
	default:
		dir, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return err
		}
		if _, err := exec.LookPath("xdg-open"); err != nil {
			return errors.New("xdg-open not found")
		}
		// some desktops run the file manager in the foreground; the request
		// must not wait on the window
		go func() { _ = exec.Command("xdg-open", dir).Run() }()
		return nil
	}
}
