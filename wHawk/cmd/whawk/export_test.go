package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The export wHawk writes lands in its own data folder — the one place it
// already owns, whoever is showing the page — readable by the user alone.
func TestSaveExportWritesOwnFolder(t *testing.T) {
	path, err := saveExport(t.TempDir(), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(path)
	if filepath.Base(filepath.Dir(path)) != "exports" ||
		len(base) != len("whawk-alerts-20060102-150405.json") ||
		!strings.HasPrefix(base, "whawk-alerts-") || !strings.HasSuffix(base, ".json") {
		t.Fatalf("saved as %s, want <data>/exports/whawk-alerts-<stamp>.json", path)
	}
	if !filepath.IsAbs(path) {
		t.Errorf("path %q is relative; the page sends it back to be revealed", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "[]" {
		t.Fatalf("content = %q, %v", raw, err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, %v, want 0600 — the record names local paths", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("folder mode = %v, %v, want 0700", st.Mode().Perm(), err)
		}
	}

	// a relative data dir (the standalone default, "data") still yields an
	// absolute path
	wd, _ := os.Getwd()
	rel := t.TempDir()
	if err := os.Chdir(rel); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	path, err = saveExport("data", []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	// the temp area may be reached through a symlink (/var → /private/var)
	// or carry a short name (Windows): compare the folders themselves
	want, _ := os.Stat(filepath.Join(rel, "data", "exports"))
	got, _ := os.Stat(filepath.Dir(path))
	if want == nil || got == nil || !os.SameFile(want, got) || !filepath.IsAbs(path) {
		t.Errorf("relative data dir saved to %q, want under %q", path, rel)
	}
}

// The page sends a path back to be revealed. Only a file this wHawk saved
// passes: anything else — outside the folder, the same name elsewhere, a
// sub-folder, a symlink planted in the folder — is refused before anything
// is opened.
func TestExportPathVetsWhatItReveals(t *testing.T) {
	data := t.TempDir()
	saved, err := saveExport(data, []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := exportPath(data, saved); err != nil || got != saved {
		t.Fatalf("its own export refused: %q, %v", got, err)
	}
	// the same data folder spelled through a symlink (how a launcher may
	// pass it) is still this wHawk's. Windows only lets a test make symlinks
	// with a right not every machine grants; those cases then step aside.
	viaLink := filepath.Join(t.TempDir(), "data-link")
	if err := os.Symlink(data, viaLink); err != nil {
		t.Logf("no symlinks on this machine (%v): the linked-folder cases are skipped", err)
	} else if linked, err := saveExport(viaLink, []byte("[]")); err != nil {
		t.Fatal(err)
	} else if _, err := exportPath(data, linked); err != nil {
		t.Errorf("an export saved through a symlinked data folder refused: %v", err)
	}

	outside := filepath.Join(t.TempDir(), filepath.Base(saved))
	if err := os.WriteFile(outside, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	exports := filepath.Join(data, "exports")
	// wait out the stamp so "missing" is not the file just written
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	missing := filepath.Join(exports, "whawk-alerts-"+time.Now().Format("20060102-150405")+".json")
	nested := filepath.Join(exports, "sub", "whawk-alerts-x.json")
	if err := os.MkdirAll(filepath.Dir(nested), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nested, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":                "",
		"relative":             "exports/" + filepath.Base(saved),
		"outside file":         outside,
		"same name, elsewhere": filepath.Join(t.TempDir(), filepath.Base(saved)),
		"nested folder":        nested,
		"missing":              missing,
		"the folder itself":    exports,
		"the data folder":      data,
	}
	if err := os.Symlink(outside, filepath.Join(exports, "link.json")); err == nil {
		cases["symlink out"] = filepath.Join(exports, "link.json")
	} else {
		t.Logf("no symlinks on this machine (%v): the planted-link case is skipped", err)
	}
	for name, path := range cases {
		if got, err := exportPath(data, path); err == nil {
			t.Errorf("%s: revealed %q", name, got)
		}
	}
	// nothing saved yet
	if _, err := exportPath(t.TempDir(), saved); err == nil {
		t.Error("revealed an export of another data folder")
	}
}

func TestDisplayPathShortensHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home folder")
	}
	got := displayPath(filepath.Join(home, "Library", "x.json"))
	if !strings.HasPrefix(got, "~/") || strings.Contains(got, home) {
		t.Errorf("under home = %q, want ~/…", got)
	}
	if got := displayPath(filepath.Join(filepath.Dir(home), "elsewhere.json")); got == "" ||
		strings.HasPrefix(got, "~") {
		t.Errorf("outside home = %q, want the path as is", got)
	}
}

// The two routes a framed page uses: save answers with the path it wrote —
// the same record the download streams — and reveal refuses anything but a
// saved export. Neither answers to GET.
func TestExportAPI(t *testing.T) {
	dir := t.TempDir()
	s := &Server{store: newTestStore(t), dataDir: dir}
	s.store.Record(finding("export-fp"), 0, false)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleRoot(rec, req)
		return rec
	}

	rec := call("POST", "/api/export/save", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}
	var res struct {
		OK      bool   `json:"ok"`
		Path    string `json:"path"`
		Display string `json:"display"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || filepath.Clean(res.Path) != filepath.Join(dir, "exports", filepath.Base(res.Path)) {
		t.Fatalf("save answered %+v, want the path under %s/exports", res, dir)
	}
	raw, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	dl := call("GET", "/api/export", "")
	if dl.Code != http.StatusOK || dl.Body.String() != string(raw) {
		t.Fatalf("the saved file differs from the download:\n%s\n%s", raw, dl.Body.String())
	}
	if !strings.Contains(string(raw), "export-fp") {
		t.Errorf("the export carries no alert record: %s", raw)
	}
	if !strings.HasPrefix(res.Display, "~") && strings.HasPrefix(res.Path, homeDir()) {
		t.Errorf("display = %q for a path under home", res.Display)
	}
	if _, err := exportPath(dir, res.Path); err != nil {
		t.Errorf("the path save handed out is refused by reveal: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(outside, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"path": outside})
	if rec := call("POST", "/api/export/reveal", string(body)); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "not an export") {
		t.Errorf("reveal of a foreign file = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/api/export/reveal", "{not json"); rec.Code != http.StatusBadRequest {
		t.Errorf("reveal with a bad body = %d %s, want 400", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/api/export/save", "/api/export/reveal"} {
		if rec := call("GET", path, ""); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s = %d, want 405", path, rec.Code)
		}
	}
}

func homeDir() string {
	home, _ := os.UserHomeDir()
	return home
}
