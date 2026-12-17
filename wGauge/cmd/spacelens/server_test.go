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
)

func TestGuardTrashPath(t *testing.T) {
	inside := filepath.Join(t.TempDir(), "some", "folder")
	// every entry here is refused on every platform (an IP-less root form
	// may fall to the "absolute required" check instead of the root check)
	refused := []string{
		"", "relative/path", "..", ".",
		"//", "/.", "/..", "/Users/..", "/./", "/", // unix roots, however spelled
		"C:/", "c:\\", "C:", "C:..", "C:folder", "abc", "x", // windows roots and drive-relative forms
		filepath.VolumeName(inside) + string(filepath.Separator), // this platform's own root
	}
	for _, p := range refused {
		if err := guardTrashPath(p); err == nil {
			t.Errorf("guardTrashPath(%q) = nil, want refusal", p)
		}
	}
	for _, p := range []string{inside, t.TempDir()} {
		if err := guardTrashPath(p); err != nil {
			t.Errorf("guardTrashPath(%q) = %v, want nil", p, err)
		}
	}
}

// A name collision in the Trash gets a counter before the extension, and a
// dotfile keeps its dot: ".hidden" must not come back as " (2).hidden".
func TestTrashByRenameCollisionNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("rename-into-Trash is the macOS path")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	trash := filepath.Join(home, ".Trash")
	if err := os.MkdirAll(trash, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ base, want string }{
		{".hidden", ".hidden (2)"},
		{"report.pdf", "report (2).pdf"},
		{"archive.tar.gz", "archive.tar (2).gz"},
		{"plain", "plain (2)"},
	} {
		if err := os.WriteFile(filepath.Join(trash, tc.base), []byte("taken"), 0o600); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(t.TempDir(), tc.base)
		if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := trashByRename(src); err != nil {
			t.Fatalf("trashByRename(%q): %v", tc.base, err)
		}
		if _, err := os.Lstat(filepath.Join(trash, tc.want)); err != nil {
			t.Errorf("collision for %q: want %q in Trash: %v", tc.base, tc.want, err)
		}
	}
}

func request(t *testing.T, mux http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
	return rec
}

// ServeMux cleans "/" but not "\" — /css/..%5c..%5csecret.js reaches the
// handler intact and, joined on Windows, climbs out of the app folder.
func TestStaticAssetsRejectBackslashPaths(t *testing.T) {
	base := t.TempDir()
	app := filepath.Join(base, "app")
	if err := os.MkdirAll(filepath.Join(app, "css"), 0o755); err != nil {
		t.Fatal(err)
	}
	// what an unguarded os.ReadFile would open for that URL on a unix system
	if err := os.WriteFile(filepath.Join(app, "css", `..\..\secret.js`), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "secret.js"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	mux := (&server{root: app}).routes()
	for _, target := range []string{
		"/css/..%5c..%5csecret.js", "/css/%2e%2e/secret.js", "/css/a/../../secret.js", "/js/..%5cindex.html",
	} {
		rec := request(t, mux, "GET", target, "")
		if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("GET %s: served content outside the asset folder (%d)", target, rec.Code)
		}
	}
	// a real asset still answers, from disk or from the embedded copy
	for _, target := range []string{"/", "/css/app.css", "/js/app.js"} {
		if rec := request(t, mux, "GET", target, ""); rec.Code != http.StatusOK {
			t.Errorf("GET %s: got %d, want 200", target, rec.Code)
		}
	}
}

// The header must be set before WriteHeader, or net/http drops it and the
// error body is served as text/plain.
func TestJSONErrorsCarryContentType(t *testing.T) {
	mux := (&server{scanner: NewScanner()}).routes()
	for _, tt := range []struct{ method, target, body string }{
		{"POST", "/api/delete", "{not json"},
		{"POST", "/api/scan", `{}`}, // no root
	} {
		rec := request(t, mux, tt.method, tt.target, tt.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s: got %d, want 400", tt.method, tt.target, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s %s: Content-Type %q, want application/json", tt.method, tt.target, ct)
		}
		if !strings.HasPrefix(strings.TrimSpace(rec.Body.String()), `{"error"`) {
			t.Errorf("%s %s: body %q, want a JSON error", tt.method, tt.target, rec.Body.String())
		}
	}
}

// The handlers no longer check the method themselves. A non-POST on a
// "POST /api/..." route never reaches them: it matches only the catch-all
// "/" pattern and falls through to the static handler.
func TestRoutesNeverReachPOSTHandlersOnGET(t *testing.T) {
	s := &server{scanner: NewScanner()}
	for _, target := range []string{"/api/scan", "/api/scan/cancel", "/api/pick", "/api/reveal", "/api/delete"} {
		if rec := request(t, s.routes(), "GET", target, ""); rec.Code == http.StatusOK {
			t.Errorf("GET %s: got 200, want the POST handler skipped", target)
		}
	}
	// the side effects prove which handlers ran: no scan started, no cancel
	if snap := s.scanner.Snapshot(); snap.Running || snap.Done {
		t.Errorf("GET /api/scan started a scan: running=%v done=%v", snap.Running, snap.Done)
	}
	if s.scanner.cancel.Load() {
		t.Error("GET /api/scan/cancel set the cancel flag")
	}
}

// "abc" is three characters long and still a relative path — a length test
// would let it through on Windows.
func TestRevealRequiresAbsolutePath(t *testing.T) {
	mux := (&server{}).routes()
	for _, p := range []string{"abc", "relative/path", "", "C:foo", `..\x`} {
		body, _ := json.Marshal(map[string]string{"path": p})
		rec := request(t, mux, "POST", "/api/reveal", string(body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("reveal %q: got %d, want 400", p, rec.Code)
		}
	}
	missing, _ := json.Marshal(map[string]string{"path": filepath.Join(t.TempDir(), "gone")})
	rec := request(t, mux, "POST", "/api/reveal", string(missing))
	if rec.Code != http.StatusNotFound {
		t.Errorf("reveal missing path: got %d, want 404", rec.Code)
	}
}
