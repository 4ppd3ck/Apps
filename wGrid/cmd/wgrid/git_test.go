package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRepoSlug(t *testing.T) {
	s := Source{Name: "FireHOL IP-Lists!", URL: "https://example.com/r.git", Format: "text"}
	a, b := repoSlug(s), repoSlug(s)
	if a != b {
		t.Fatalf("repoSlug unstable: %q vs %q", a, b)
	}
	if len(a) > 41 {
		t.Errorf("slug %q too long", a)
	}
	// different URL ⇒ different clone dir, even with the same name
	other := s
	other.URL = "https://example.com/other.git"
	if repoSlug(other) == a {
		t.Error("different urls hashed to the same slug")
	}
	if repoSlug(Source{Name: "../etc/passwd", URL: "https://x/y"}) == repoSlug(s) {
		t.Error("unsanitized names collided")
	}
}

func TestWithin(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "list.txt"), []byte("10.0.0.0/8"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !within(root, filepath.Join(root, "sub", "list.txt")) {
		t.Error("contained path refused")
	}
	if within(root, filepath.Join(root, "..", "elsewhere")) {
		t.Error("lexical .. escape allowed")
	}
	if within(root, outside) {
		t.Error("sibling dir allowed")
	}
	if within(root, root) {
		t.Error("the root itself is not inside")
	}
	if runtime.GOOS != "windows" { // symlink creation needs privileges there
		if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if within(root, filepath.Join(root, "link", "secret.txt")) {
			t.Error("symlink escape allowed — the read would leave the repo")
		}
		if within(root, filepath.Join(root, "link", "missing")) {
			t.Error("dangling symlink target allowed")
		}
	}
}

func TestGitProtocolLock(t *testing.T) {
	if got := gitProtocolLock("FILE://example.com/r"); got != "GIT_ALLOW_PROTOCOL=file" {
		t.Errorf("file:// lock = %q", got)
	}
	for _, u := range []string{"https://example.com/r", "https://example.com/r ", "http://example.com/r"} {
		if got := gitProtocolLock(u); got != "GIT_ALLOW_PROTOCOL=https" {
			t.Errorf("gitProtocolLock(%q) = %q, want https lock", u, got)
		}
	}
}

// End-to-end over a local file:// repo: clone (shallow, falling back to full
// history if the transport refuses it), branch selection on the retry path,
// fetch + reset on the second call, and the path escape guard.
func TestGitRepoFile(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not in PATH")
	}
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.Command(git, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	repo := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := run(repo, "init"); err != nil {
		t.Skipf("git init failed: %v: %s", err, out)
	}
	cfg := []string{"-c", "user.email=t@t", "-c", "user.name=t"}
	commit := func(msg string) {
		if out, err := run(repo, "add", "."); err != nil {
			t.Skipf("git add failed: %v: %s", err, out)
		}
		if out, err := run(repo, append(cfg, "commit", "-m", msg)...); err != nil {
			t.Skipf("git commit failed: %v: %s", err, out)
		}
	}
	write("list.txt", "10.0.0.0/8\n")
	commit("main")
	defOut, err := run(repo, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		t.Skipf("cannot read the default branch: %v: %s", err, defOut)
	}
	defBranch := strings.TrimSpace(defOut)
	if out, err := run(repo, "checkout", "-b", "edge"); err != nil {
		t.Skipf("branch setup failed: %v: %s", err, out)
	}
	write("list.txt", "11.0.0.0/8\n")
	commit("edge")
	// put the fixture repo back on its default branch: a real upstream's HEAD
	// points there, and `git fetch origin HEAD` follows the remote's HEAD
	if out, err := run(repo, "checkout", defBranch); err != nil {
		t.Skipf("checkout %s failed: %v: %s", defBranch, err, out)
	}

	repos := t.TempDir()
	read := func(s Source) string {
		t.Helper()
		raw, err := gitRepoFile(s, repos)
		if err != nil {
			t.Fatalf("gitRepoFile(%q branch=%q): %v", s.URL, s.Branch, err)
		}
		return string(raw)
	}
	mainSrc := Source{Name: "Local", URL: "file://" + repo, Format: "text", Path: "list.txt"}
	if got := read(mainSrc); got != "10.0.0.0/8\n" {
		t.Errorf("default branch content = %q", got)
	}
	// second call exercises fetch + reset instead of clone
	if got := read(mainSrc); got != "10.0.0.0/8\n" {
		t.Errorf("re-read content = %q", got)
	}
	// branch selection must survive a shallow-clone fallback (the retry once
	// dropped --branch and silently served the default branch)
	edgeSrc := mainSrc
	edgeSrc.Branch = "edge"
	if got := read(edgeSrc); got != "11.0.0.0/8\n" {
		t.Errorf("edge branch content = %q, want the edge list (--branch lost on retry?)", got)
	}

	// a path that escapes the repo is refused even before reading
	evil := mainSrc
	evil.Path = "../outside.txt"
	if _, err := gitRepoFile(evil, repos); err == nil {
		t.Error("escaping path accepted")
	}
}
