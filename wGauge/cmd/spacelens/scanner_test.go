package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func write(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func waitIdle(s *Scanner) {
	for s.Snapshot().Running {
		time.Sleep(time.Millisecond)
	}
}

// The scan root is read like any other directory, so its failures and its
// directory count belong in the result just like a walked subtree's do.
func TestScanCountsRootAndItsReadError(t *testing.T) {
	s := NewScanner()
	root := s.scan(filepath.Join(t.TempDir(), "missing"))
	if root.Errs != 1 || s.errs.Load() != 1 {
		t.Errorf("unreadable root: node errs %d, counter %d, want 1 and 1", root.Errs, s.errs.Load())
	}
	if got := s.dirs.Load(); got != 1 {
		t.Errorf("dirs counter = %d, want 1 (the root itself)", got)
	}
}

func TestScanTotals(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "f0"), 100)
	write(t, filepath.Join(dir, "a", "f1"), 200)
	write(t, filepath.Join(dir, "a", "b", "f2"), 300)

	s := NewScanner()
	s.root = dir
	root := s.scan(dir)
	if root.Size != 600 || root.Files != 3 || root.Dirs != 2 || root.Errs != 0 {
		t.Errorf("root = size %d files %d dirs %d errs %d, want 600 3 2 0",
			root.Size, root.Files, root.Dirs, root.Errs)
	}
	if s.files.Load() != 3 || s.dirs.Load() != 3 { // a, b — and the root
		t.Errorf("counters = files %d dirs %d, want 3 and 3", s.files.Load(), s.dirs.Load())
	}
	snap := s.Snapshot()
	if snap.Tree != nil || snap.Done {
		t.Errorf("scan() alone must not publish a tree (Done=%v)", snap.Done)
	}
}

func TestStartScansAndPublishes(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "big.bin"), 1<<20+1)
	write(t, filepath.Join(dir, "small.bin"), 10)

	s := NewScanner()
	if err := s.Start([]string{dir, dir, " "}); err != nil { // dedupe + blanks
		t.Fatal(err)
	}
	waitIdle(s)
	snap := s.Snapshot()
	if !snap.Done || snap.Running || snap.Root != dir || snap.Tree == nil {
		t.Fatalf("after a scan: done=%v running=%v root=%q", snap.Done, snap.Running, snap.Root)
	}
	if snap.Files != 2 || snap.Bytes != 1<<20+11 || snap.Tree.Size != 1<<20+11 {
		t.Errorf("files %d bytes %d tree %d, want 2 and %d", snap.Files, snap.Bytes, snap.Tree.Size, 1<<20+11)
	}
	if len(snap.Biggest) != 1 || snap.Biggest[0].Path != filepath.Join(dir, "big.bin") {
		t.Errorf("biggest = %+v, want only big.bin (>= 1 MiB)", snap.Biggest)
	}
}

// Start resets the previous scan's counters in the same critical section
// that flips Running, so a poll can never see the new scan as running with
// stale numbers. Polled hard here so -race exercises Start against Snapshot.
func TestStartResetsUnderLockWhilePolled(t *testing.T) {
	busy := t.TempDir()
	for i := 0; i < 64; i++ {
		write(t, filepath.Join(busy, fmt.Sprintf("f%d", i)), 1)
	}
	empty := t.TempDir()
	s := NewScanner()
	if err := s.Start([]string{busy}); err != nil {
		t.Fatal(err)
	}
	waitIdle(s)
	if s.Snapshot().Files != 64 {
		t.Fatal("first scan did not count the files")
	}

	stop := make(chan struct{})
	violations := make(chan string, 16)
	var wg sync.WaitGroup
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap := s.Snapshot()
				// an empty root holds no file: a non-zero count means the
				// reset had not landed when Running was observed
				if snap.Running && snap.Root == empty && snap.Files != 0 {
					select {
					case violations <- fmt.Sprintf("running with %d stale files", snap.Files):
					default:
					}
				}
			}
		}()
	}
	for i := 0; i < 200; i++ {
		if err := s.Start([]string{empty}); err != nil {
			t.Fatal(err)
		}
		waitIdle(s)
	}
	close(stop)
	wg.Wait()
	close(violations)
	for v := range violations {
		t.Error(v)
	}
}

func TestStartRefusesOverlappingAndInvalidRoots(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "x"), 1)
	s := NewScanner()
	if err := s.Start([]string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := s.Start([]string{dir}); err == nil {
		t.Error("second Start while running: want an error")
	}
	waitIdle(s)
	for _, bad := range []string{filepath.Join(dir, "x"), filepath.Join(dir, "nope"), "   "} {
		if err := s.Start([]string{bad}); err == nil {
			t.Errorf("Start(%q): want an error", bad)
		}
	}
	if err := s.Start(nil); err == nil {
		t.Error("Start(nil): want an error")
	}
}

func TestExcludesMTimeAndExpand(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "keep.txt"), 100)
	write(t, filepath.Join(dir, "node_modules", "pkg.js"), 500)
	for i := 0; i < maxChildren+5; i++ {
		write(t, filepath.Join(dir, "many", string(rune('a'+i/26))+string(rune('a'+i%26))), 10+i)
	}

	s := NewScanner()
	if err := s.StartWithExcludes([]string{dir}, []string{"node_modules"}); err != nil {
		t.Fatal(err)
	}
	waitIdle(s)
	p := s.Snapshot()
	if p.Tree == nil {
		t.Fatal("expected non-nil tree")
	}
	for _, c := range p.Tree.Children {
		if c.Name == "node_modules" {
			t.Fatal("node_modules should have been excluded")
		}
	}
	if p.Tree.MTime == 0 {
		t.Error("expected non-zero MTime on root node")
	}
	if p.DiskTotal <= 0 {
		t.Errorf("expected positive DiskTotal, got %d", p.DiskTotal)
	}
	manyDir := filepath.Join(dir, "many")
	extra, ok := s.Expand(manyDir)
	if !ok || len(extra) != 5 {
		t.Fatalf("Expand(%q): want 5 residual items, got ok=%v len=%d", manyDir, ok, len(extra))
	}
}

func TestSparseFileUsesAllocatedBlocks(t *testing.T) {
	dir := t.TempDir()
	sp := filepath.Join(dir, "sparse.img")
	f, err := os.Create(sp)
	if err != nil {
		t.Fatal(err)
	}
	const logical = 64 << 20 // 64 MiB logical hole
	if err := f.Truncate(logical); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	s := NewScanner()
	if err := s.Start([]string{dir}); err != nil {
		t.Fatal(err)
	}
	waitIdle(s)
	snap := s.Snapshot()
	if snap.Bytes >= logical {
		t.Errorf("sparse file reported %d bytes (expected << %d logical bytes)", snap.Bytes, logical)
	}
}
