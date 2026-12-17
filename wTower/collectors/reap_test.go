package collectors

// Pins the single os/exec Wait per registered Cmd: a collector loop that
// reaped its stream child and Stop's kill group both land in reapProcs,
// and two concurrent Waits on one Cmd are a data race on os/exec internals
// (race-detector-confirmed at shutdown). Ownership goes to whoever takes
// the list first; the late caller finds it empty.

import (
	"strings"
	"testing"

	"wtower"
)

func TestReapProcsSingleWaitOwnership(t *testing.T) {
	b := NewBase(nil, "test", "test", "test")
	proc, reader, err := wtower.PopenStream([]string{"/bin/sleep", "30"})
	if err != nil {
		t.Skip("cannot start a stream child here:", err)
	}
	_ = reader
	b.registerProc(proc)

	first := b.reapProcs()
	if len(first) != 1 {
		t.Fatalf("first reap must report the child, got %d result(s)", len(first))
	}
	if first[0] == nil {
		t.Fatal("a TERM'd child must surface its exit reason, got nil")
	}
	if strings.Contains(first[0].Error(), "already called") {
		t.Fatalf("Wait ran twice on one Cmd: %v", first[0])
	}

	if again := b.reapProcs(); len(again) != 0 {
		t.Fatalf("late reap must find nothing to Wait, got %d result(s)", len(again))
	}
}
