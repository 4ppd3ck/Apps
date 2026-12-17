package wtower

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestConnectionHistoryTracksEndpointLifecycle(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := Now()
	connection := map[string]any{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51000,
		"remote_ip": "203.0.113.10", "remote_port": 443,
	}
	for _, snapshot := range []struct {
		ts    float64
		conns []map[string]any
	}{
		{now - 30, []map[string]any{connection}},
		{now - 20, []map[string]any{connection}},
		{now - 10, nil},
		{now - 5, nil},
		{now, []map[string]any{connection}},
	} {
		if err := store.RecordConnectionSnapshot(snapshot.ts, snapshot.conns); err != nil {
			t.Fatal(err)
		}
	}

	records, err := store.QueryConnectionHistory(now-60, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("got %d connection lifecycles, want 2", len(records))
	}
	closed, active := records[1], records[0]
	if closed.PID != "42" || closed.App != "browser" ||
		closed.Protocol != "TCP" || closed.State != "CLOSED" ||
		closed.EndedAt == nil || *closed.EndedAt != now-5 {
		t.Errorf("closed connection = %#v", closed)
	}
	if closed.Scope != "external" || closed.StartedAt != now-30 || closed.LastSeen != now-20 {
		t.Errorf("closed connection timestamps/scope = %#v", closed)
	}
	if active.EndedAt != nil || active.State != "ESTABLISHED" || active.StartedAt != now {
		t.Errorf("reopened connection = %#v", active)
	}

	handler := NewHandler(&Ctx{Store: store})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet,
		"/api/connection-history?since=0&limit=20", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("connection history API returned %d: %s", response.Code, response.Body.String())
	}
}

func TestConnectionHistoryClosesAfterTwoMissingSnapshots(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := Now()
	connection := map[string]any{
		"pid": 7, "proto": "tcp", "state": "LISTEN",
		"local_ip": "127.0.0.1", "local_port": 9000,
	}
	if err := store.RecordConnectionSnapshot(now-2, []map[string]any{connection}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now-1, nil); err != nil {
		t.Fatal(err)
	}
	records, err := store.QueryConnectionHistory(now-10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].EndedAt != nil || records[0].State != "LISTEN" {
		t.Fatalf("one missing snapshot should remain open: %#v", records)
	}
}
