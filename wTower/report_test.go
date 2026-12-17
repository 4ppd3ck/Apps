package wtower

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func insertSwitch(t *testing.T, store *Store, ts float64, app, device string) {
	t.Helper()
	ev := &Event{Ts: ts, Category: "system", Kind: "app_switch", App: app}
	if device != "" {
		ev.Device = device
	}
	if err := store.Insert(ev); err != nil {
		t.Fatal(err)
	}
}

func TestBuildAppScreenTime(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	base := Now() - 3600 // keep every timestamp in the past
	// seed: Code held the foreground when the window opens at `base`
	insertSwitch(t, store, base-10, "Code", "")
	// one machine: Code -> Safari -> Code -> Safari
	insertSwitch(t, store, base+60, "Safari", "")
	insertSwitch(t, store, base+120, "Code", "")
	insertSwitch(t, store, base+180, "Safari", "")
	// a second device (android serial) switches independently
	insertSwitch(t, store, base+100, "Gallery", "dev1")
	insertSwitch(t, store, base+200, "Camera", "dev1")

	screen, err := BuildAppScreenTime(store, base, base+300)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	sessions := map[string]int64{}
	for _, a := range screen.Apps {
		got[a.App] = a.Seconds
		sessions[a.App] = a.Sessions
	}
	// dev1 has no pre-window switch, so nothing holds its foreground at the
	// window open: Gallery earns 100 (its 100->200 open segment) and Camera
	// 100 (200->until). Desktop: Code 60 (seed->switch) + 60 (120->180);
	// Safari 60 (60->120) + 120 (180->until).
	if got["Code"] != 120 || got["Safari"] != 180 {
		t.Errorf("desktop seconds = %v, want Code 120 / Safari 180", got)
	}
	if got["Gallery"] != 100 || got["Camera"] != 100 {
		t.Errorf("dev1 seconds = %v, want Gallery 100 / Camera 100", got)
	}
	if sessions["Safari"] != 2 || sessions["Code"] != 2 {
		t.Errorf("sessions = %v, want Safari 2 / Code 2", sessions)
	}
	if screen.IdleSeconds != 0 {
		t.Errorf("idle = %v, want 0", screen.IdleSeconds)
	}
}

func TestBuildAppScreenTimeCapsLongSegments(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	base := Now() - 4*3600
	insertSwitch(t, store, base-10, "IdleApp", "")
	// 90 minutes on IdleApp before the switch: 1 h earns, 30 min goes idle
	insertSwitch(t, store, base+5400, "Active", "")
	// the final segment (Active, 5400 -> 6000) is short and uncapped
	screen, err := BuildAppScreenTime(store, base, base+6000)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, a := range screen.Apps {
		got[a.App] = a.Seconds
	}
	if got["IdleApp"] != usageSegmentCap {
		t.Errorf("IdleApp = %v, want cap %v", got["IdleApp"], usageSegmentCap)
	}
	if got["Active"] != 600 {
		t.Errorf("Active = %v, want 600", got["Active"])
	}
	if screen.IdleSeconds != 1800 {
		t.Errorf("idle = %v, want 1800", screen.IdleSeconds)
	}
}

func TestUsageDailyRollup(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	add := func(day, kind, key string, in, out int64) {
		if err := store.AddUsageDaily([]UsageDailyDelta{
			{Day: day, Kind: kind, Key: key, BytesIn: in, BytesOut: out}}); err != nil {
			t.Fatal(err)
		}
	}
	// two flushes for the same (day, kind, key): the UPSERT accumulates
	add("2026-11-05", "app", "Safari", 100, 50)
	add("2026-11-05", "app", "Safari", 100, 50)
	add("2026-11-05", "domain", "example.com", 70, 30)
	add("2026-11-06", "app", "Safari", 10, 5)
	add("2026-11-06", "app", "Code", 1000, 500)

	trend, err := store.UsageDailyTrend("2026-11-01", "2026-11-30", "app")
	if err != nil {
		t.Fatal(err)
	}
	if len(trend) != 2 {
		t.Fatalf("trend = %d days, want 2", len(trend))
	}
	// 'domain' rows must never leak into the trend (they share bytes with 'app')
	if trend[0].Day != "2026-11-05" || trend[0].BytesIn != 200 || trend[0].BytesOut != 100 {
		t.Errorf("trend day 1 = %+v, want 2026-11-05 200/100", trend[0])
	}
	if trend[1].BytesIn != 1010 {
		t.Errorf("trend day 2 = %+v, want 1010 in", trend[1])
	}

	apps, err := store.UsageDailyKeys("app", "2026-11-06", "2026-11-06")
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].Key != "Code" || apps[0].BytesIn != 1000 {
		t.Errorf("app keys = %+v, want Code first with 1000 in", apps)
	}
	domains, err := store.UsageDailyKeys("domain", "2026-11-01", "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].Key != "example.com" || domains[0].BytesIn != 70 {
		t.Errorf("domain keys = %+v, want example.com 70 in", domains)
	}
}

func TestBuildSiteTimeGroupsDomains(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}

	now := Now()
	// two apps talking to one external IP: one domain row, two app spans.
	// With no DNS/geo caches in the test ctx the domain is the IP literal.
	conn := func(app string) map[string]any {
		return map[string]any{
			"pid": 7, "app": app, "proto": "tcp", "state": "ESTAB",
			"local_ip": "192.168.1.10", "local_port": 51000,
			"remote_ip": "203.0.113.10", "remote_port": 443,
		}
	}
	// open both, refresh last_seen once, then two missed snapshots close
	// them (started now-100, last seen now-60, ended ~now-55)
	if err := store.RecordConnectionSnapshot(now-100, []map[string]any{conn("Safari"), conn("Mail")}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now-60, []map[string]any{conn("Safari"), conn("Mail")}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now-55, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now-50, nil); err != nil { // closed
		t.Fatal(err)
	}
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "Safari", RemoteIP: "203.0.113.10", BytesIn: 5000, BytesOut: 100}}, now); err != nil {
		t.Fatal(err)
	}

	sites, err := BuildSiteTime(ctx, now-1000, "external")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 {
		t.Fatalf("sites = %d rows, want 1 grouped domain", len(sites))
	}
	s := sites[0]
	if s.Domain != "203.0.113.10" || s.Connections != 2 {
		t.Errorf("site row = %+v", s)
	}
	if s.Seconds <= 0 {
		t.Errorf("site seconds = %v, want the summed lifetimes", s.Seconds)
	}
	if s.BytesIn != 5000 || s.BytesOut != 100 {
		t.Errorf("site bytes = %d/%d, want 5000/100", s.BytesIn, s.BytesOut)
	}
	if len(s.TopApps) != 2 || s.TopApps[0].App == s.TopApps[1].App {
		t.Errorf("top apps = %+v, want one row per app", s.TopApps)
	}
}

func TestUsageDailyRetentionKeepsThirtyDayFloor(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	old := LocalDay(Now() - 40*86400)
	recent := LocalDay(Now() - 10*86400)
	if err := store.AddUsageDaily([]UsageDailyDelta{
		{Day: old, Kind: "app", Key: "OldApp", BytesIn: 1},
		{Day: recent, Kind: "app", Key: "NewApp", BytesIn: 2}}); err != nil {
		t.Fatal(err)
	}
	// the event tables keep 7 days, but the rollup floor is 35: only the
	// 40-day-old bucket goes
	if err := store.pruneUsageDaily(7); err != nil {
		t.Fatal(err)
	}
	keys, err := store.UsageDailyKeys("app", "2000-01-01", "2999-01-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Key != "NewApp" {
		t.Errorf("keys after prune = %+v, want only NewApp", keys)
	}
}

func TestNetStateFlushFeedsUsageRollup(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	n := NewNetState(10)
	n.SetStore(store)
	n.SetUsageNamer(func(ip string) string {
		if ip == "203.0.113.10" {
			return "example.com"
		}
		return ip
	})

	socket := map[string]any{
		"pid": 7, "app": "Safari", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51000,
		"remote_ip": "203.0.113.10", "remote_port": 443,
	}
	// per-process totals: the first sample's whole value is the delta
	n.UpdateAppBytes(map[string][2]int64{"Safari": {500, 100}})
	// the socket counter only attributes with the connection table present
	if err := store.RecordConnectionSnapshot(Now(), []map[string]any{socket}); err != nil {
		t.Fatal(err)
	}
	n.UpdateConnections([]map[string]any{socket})
	n.UpdateConnBytes(map[string][2]int64{
		ConnBytesKey("tcp", "192.168.1.10:51000", "203.0.113.10:443"): {300, 40},
	})
	n.UpdateConnBytes(map[string][2]int64{
		ConnBytesKey("tcp", "192.168.1.10:51000", "203.0.113.10:443"): {800, 90},
	})
	n.FlushDestinationBytes()

	apps, err := store.UsageDailyKeys("app", "2000-01-01", "2999-01-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Key != "Safari" || apps[0].BytesIn != 500 {
		t.Errorf("app rollup = %+v, want Safari 500 in", apps)
	}
	domains, err := store.UsageDailyKeys("domain", "2000-01-01", "2999-01-01")
	if err != nil {
		t.Fatal(err)
	}
	// socket deltas: the first sample counts in full (the socket predates
	// the monitor), then the growth 800-300 — 300+500 = 800 on the domain
	if len(domains) != 1 || domains[0].Key != "example.com" || domains[0].BytesIn != 800 {
		t.Errorf("domain rollup = %+v, want example.com 800 in", domains)
	}
}

func TestReportEndpoints(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store}
	now := Now()
	insertSwitch(t, store, now-120, "Safari", "")
	insertSwitch(t, store, now-60, "Code", "")

	handler := NewHandler(ctx)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		"/api/report?days=1", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("/api/report returned %d: %s", resp.Code, resp.Body.String())
	}
	var report Report
	if err := json.Unmarshal(resp.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.ScreenTime == nil || len(report.ScreenTime.Apps) != 2 {
		t.Errorf("report screen time = %+v, want two apps", report.ScreenTime)
	}

	// CSV export carries the CSV content type and a header row
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		"/api/report.csv?table=apps&days=1", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("/api/report.csv returned %d: %s", resp.Code, resp.Body.String())
	}
	if ct := resp.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("csv content type = %q", ct)
	}
	if body := resp.Body.String(); len(body) < 4 || body[:4] != "app," {
		t.Errorf("csv body = %q, want an app,... header", body)
	}

	// a bogus specific date is a client error, not a 500
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		"/api/report?date=bogus", nil))
	if resp.Code != http.StatusBadRequest {
		t.Errorf("bogus date = %d, want 400", resp.Code)
	}

	// hour presets: last 1 hour reports hours=1
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		"/api/report?hours=1", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("hours=1 returned %d: %s", resp.Code, resp.Body.String())
	}
	var hourRep Report
	if err := json.Unmarshal(resp.Body.Bytes(), &hourRep); err != nil {
		t.Fatal(err)
	}
	if hourRep.Hours != 1 || hourRep.ScreenTime == nil {
		t.Errorf("hours report = hours %d, missing screen time", hourRep.Hours)
	}

	// out-of-range hours is a client error
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		"/api/report?hours=9999", nil))
	if resp.Code != http.StatusBadRequest {
		t.Errorf("hours=9999 = %d, want 400", resp.Code)
	}

	// a custom since/until range carries the window through
	now = float64(time.Now().UnixNano()) / 1e9
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/report?since=%.0f&until=%.0f", now-1800, now), nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("custom range returned %d: %s", resp.Code, resp.Body.String())
	}
	var rangeRep Report
	if err := json.Unmarshal(resp.Body.Bytes(), &rangeRep); err != nil {
		t.Fatal(err)
	}
	if rangeRep.ScreenTime == nil || len(rangeRep.ScreenTime.Apps) == 0 {
		t.Errorf("custom range screen time = %+v, want the in-window switches", rangeRep.ScreenTime)
	}

	// an inverted range (since >= until) is a client error
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/report?since=%.0f&until=%.0f", now, now-1800), nil))
	if resp.Code != http.StatusBadRequest {
		t.Errorf("inverted range = %d, want 400", resp.Code)
	}
}

func TestScopedUsageKindsAndTrend(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// the flush pipeline must bucket each destination delta once per kind:
	// 'app' totals (from appBatch), 'app_<scope>' per scope, 'domain' external
	net := NewNetState(10)
	net.SetStore(store)
	live := []map[string]any{
		{"pid": 1, "app": "browser", "proto": "tcp", "state": "ESTAB",
			"local_ip": "192.168.1.10", "local_port": 51000,
			"remote_ip": "203.0.113.10", "remote_port": 443},
		{"pid": 1, "app": "browser", "proto": "tcp", "state": "ESTAB",
			"local_ip": "127.0.0.1", "local_port": 51002,
			"remote_ip": "127.0.0.1", "remote_port": 8765},
	}
	net.UpdateConnections(live)
	net.UpdateAppBytes(map[string][2]int64{"browser": {1000, 500}})
	net.UpdateConnBytes(map[string][2]int64{
		ConnBytesKey("tcp", "192.168.1.10:51000", "203.0.113.10:443"): {300, 100},
		ConnBytesKey("tcp", "127.0.0.1:51002", "127.0.0.1:8765"):      {700, 400},
	})
	net.FlushDestinationBytes()

	day := LocalDay(Now())
	trend, err := store.UsageDailyTrend(day, day, "app")
	if err != nil {
		t.Fatal(err)
	}
	if len(trend) != 1 || trend[0].BytesIn != 1000 || trend[0].BytesOut != 500 {
		t.Fatalf("all-scope trend = %+v, want the process totals 1000/500", trend)
	}
	extTrend, err := store.UsageDailyTrend(day, day, "app_external")
	if err != nil {
		t.Fatal(err)
	}
	if len(extTrend) != 1 || extTrend[0].BytesIn != 300 || extTrend[0].BytesOut != 100 {
		t.Fatalf("external trend = %+v, want the socket-attributed 300/100", extTrend)
	}
	loopTrend, err := store.UsageDailyTrend(day, day, "app_loopback")
	if err != nil {
		t.Fatal(err)
	}
	if len(loopTrend) != 1 || loopTrend[0].BytesIn != 700 || loopTrend[0].BytesOut != 400 {
		t.Fatalf("loopback trend = %+v, want 700/400", loopTrend)
	}
	byApp, err := store.UsageDailyKeys("app_loopback", day, day)
	if err != nil {
		t.Fatal(err)
	}
	if len(byApp) != 1 || byApp[0].Key != "browser" || byApp[0].BytesIn != 700 {
		t.Fatalf("loopback by-app = %+v, want browser 700", byApp)
	}
}

func TestProtoSpansScopeResplit(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := Now()
	conn := func(app, rip string, rport any) map[string]any {
		return map[string]any{
			"pid": 7, "app": app, "proto": "tcp", "state": "ESTAB",
			"local_ip": "192.168.1.10", "local_port": 51000,
			"remote_ip": rip, "remote_port": rport,
		}
	}
	// one external TCP lifecycle and one loopback TCP lifecycle
	if err := store.RecordConnectionSnapshot(now-40, []map[string]any{
		conn("browser", "203.0.113.10", 443),
		conn("browser", "127.0.0.1", 8765),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now-20, nil); err != nil {
		t.Fatal(err)
	}

	ext, err := store.ProtoSpans(now-100, "external")
	if err != nil {
		t.Fatal(err)
	}
	if len(ext) != 1 || ext[0].Proto != "TCP" || ext[0].Connections != 1 {
		t.Fatalf("external protos = %+v, want 1 TCP lifecycle", ext)
	}
	loop, err := store.ProtoSpans(now-100, "loopback")
	if err != nil {
		t.Fatal(err)
	}
	if len(loop) != 1 || loop[0].Connections != 1 {
		t.Fatalf("loopback protos = %+v, want 1 lifecycle", loop)
	}
	all, err := store.ProtoSpans(now-100, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Connections != 2 {
		t.Fatalf("all protos = %+v, want both lifecycles merged", all)
	}
	if bad, err := store.ProtoSpans(now-100, "bogus"); err == nil || bad != nil {
		t.Fatalf("bogus scope = %+v, %v; want an error", bad, err)
	}
}

func TestBuildSiteTimeLoopbackNaming(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	net := NewNetState(10)
	ctx := &Ctx{Store: store, Net: net}
	now := Now()
	// wtower listens on 8765; the dashboard client connects in
	net.UpdateConnections([]map[string]any{{
		"pid": 5, "app": "wtower", "proto": "tcp", "state": "LISTEN",
		"local_ip": "127.0.0.1", "local_port": 8765,
	}})
	local := map[string]any{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "127.0.0.1", "local_port": 51002,
		"remote_ip": "127.0.0.1", "remote_port": 8765,
	}
	if err := store.RecordConnectionSnapshot(now-30, []map[string]any{local}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", Scope: "loopback", RemoteIP: "127.0.0.1:8765",
			BytesIn: 4000, BytesOut: 90},
	}, now); err != nil {
		t.Fatal(err)
	}
	sites, err := BuildSiteTime(ctx, now-100, "loopback")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 {
		t.Fatalf("loopback sites = %+v, want 1 row", sites)
	}
	s := sites[0]
	if s.Domain != "wtower:8765" || s.CC != "" || s.BytesIn != 4000 {
		t.Fatalf("loopback site row = %+v, want wtower:8765 with 4000 in", s)
	}
	if len(s.TopApps) != 1 || s.TopApps[0].App != "browser" {
		t.Fatalf("top apps = %+v, want browser", s.TopApps)
	}
}
