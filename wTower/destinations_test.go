package wtower

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func newDestinationTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestDestinationBytesAccumulate(t *testing.T) {
	store := newDestinationTestStore(t)
	now := Now()
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", RemoteIP: "203.0.113.10", BytesIn: 100, BytesOut: 50},
	}, now-20); err != nil {
		t.Fatal(err)
	}
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", RemoteIP: "203.0.113.10", BytesIn: 150, BytesOut: 0},
		{App: "player", RemoteIP: "198.51.100.7", BytesIn: 1},
	}, now); err != nil {
		t.Fatal(err)
	}

	rows, err := store.DestinationBytes(0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d destination rows, want 2", len(rows))
	}
	byKey := map[string]DestinationTraffic{}
	for _, row := range rows {
		byKey[row.App+"\x00"+row.RemoteIP] = row
	}
	browser := byKey["browser\x00203.0.113.10"]
	if browser.BytesIn != 250 || browser.BytesOut != 50 {
		t.Errorf("browser totals = %+v, want in=250 out=50", browser)
	}
	if browser.FirstSeen != now-20 || browser.LastSeen != now {
		t.Errorf("browser window = %+v, want first=%v last=%v", browser, now-20, now)
	}
	if player := byKey["player\x00198.51.100.7"]; player.BytesIn != 1 || player.FirstSeen != now {
		t.Errorf("player row = %+v", player)
	}
}

func TestUpdateConnBytesAccumulatesDestinations(t *testing.T) {
	store := newDestinationTestStore(t)
	net := NewNetState(10)
	net.SetStore(store)

	conn := map[string]any{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51000,
		"remote_ip": "203.0.113.10", "remote_port": 443,
	}
	net.UpdateConnections([]map[string]any{conn})
	key := ConnBytesKey("tcp", "192.168.1.10:51000", "203.0.113.10:443")

	// first sighting: full cumulative counters count as new bytes and the
	// zero lastDestFlush flushes them immediately
	net.UpdateConnBytes(map[string][2]int64{key: {100, 50}})
	// growth on the same socket: only the delta is new; not flushed yet
	net.UpdateConnBytes(map[string][2]int64{key: {250, 50}})
	net.FlushDestinationBytes()

	rows, err := store.DestinationBytes(0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d destination rows, want 1", len(rows))
	}
	row := rows[0]
	if row.App != "browser" || row.RemoteIP != "203.0.113.10" {
		t.Fatalf("destination = %+v", row)
	}
	if row.BytesIn != 250 || row.BytesOut != 50 {
		t.Errorf("totals = %+v, want in=250 out=50", row)
	}
}

func TestDestinationSummaryJoinsSpansAndBytes(t *testing.T) {
	store := newDestinationTestStore(t)
	now := Now()
	browserConn := map[string]any{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51000,
		"remote_ip": "203.0.113.10", "remote_port": 443,
	}
	playerConn := map[string]any{
		"pid": 7, "app": "player", "proto": "tcp", "state": "ESTAB",
		"local_ip": "192.168.1.10", "local_port": 51001,
		"remote_ip": "198.51.100.7", "remote_port": 443,
	}
	for _, snapshot := range []struct {
		ts    float64
		conns []map[string]any
	}{
		{now - 60, []map[string]any{browserConn}},
		{now - 60, []map[string]any{browserConn, playerConn}},
		{now - 30, []map[string]any{browserConn, playerConn}},
	} {
		if err := store.RecordConnectionSnapshot(snapshot.ts, snapshot.conns); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", RemoteIP: "203.0.113.10", BytesIn: 1000, BytesOut: 100},
		{App: "player", RemoteIP: "198.51.100.7", BytesIn: 2000, BytesOut: 2000},
		// no history rows: exercises the span-less path
		{App: "gone", RemoteIP: "192.0.2.55", BytesIn: 5, BytesOut: 6},
	}, now-10); err != nil {
		t.Fatal(err)
	}
	// per-process totals (TCP+UDP): the app view's byte source
	if err := store.AddAppTraffic([]DestinationDelta{
		{App: "browser", BytesIn: 900000, BytesOut: 80000},
	}, now-10); err != nil {
		t.Fatal(err)
	}

	countries, sites, apps, err := destinationSummary(&Ctx{Store: store}, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(countries) != 3 {
		t.Fatalf("got %d country rows, want 3: %+v", len(countries), countries)
	}
	byIP := map[string]IPCountryRow{}
	for _, row := range countries {
		byIP[row.IP] = row
	}
	browser := byIP["203.0.113.10"]
	if browser.Apps == nil || len(browser.Apps) != 1 || browser.Apps[0] != "browser" {
		t.Errorf("browser apps = %v", browser.Apps)
	}
	if browser.Connections != 1 || browser.Open != 1 || browser.Seconds != 30 {
		t.Errorf("browser span = %+v, want 1 conn, open, 30s", browser)
	}
	if browser.BytesIn != 1000 || browser.BytesOut != 100 {
		t.Errorf("browser bytes = %+v", browser)
	}
	if gone := byIP["192.0.2.55"]; gone.BytesIn != 5 || gone.Connections != 0 ||
		gone.LastSeen != now-10 {
		t.Errorf("span-less row = %+v", gone)
	}

	if len(sites) != 3 {
		t.Fatalf("got %d site groups, want 3: %+v", len(sites), sites)
	}
	bySite := map[string]SiteGroup{}
	for _, group := range sites {
		bySite[group.Host] = group
	}
	// rdns does not resolve test addresses, so the domain falls back to the IP
	player := bySite["198.51.100.7"]
	if player.Label != "" || player.IPs != 1 || player.Connections != 1 ||
		player.Seconds != 30 || player.BytesIn != 2000 || player.BytesOut != 2000 {
		t.Errorf("player site group = %+v", player)
	}
	if len(player.IPRows) != 1 || player.IPRows[0].IP != "198.51.100.7" {
		t.Errorf("player ip rows = %+v", player.IPRows)
	}
	if gone := bySite["192.0.2.55"]; gone.BytesIn != 5 || gone.Apps[0] != "gone" {
		t.Errorf("span-less site = %+v", gone)
	}

	if len(apps) != 3 {
		t.Fatalf("got %d app groups, want 3: %+v", len(apps), apps)
	}
	byApp := map[string]AppGroup{}
	for _, group := range apps {
		byApp[group.App] = group
	}
	// the app row prefers per-process totals over socket-attributed bytes
	browserApp := byApp["browser"]
	if browserApp.BytesIn != 900000 || browserApp.BytesOut != 80000 {
		t.Errorf("browser app bytes = %+v, want per-process totals", browserApp)
	}
	if len(browserApp.Sites) != 1 || browserApp.Sites[0].Host != "203.0.113.10" ||
		browserApp.Sites[0].BytesIn != 1000 {
		t.Errorf("browser app sites = %+v", browserApp.Sites)
	}
	if gone := byApp["gone"]; gone.BytesIn != 5 || len(gone.Sites) != 1 {
		t.Errorf("span-less app = %+v", gone)
	}
	// biggest traffic first (per-process totals make browser the top talker)
	if apps[0].App != "browser" {
		t.Errorf("first app = %+v, want browser", apps[0])
	}
}

func TestDomainOfAndSiteLabels(t *testing.T) {
	cases := []struct{ host, domain, label string }{
		{"pnmaaa-bc-in-f1.1e100.net", "1e100.net", "Google / YouTube"},
		{"r5---sn-n8a-g05l.googlevideo.com", "googlevideo.com", "YouTube video"},
		{"lb-140-82-112-22-iad.github.com", "github.com", "GitHub"},
		{"a23-47-100-239.deploy.static.akamaitechnologies.com",
			"akamaitechnologies.com", "Akamai CDN"},
		{"www.bbc.co.uk", "bbc.co.uk", ""},
		{"203.0.113.10", "203.0.113.10", ""},
		{"2001:db8::1", "2001:db8::1", ""},
	}
	for _, tc := range cases {
		domain := domainOf(tc.host)
		if domain != tc.domain {
			t.Errorf("domainOf(%q) = %q, want %q", tc.host, domain, tc.domain)
		}
		if label := siteLabelOf(domain); label != tc.label {
			t.Errorf("siteLabelOf(%q) = %q, want %q", domain, label, tc.label)
		}
	}
}

func TestSplitEndpoint(t *testing.T) {
	cases := []struct{ in, host, port string }{
		{"203.0.113.10:443", "203.0.113.10", "443"},
		{"[2001:db8::1]:443", "2001:db8::1", "443"},
		{"2001:db8::1:443", "2001:db8::1", "443"},
		{"203.0.113.10", "203.0.113.10", ""},
	}
	for _, tc := range cases {
		host, port, err := splitEndpoint(tc.in)
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("splitEndpoint(%q) = %q, %q, %v; want %q, %q", tc.in, host, port, err, tc.host, tc.port)
		}
	}
}

func TestDestinationScopeAccounting(t *testing.T) {
	store := newDestinationTestStore(t)
	net := NewNetState(10)
	net.SetStore(store)

	live := []map[string]any{
		{"pid": 1, "app": "browser", "proto": "tcp", "state": "ESTAB",
			"local_ip": "192.168.1.10", "local_port": 51000,
			"remote_ip": "203.0.113.10", "remote_port": 443},
		{"pid": 1, "app": "browser", "proto": "tcp", "state": "ESTAB",
			"local_ip": "192.168.1.10", "local_port": 51001,
			"remote_ip": "192.168.1.5", "remote_port": 445},
		{"pid": 1, "app": "browser", "proto": "tcp", "state": "ESTAB",
			"local_ip": "127.0.0.1", "local_port": 51002,
			"remote_ip": "127.0.0.1", "remote_port": 8765},
	}
	net.UpdateConnections(live)
	counters := map[string][2]int64{
		ConnBytesKey("tcp", "192.168.1.10:51000", "203.0.113.10:443"): {100, 40},
		ConnBytesKey("tcp", "192.168.1.10:51001", "192.168.1.5:445"):  {70, 30},
		ConnBytesKey("tcp", "127.0.0.1:51002", "127.0.0.1:8765"):      {500, 250},
	}
	net.UpdateConnBytes(counters)
	net.FlushDestinationBytes()

	external, err := store.DestinationBytes(0, "external")
	if err != nil || len(external) != 1 || external[0].RemoteIP != "203.0.113.10" {
		t.Fatalf("external rows = %v, %v", external, err)
	}
	lan, err := store.DestinationBytes(0, "lan")
	if err != nil || len(lan) != 1 || lan[0].RemoteIP != "192.168.1.5" ||
		lan[0].Scope != "lan" || lan[0].BytesIn != 70 {
		t.Fatalf("lan rows = %v, %v", lan, err)
	}
	loop, err := store.DestinationBytes(0, "loopback")
	if err != nil || len(loop) != 1 || loop[0].RemoteIP != "127.0.0.1:8765" ||
		loop[0].Scope != "loopback" || loop[0].BytesIn != 500 {
		t.Fatalf("loopback rows = %v, %v (want endpoint key)", loop, err)
	}
	all, err := store.DestinationBytes(0, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("all rows = %v, %v", all, err)
	}

	// the daily domain rollup must stay external-only: loopback and LAN
	// deltas have no domain and must not leak into it
	domains, err := store.UsageDailyKeys("domain", "2000-01-01", "2999-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].Key != "203.0.113.10" {
		t.Fatalf("domain rollup = %v, want only the external IP", domains)
	}
}

func TestDestinationMigrationBackfillsScope(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "monitor.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `CREATE TABLE destination_traffic (
		app TEXT NOT NULL,
		remote_ip TEXT NOT NULL,
		bytes_in INTEGER NOT NULL DEFAULT 0,
		bytes_out INTEGER NOT NULL DEFAULT 0,
		first_seen REAL NOT NULL,
		last_seen REAL NOT NULL,
		PRIMARY KEY (app, remote_ip)
	); CREATE INDEX idx_destination_traffic_last_seen
		ON destination_traffic (last_seen);`
	if _, err := db.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO destination_traffic VALUES ('old', '203.0.113.9', 12, 6, 1, 2)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("reopen with migration: %v", err)
	}
	defer store.Close()
	rows, err := store.DestinationBytes(0, "external")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].App != "old" || rows[0].Scope != "external" ||
		rows[0].BytesIn != 12 {
		t.Fatalf("migrated rows = %+v, want backfilled external scope", rows)
	}
	// the migrated table accepts new scoped rows (the old PK would collide)
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "old", Scope: "loopback", RemoteIP: "127.0.0.1:8765", BytesIn: 9},
	}, 3); err != nil {
		t.Fatal(err)
	}
	loop, err := store.DestinationBytes(0, "loopback")
	if err != nil || len(loop) != 1 || loop[0].BytesIn != 9 {
		t.Fatalf("post-migration loopback rows = %v, %v", loop, err)
	}
}

func TestDestinationSummaryLoopbackLens(t *testing.T) {
	ctx, store := testCtx(t)
	now := Now()
	// a listener so the loopback endpoint gets named after its process
	ctx.Net.UpdateConnections([]map[string]any{{
		"pid": 5, "app": "wtower", "proto": "tcp", "state": "LISTEN",
		"local_ip": "127.0.0.1", "local_port": 8765,
	}})
	localConn := map[string]any{
		"pid": 42, "app": "browser", "proto": "tcp", "state": "ESTAB",
		"local_ip": "127.0.0.1", "local_port": 51002,
		"remote_ip": "127.0.0.1", "remote_port": 8765,
	}
	if err := store.RecordConnectionSnapshot(now-30, []map[string]any{localConn}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(now, []map[string]any{localConn}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", Scope: "loopback", RemoteIP: "127.0.0.1:8765",
			BytesIn: 400, BytesOut: 90},
	}, now); err != nil {
		t.Fatal(err)
	}

	countries, sites, apps, err := destinationSummary(ctx, 0, "loopback")
	if err != nil {
		t.Fatal(err)
	}
	if len(countries) != 1 {
		t.Fatalf("loopback countries = %+v, want 1", countries)
	}
	row := countries[0]
	if row.IP != "127.0.0.1:8765" || row.Country != "Local" ||
		row.Reverse != "wtower:8765" || row.Connections != 1 ||
		row.BytesIn != 400 {
		t.Fatalf("loopback row = %+v", row)
	}
	if len(sites) != 1 || sites[0].Host != "wtower:8765" {
		t.Fatalf("loopback sites = %+v, want a wtower:8765 group", sites)
	}
	if len(apps) != 1 || apps[0].App != "browser" ||
		apps[0].BytesIn != 400 || apps[0].BytesOut != 90 {
		t.Fatalf("loopback apps = %+v, want socket-attributed bytes", apps)
	}

	// the external lens must not see loopback rows
	extCountries, _, _, err := destinationSummary(ctx, 0, "external")
	if err != nil {
		t.Fatal(err)
	}
	if len(extCountries) != 0 {
		t.Fatalf("external lens leaked loopback rows: %+v", extCountries)
	}
}

func TestDestinationSummaryAllLensLocalSuffix(t *testing.T) {
	ctx, store := testCtx(t)
	now := Now()
	if err := store.AddDestinationBytes([]DestinationDelta{
		{App: "browser", Scope: "external", RemoteIP: "203.0.113.10",
			BytesIn: 1000, BytesOut: 100},
		{App: "browser", Scope: "loopback", RemoteIP: "127.0.0.1:8765",
			BytesIn: 500, BytesOut: 50},
		{App: "browser", Scope: "lan", RemoteIP: "192.168.1.5",
			BytesIn: 300, BytesOut: 30},
	}, now); err != nil {
		t.Fatal(err)
	}
	// process totals span every scope: they stay the All-lens headline
	if err := store.AddAppTraffic([]DestinationDelta{
		{App: "browser", BytesIn: 2000, BytesOut: 200},
	}, now); err != nil {
		t.Fatal(err)
	}
	_, _, apps, err := destinationSummary(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 {
		t.Fatalf("all-lens apps = %+v", apps)
	}
	g := apps[0]
	if g.BytesIn != 2000 || g.BytesOut != 200 {
		t.Errorf("headline bytes = %+v, want per-process totals", g)
	}
	if g.BytesInLocal != 800 || g.BytesOutLocal != 80 {
		t.Errorf("local suffix = %d/%d, want 800/80 (loopback+lan)",
			g.BytesInLocal, g.BytesOutLocal)
	}
}

func TestLoopbackDestKeyUsesListenerSide(t *testing.T) {
	listeners := map[string]string{"9090": "AppDeck", "8765": "wtower"}
	// client side: the remote endpoint carries the service port
	if got := loopbackDestKey("127.0.0.1", 8765, 51002, listeners); got != "127.0.0.1:8765" {
		t.Errorf("client-side key = %q, want 127.0.0.1:8765", got)
	}
	// accept side: the service port is the LOCAL endpoint (the remote is the
	// browser's ephemeral port and must not name the destination)
	if got := loopbackDestKey("127.0.0.1", 56262, 9090, listeners); got != "127.0.0.1:9090" {
		t.Errorf("accept-side key = %q, want 127.0.0.1:9090", got)
	}
	// unknown service: remote endpoint fallback
	if got := loopbackDestKey("127.0.0.1", 63921, 51003, listeners); got != "127.0.0.1:63921" {
		t.Errorf("fallback key = %q, want 127.0.0.1:63921", got)
	}
}
