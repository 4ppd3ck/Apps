package wtower

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseARPAndMACVendor(t *testing.T) {
	sample := `
? (192.168.1.1) at 24:a4:3c:11:22:33 on en0 ifscope [ethernet]
myhost.local (192.168.1.45) at 3a:11:22:33:44:55 on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
  10.0.0.5              a4-83-e7-01-02-03     dynamic
`
	m := ParseARPTable(sample)
	if m["24:a4:3c:11:22:33"] != "192.168.1.1" {
		t.Errorf("gateway parse failed: %+v", m)
	}
	if m["3a:11:22:33:44:55"] != "192.168.1.45" {
		t.Errorf("randomized mac parse failed: %+v", m)
	}
	if m["a4:83:e7:01:02:03"] != "10.0.0.5" {
		t.Errorf("windows arp parse failed: %+v", m)
	}
	if _, ok := m["ff:ff:ff:ff:ff:ff"]; ok {
		t.Errorf("broadcast MAC should be ignored")
	}

	if LookupMACVendor("a4:83:e7:01:02:03") != "Apple" {
		t.Errorf("expected Apple OUI")
	}
	if !IsRandomizedMAC("3a:11:22:33:44:55") {
		t.Errorf("expected 3a:.. to be randomized MAC")
	}
	if IsRandomizedMAC("24:a4:3c:11:22:33") {
		t.Errorf("expected 24:a4:3c not to be randomized MAC")
	}
}

func TestLANDevicesAPIRenameForgetNoteNew(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)

	now := Now()
	store.mu.Lock()
	_, err := store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES ('24:a4:3c:11:22:33', '192.168.1.1', 'router.local', '', 'Ubiquiti', '', 'gateway', 0, ?, ?)`,
		now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"rename","mac":"24:a4:3c:11:22:33","name":"Main Router"}`); rec.Code != 200 {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"note_new","enabled":true}`); rec.Code != 200 {
		t.Fatalf("note_new = %d %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest("GET", "/api/lan/devices", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/lan/devices = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Devices        []LANDevice `json:"devices"`
		NoteNewDevices bool        `json:"note_new_devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.NoteNewDevices || len(resp.Devices) != 1 || resp.Devices[0].CustomName != "Main Router" {
		t.Fatalf("unexpected GET /api/lan/devices = %+v", resp)
	}

	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"forget","mac":"24:a4:3c:11:22:33"}`); rec.Code != 200 {
		t.Fatalf("forget = %d %s", rec.Code, rec.Body.String())
	}
	devs, _ := ListLANDevices(ctx)
	if len(devs) != 0 {
		t.Fatalf("expected 0 devices after forget, got %d", len(devs))
	}
}

func TestNeighborTableHidden(t *testing.T) {
	if runtime.GOOS != "darwin" {
		// only macOS withholds the table; elsewhere nothing reads as hidden
		if neighborTableHidden(0, 0, 1) {
			t.Error("expected visible on non-darwin")
		}
		return
	}
	// a subnet was swept yet neither source returned a single row
	if !neighborTableHidden(0, 0, 1) {
		t.Error("expected hidden: no neighbor rows on a swept subnet")
	}
	for _, c := range [][3]int{{1, 0, 1}, {0, 1, 1}, {0, 0, 0}} {
		if neighborTableHidden(c[0], c[1], c[2]) {
			t.Errorf("expected visible for arp=%d native=%d subnets=%d", c[0], c[1], c[2])
		}
	}
}

func TestDHCPChaddr(t *testing.T) {
	out := "op = BOOTREPLY\nyiaddr = 192.168.1.6\nchaddr = ee:32:e3:39:12:8b\nsname = \n"
	if got := dhcpChaddr(out); got != "ee:32:e3:39:12:8b" {
		t.Errorf("dhcpChaddr = %q", got)
	}
	if dhcpChaddr("yiaddr = 192.168.1.6\nclient_identifier (uint8_mult): {0x1, 0xee}\n") != "" {
		t.Error("expected no chaddr in a packet without one")
	}
}

func TestWaitLANGrant(t *testing.T) {
	calls := 0
	// the grant lands on the third look
	if !waitLANGrant(func() bool { calls++; return calls == 3 }, time.Millisecond, time.Second) || calls != 3 {
		t.Fatalf("expected the grant on poll 3, got %d polls", calls)
	}
	// never granted: gives up at the timeout instead of polling forever
	start := time.Now()
	if waitLANGrant(func() bool { return false }, 5*time.Millisecond, 30*time.Millisecond) {
		t.Fatal("expected a timeout")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("waited %s past a 30ms timeout", took)
	}
}

func TestLANDevicesAPIReportsMACHidden(t *testing.T) {
	ctx, _ := testCtx(t)
	rec := get(t, NewHandler(ctx), "/api/lan/devices")
	if rec.Code != 200 {
		t.Fatalf("GET /api/lan/devices = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		MACHidden *bool `json:"mac_hidden"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	// always present: the panel keys its Local Network notice off the field
	if resp.MACHidden == nil {
		t.Fatalf("missing mac_hidden in %s", rec.Body.String())
	}
}

func TestLANSnapshotRoundTripAndMerge(t *testing.T) {
	snap := LANSnapshot{
		Neighbors:  map[string]string{"08:63:32:64:87:2c": "192.168.1.1", "56:bf:ae:c9:f3:31": "192.168.1.3"},
		Interfaces: map[string]string{"ee:32:e3:39:12:8b": "192.168.1.6"},
	}
	path := filepath.Join(t.TempDir(), lanHelperSnapshotFile)
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := readLANSnapshot(path)
	if !ok || len(got.Neighbors) != 2 || got.Interfaces["ee:32:e3:39:12:8b"] != "192.168.1.6" {
		t.Fatalf("round trip = %+v ok=%v", got, ok)
	}
	if _, ok := readLANSnapshot(path + ".missing"); ok {
		t.Fatal("a missing answer must not read as one")
	}
	if !waitLANSnapshotFile(path, time.Millisecond) {
		t.Fatal("an existing answer must be seen at once")
	}
	if waitLANSnapshotFile(path+".missing", 20*time.Millisecond) {
		t.Fatal("a missing answer must time out")
	}

	// merged: the table and the host's interfaces come in, rows the scan
	// already has are kept, and the interfaces form the "self" set
	seen := map[string]string{"08:63:32:64:87:2c": "192.168.1.250"}
	selfMACs := map[string]bool{}
	mergeLANSnapshot(seen, selfMACs, got)
	if seen["08:63:32:64:87:2c"] != "192.168.1.250" || seen["56:bf:ae:c9:f3:31"] != "192.168.1.3" ||
		seen["ee:32:e3:39:12:8b"] != "192.168.1.6" || !selfMACs["ee:32:e3:39:12:8b"] || selfMACs["56:bf:ae:c9:f3:31"] {
		t.Fatalf("merge = %v self=%v", seen, selfMACs)
	}
}

func TestLANHelperInfoPlist(t *testing.T) {
	p := lanHelperInfoPlist()
	// the usage description is what lets macOS show its prompt at all; the
	// name and icon are what it shows it for
	for _, want := range []string{
		"<key>CFBundleExecutable</key><string>" + lanHelperExec + "</string>",
		"<key>CFBundleIdentifier</key><string>local.wtower.lan</string>",
		"<key>CFBundleDisplayName</key><string>wTower</string>",
		"<key>CFBundleIconFile</key><string>AppIcon</string>",
		"<key>NSLocalNetworkUsageDescription</key><string>wTower ",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("helper Info.plist lacks %q", want)
		}
	}
}

func TestLANDeviceKeyAcceptsProbeRows(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF":   "aa:bb:cc:dd:ee:ff",
		"ip:192.168.1.20":     "ip:192.168.1.20",
		"ip:not-an-ip":        "",
		"ip:::1":              "", // probe rows are IPv4 only
		"ip:":                 "",
		"ip:192.168.1.20' --": "",
		"ff:ff:ff:ff:ff:ff":   "",
	}
	for in, want := range cases {
		if got := lanDeviceKey(in); got != want {
			t.Errorf("lanDeviceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLANProbeRowRenameForgetAndMerge(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)
	now := Now()
	store.mu.Lock()
	_, err := store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES ('ip:192.168.1.20', '192.168.1.20', 'tv.local', '', '', '', '', 0, ?, ?)`, now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// rename and forget address a probe row by its "ip:" key
	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"rename","mac":"ip:192.168.1.20","name":"Living room TV"}`); rec.Code != 200 {
		t.Fatalf("rename probe row = %d %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"rename","mac":"ip:bogus","name":"x"}`); rec.Code != 400 {
		t.Fatalf("malformed probe key = %d, want 400", rec.Code)
	}

	// a later sighting that does know the hardware address folds the probe
	// row in: one device, keeping the name given to the probe row
	store.mu.Lock()
	_, err = store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES ('24:a4:3c:aa:bb:cc', '192.168.1.20', '', '', '', '', '', 0, ?, ?)`, now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	mergeProbeRow(ctx, "192.168.1.20", "24:a4:3c:aa:bb:cc")
	devs, err := ListLANDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].MAC != "24:a4:3c:aa:bb:cc" || devs[0].CustomName != "Living room TV" {
		t.Fatalf("probe row not merged: %+v", devs)
	}

	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"forget","mac":"24:a4:3c:aa:bb:cc"}`); rec.Code != 200 {
		t.Fatalf("forget = %d %s", rec.Code, rec.Body.String())
	}
	if devs, _ := ListLANDevices(ctx); len(devs) != 0 {
		t.Fatalf("expected 0 devices after forget, got %d", len(devs))
	}
}

func TestLANForgetAndFreshScanSuppression(t *testing.T) {
	ctx, store := testCtx(t)
	now := Now()
	store.mu.Lock()
	for _, r := range []struct{ mac, ip string }{
		{"24:a4:3c:11:22:33", "192.168.1.1"},
		{"ip:192.168.1.20", "192.168.1.20"},
	} {
		_, err := store.db.Exec(
			`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
			 VALUES (?, ?, '', '', '', '', '', 0, ?, ?)`, r.mac, r.ip, now, now)
		if err != nil {
			store.mu.Unlock()
			t.Fatal(err)
		}
	}
	store.mu.Unlock()

	known := forgetLANDevices(ctx)
	if !known["24:a4:3c:11:22:33"] || !known["ip:192.168.1.20"] || len(known) != 2 {
		t.Fatalf("forgetLANDevices lost a key: %v", known)
	}
	if devs, _ := ListLANDevices(ctx); len(devs) != 0 {
		t.Fatalf("expected the list wiped, got %+v", devs)
	}

	// with note-new on, a device the wiped list already held re-records
	// silently — a fresh scan must not re-note everything as new
	recordLANSighting(ctx, "24:a4:3c:11:22:33", "192.168.1.1", "", Now(), true, known)
	assertLANEvents(t, store, 0)
	// a genuinely new device is still noted
	recordLANSighting(ctx, "56:bf:ae:c9:f3:31", "192.168.1.3", "", Now(), true, known)
	assertLANEvents(t, store, 1)
	// an ordinary scan (no wipe) notes as before — the nil set suppresses nothing
	recordLANSighting(ctx, "24:a4:3c:99:99:99", "192.168.1.9", "", Now(), true, nil)
	assertLANEvents(t, store, 2)
}

// lanRowName reads a row's custom name straight from the table ("" when
// the row is gone).
func lanRowName(ctx *Ctx, mac string) string {
	ctx.Store.mu.Lock()
	defer ctx.Store.mu.Unlock()
	var name string
	if err := ctx.Store.db.QueryRow("SELECT custom_name FROM lan_devices WHERE mac = ?", mac).Scan(&name); err != nil {
		return ""
	}
	return name
}

func TestLANNameBook(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)
	const gw, gwIP, other = "24:a4:3c:11:22:33", "192.168.1.1", "56:bf:ae:c9:f3:31"
	now := Now()
	store.mu.Lock()
	_, err := store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES (?, ?, 'router.local', '', 'Ubiquiti', '', 'gateway', 0, ?, ?)`, gw, gwIP, now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	rename := func(mac, name string) {
		t.Helper()
		body := `{"action":"rename","mac":"` + mac + `","name":"` + name + `"}`
		if rec := postJSON(t, handler, "/api/lan/devices", body); rec.Code != 200 {
			t.Fatalf("rename %s = %d %s", mac, rec.Code, rec.Body.String())
		}
	}

	// a rename lands in the name book as well as the row
	rename(gw, "Main Router")
	if lanRowName(ctx, gw) != "Main Router" || lanNames(ctx)[gw] != "Main Router" {
		t.Fatalf("rename: row=%q book=%v", lanRowName(ctx, gw), lanNames(ctx))
	}

	// a Scan that doesn't see the device drops its row; the book keeps the
	// name, and hands it back when the device answers again
	forgetLANDevices(ctx)
	restoreLANNames(ctx, lanNames(ctx))
	recordLANSighting(ctx, other, "192.168.1.3", "", Now(), false, nil)
	restoreLANNames(ctx, lanNames(ctx))
	if lanRowName(ctx, gw) != "" || lanRowName(ctx, other) != "" || lanNames(ctx)[gw] != "Main Router" {
		t.Fatalf("after a scan that missed it: gw=%q other=%q book=%v",
			lanRowName(ctx, gw), lanRowName(ctx, other), lanNames(ctx))
	}
	recordLANSighting(ctx, gw, gwIP, "gateway", Now(), false, nil)
	restoreLANNames(ctx, lanNames(ctx))
	if lanRowName(ctx, gw) != "Main Router" {
		t.Fatalf("the name didn't come back with the device: %q", lanRowName(ctx, gw))
	}

	// renaming back to the host name lets go of it
	rename(gw, "")
	if _, ok := lanNames(ctx)[gw]; ok || lanRowName(ctx, gw) != "" {
		t.Fatalf("an empty rename must clear the name: row=%q book=%v", lanRowName(ctx, gw), lanNames(ctx))
	}

	// so does forget — for good: a later sighting stays unnamed
	rename(gw, "Main Router")
	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"forget","mac":"`+gw+`"}`); rec.Code != 200 {
		t.Fatalf("forget = %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := lanNames(ctx)[gw]; ok {
		t.Fatalf("forget left the name in the book: %v", lanNames(ctx))
	}
	recordLANSighting(ctx, gw, gwIP, "gateway", Now(), false, nil)
	restoreLANNames(ctx, lanNames(ctx))
	if lanRowName(ctx, gw) != "" {
		t.Fatalf("a forgotten device came back named: %q", lanRowName(ctx, gw))
	}

	// a name given to a probe row follows the device to its hardware address
	const probeKey, mac = "ip:192.168.1.20", "24:a4:3c:aa:bb:cc"
	store.mu.Lock()
	_, err = store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES (?, ?, '', '', '', '', '', 0, ?, ?)`, probeKey, "192.168.1.20", now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	rename(probeKey, "Living room TV")
	// ARP reveals the hardware address: the sighting upserts the MAC row and
	// folds the probe row (and its name) into it
	recordLANSighting(ctx, mac, "192.168.1.20", "", Now(), false, nil)
	book := lanNames(ctx)
	if _, ok := book[probeKey]; ok || book[mac] != "Living room TV" || lanRowName(ctx, mac) != "Living room TV" {
		t.Fatalf("the name didn't move with the device: row=%q book=%v", lanRowName(ctx, mac), book)
	}
}

func TestLANPruneDeletesStaleAndKeepsNames(t *testing.T) {
	ctx, _ := testCtx(t)
	handler := NewHandler(ctx)
	const staleMAC, freshMAC = "24:a4:3c:11:22:33", "56:bf:ae:c9:f3:31"
	now := Now()
	recordLANSighting(ctx, staleMAC, "192.168.1.10", "", now-LANDeviceRetention.Seconds()-60, false, nil)
	recordLANSighting(ctx, freshMAC, "192.168.1.20", "", now-60, false, nil)
	if rec := postJSON(t, handler, "/api/lan/devices", `{"action":"rename","mac":"`+staleMAC+`","name":"Old Printer"}`); rec.Code != 200 {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body.String())
	}

	pruneLANDevices(ctx, now-LANDeviceRetention.Seconds())
	devs, err := ListLANDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].MAC != freshMAC {
		t.Fatalf("expected only fresh device after prune, got %+v", devs)
	}
	if lanNames(ctx)[staleMAC] != "Old Printer" {
		t.Fatalf("prune should keep custom name in book, got %v", lanNames(ctx))
	}

	// when the pruned device returns in a later scan, its custom name comes back
	recordLANSighting(ctx, staleMAC, "192.168.1.10", "", now, false, nil)
	restoreLANNames(ctx, lanNames(ctx))
	if lanRowName(ctx, staleMAC) != "Old Printer" {
		t.Fatalf("expected custom name restored after return, got %q", lanRowName(ctx, staleMAC))
	}
}

func assertLANEvents(t *testing.T, store *Store, want int) {
	t.Helper()
	store.mu.Lock()
	var n int
	_ = store.db.QueryRow(`SELECT COUNT(*) FROM events WHERE kind = 'lan_new_device'`).Scan(&n)
	store.mu.Unlock()
	if n != want {
		t.Fatalf("lan_new_device events = %d, want %d", n, want)
	}
}
