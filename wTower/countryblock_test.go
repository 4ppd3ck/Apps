package wtower

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// helperUsableOnHost reports whether a privileged firewall helper answers
// on this machine (what Enforcer.Probe looks for). The deck installs it on
// dev machines, so tests that assume "no privilege" must skip there instead
// of failing on rules that legitimately enforce.
func helperUsableOnHost() bool {
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat(HelperMac); err != nil {
			return false
		}
		rc, out, errOut := Run([]string{"sudo", "-n", HelperMac, "status"}, 10*time.Second)
		out += errOut
		return rc == 0 || strings.Contains(strings.ToLower(out), "no rules")
	case "linux":
		if _, err := os.Stat(HelperLinux); err != nil {
			return false
		}
		rc, out, errOut := Run([]string{"sudo", "-n", HelperLinux, "status"}, 10*time.Second)
		out += errOut
		return rc == 0 || strings.Contains(strings.ToLower(out), "no rules")
	default:
		return false
	}
}

func TestParseCIDRLine(t *testing.T) {
	valid := []string{"203.0.113.0/24", "1.2.3.4/32", " 8.8.8.0/24 "}
	for _, in := range valid {
		if got := ParseCIDRLine(in); got != "8.8.8.0/24" && got != "203.0.113.0/24" && got != "1.2.3.4/32" {
			t.Errorf("ParseCIDRLine(%q) = %q, want the trimmed CIDR", in, got)
		}
	}
	invalid := []string{"", "1.2.3.4", "1.2.3.4/0", "1.2.3.4/33",
		"203.0.113.256/24", "2001:db8::/32", "1.2.3.4/-1", "host.name/24"}
	for _, in := range invalid {
		if got := ParseCIDRLine(in); got != "" {
			t.Errorf("ParseCIDRLine(%q) = %q, want empty", in, got)
		}
	}
}

func TestFilterSafeCIDRs(t *testing.T) {
	got := FilterSafeCIDRs([]string{
		"203.0.113.0/24", // keep
		"127.0.0.0/8",    // loopback
		"10.0.0.0/8",     // private
		"192.168.1.0/24", // private
		"172.16.0.0/12",  // private
		"169.254.0.0/16", // link-local
		"224.0.0.0/4",    // multicast
		"240.0.0.0/4",    // reserved
		"0.0.0.0/8",      // unspecified
		"100.64.0.0/10",  // CGNAT
		"1.2.3.4",        // not a CIDR
		"bogus",          // junk
		"203.0.113.0/24", // duplicate
		"8.8.4.0/24",     // keep
	})
	want := []string{"203.0.113.0/24", "8.8.4.0/24"} // lexically sorted
	if len(got) != len(want) {
		t.Fatalf("FilterSafeCIDRs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("FilterSafeCIDRs = %v, want %v (sorted, deduped)", got, want)
		}
	}
}

func TestChunkCIDRs(t *testing.T) {
	cidrs := []string{"203.0.113.0/24", "8.8.8.0/24", "9.9.9.0/24"}
	// generous budget: everything fits into one chunk
	chunks := ChunkCIDRs(cidrs, 8000, 400)
	if len(chunks) != 1 || len(chunks[0]) != 3 {
		t.Fatalf("ChunkCIDRs generous = %v, want one chunk of 3", chunks)
	}
	// entry cap forces splits
	chunks = ChunkCIDRs(cidrs, 8000, 2)
	if len(chunks) != 2 || len(chunks[0]) != 2 || len(chunks[1]) != 1 {
		t.Fatalf("ChunkCIDRs capped = %v, want 2+1", chunks)
	}
	// char budget forces splits
	chunks = ChunkCIDRs(cidrs, 30, 400)
	if len(chunks) != 2 {
		t.Fatalf("ChunkCIDRs chars = %v, want 2 chunks", chunks)
	}
	joined := 0
	for _, chunk := range chunks {
		size := 0
		for _, c := range chunk {
			size += len(c) + 1
			joined++
		}
		if size-1 > 30 {
			t.Errorf("chunk exceeds char budget: %v", chunk)
		}
	}
	if joined != len(cidrs) {
		t.Errorf("chunking lost entries: %d of %d", joined, len(cidrs))
	}
	if len(ChunkCIDRs(nil, 8000, 400)) != 0 {
		t.Error("ChunkCIDRs(nil) should be empty")
	}
}

func TestCountrySourceCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	seed := map[string]countryEntry{
		"CN": {CC: "CN", CIDRs: []string{"1.2.4.0/24", "10.0.0.0/8",
			"203.0.113.0/24"}, FetchedAt: Now()},
	}
	raw, _ := json.Marshal(countryCacheFile{Countries: seed})
	if err := osWriteCache(dir, raw); err != nil {
		t.Fatal(err)
	}

	cs := NewCountrySource(dir)
	cidrs, ok := cs.Cached("CN")
	if !ok || len(cidrs) != 2 {
		t.Fatalf("Cached(CN) = %v, %v; want 2 (protected filtered)", cidrs, ok)
	}
	if cs.CachedCount("CN") != 2 {
		t.Errorf("CachedCount = %d, want 2", cs.CachedCount("CN"))
	}
	// Ensure serves the fresh cache without touching wGrid (which is not
	// running in the test) and filters protected ranges
	cidrs, err := cs.Ensure("cn") // case-insensitive
	if err != nil {
		t.Fatalf("Ensure with fresh cache: %v", err)
	}
	if len(cidrs) != 2 || cidrs[0] != "1.2.4.0/24" {
		t.Errorf("Ensure = %v, want protected ranges filtered", cidrs)
	}
	if _, ok := cs.Cached("DE"); ok {
		t.Error("Cached(DE) should miss")
	}
	if cs.Status()["available"] != false {
		t.Error("Status should report wGrid down")
	}
}

// fakeWGrid spins up a stub serving wGrid's /api/networks signature
// with one provider, for relocation tests.
func fakeWGrid() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/networks" {
			json.NewEncoder(w).Encode(map[string]any{"providers": []any{
				map[string]any{"name": "country/SG",
					"cidrs": []string{"203.0.113.0/24"}},
			}})
			return
		}
		http.NotFound(w, r)
	}))
}

// deadWGrid returns an address nothing listens on (closed listener) —
// the "wGrid moved away" endpoint the relocation paths start from.
func deadWGrid(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr
}

func TestIsConnRefused(t *testing.T) {
	_, err := net.Dial("tcp", strings.TrimPrefix(deadWGrid(t), "http://"))
	if err == nil {
		t.Skip("something accepted the dial — cannot fabricate a refusal")
	}
	if !isConnRefused(err) {
		t.Errorf("isConnRefused(%v) = false, want true", err)
	}
	if isConnRefused(nil) {
		t.Error("nil should not classify as conn-refused")
	}
	for _, s := range []string{"context deadline exceeded", "wGrid /api/networks -> 503"} {
		if isConnRefused(errors.New(s)) {
			t.Errorf("%q should not classify as conn-refused", s)
		}
	}
}

// TestWGridRelocatesByLauncher pins the primary discovery path: the
// configured endpoint refuses (the launcher reassigned wGrid's port),
// the AppDeck registry knows the new one, and the source moves there,
// persists it, and serves the request from the same call.
func TestWGridRelocatesByLauncher(t *testing.T) {
	ip := fakeWGrid()
	defer ip.Close()
	port, err := strconv.Atoi(strings.TrimPrefix(ip.URL, "http://127.0.0.1:"))
	if err != nil {
		t.Fatal(err)
	}
	launcher := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/apps" {
			json.NewEncoder(w).Encode([]map[string]any{
				{"id": "monitor", "port": 8765, "running": true},
				{"id": "wgrid", "port": port, "running": true},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer launcher.Close()

	dir := t.TempDir()
	cs := NewCountrySource(dir)
	cs.cfgURL = deadWGrid(t)
	cs.base = cs.cfgURL
	cs.launcherURL = launcher.URL
	cs.enumerate = func() []int { return nil } // launcher path, no scan

	cidrs, err := cs.Ensure("SG")
	if err != nil {
		t.Fatalf("Ensure after relocation: %v", err)
	}
	if len(cidrs) != 1 || cidrs[0] != "203.0.113.0/24" {
		t.Errorf("Ensure = %v, want the fake provider's ranges", cidrs)
	}
	if cs.baseURL() != ip.URL {
		t.Errorf("base = %s, want the relocated %s", cs.baseURL(), ip.URL)
	}
	status := cs.Status()
	if status["discovered"] != true || status["url"] != ip.URL {
		t.Errorf("Status = %v, want discovered url=%s", status, ip.URL)
	}
	// the relocated endpoint is persisted for instant restart recovery
	raw, err := os.ReadFile(filepath.Join(dir, "wgrid-endpoint.json"))
	if err != nil {
		t.Fatalf("endpoint file: %v", err)
	}
	var ep wgridEndpoint
	if json.Unmarshal(raw, &ep) != nil || ep.URL != ip.URL {
		t.Errorf("persisted endpoint = %s, want %s", raw, ip.URL)
	}
	// ...and a fresh source picks it up as a candidate without the launcher
	cs2 := NewCountrySource(dir)
	cs2.cache = map[string]countryEntry{} // cold cache: force a fetch
	cs2.cfgURL = deadWGrid(t)
	cs2.base = cs2.cfgURL
	cs2.launcherURL = ""
	cs2.enumerate = func() []int { return nil }
	if _, err := cs2.Ensure("SG"); err != nil {
		t.Errorf("Ensure via persisted endpoint: %v", err)
	}
	if cs2.baseURL() != ip.URL {
		t.Errorf("fresh base = %s, want %s (from endpoint file)", cs2.baseURL(), ip.URL)
	}
}

// TestWGridRelocatesByScan covers the launcher-down fallback: the
// listening-port scan finds wGrid's signature on its new (OS-assigned)
// port and the source relocates there.
func TestWGridRelocatesByScan(t *testing.T) {
	ip := fakeWGrid()
	defer ip.Close()
	port, err := strconv.Atoi(strings.TrimPrefix(ip.URL, "http://127.0.0.1:"))
	if err != nil {
		t.Fatal(err)
	}
	cs := NewCountrySource(t.TempDir())
	cs.cfgURL = deadWGrid(t)
	cs.base = cs.cfgURL
	cs.launcherURL = "" // launcher unreachable: the scan must find it
	cs.enumerate = func() []int { return []int{port} }

	if _, err := cs.Ensure("SG"); err != nil {
		t.Fatalf("Ensure after scan relocation: %v", err)
	}
	if cs.baseURL() != ip.URL {
		t.Errorf("base = %s, want %s (found by scan)", cs.baseURL(), ip.URL)
	}
}

// TestWGridProbeSignature keeps the relocation honest: a local server
// that answers 200 without wGrid's providers key — the launcher itself,
// any other app — is never mistaken for wGrid.
func TestWGridProbeSignature(t *testing.T) {
	ip := fakeWGrid()
	defer ip.Close()
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"apps":[],"status":"ok"}`))
	}))
	defer impostor.Close()
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()

	cs := NewCountrySource(t.TempDir())
	if !cs.probeWGrid(ip.URL) {
		t.Error("probeWGrid(fake wGrid) = false, want true")
	}
	if cs.probeWGrid(impostor.URL) {
		t.Error("200 without providers key must not pass the signature probe")
	}
	if cs.probeWGrid(missing.URL) {
		t.Error("404 must not pass the signature probe")
	}
	if cs.probeWGrid(deadWGrid(t)) {
		t.Error("a dead endpoint must not pass the signature probe")
	}
}

// TestWGridRelocateDisabled pins the hermetic down-path: with discovery
// off (as the no-wGrid test scenarios run), a refusal surfaces exactly
// like before the relocation feature — no probing, no state change.
func TestWGridRelocateDisabled(t *testing.T) {
	dir := t.TempDir()
	cs := NewCountrySource(dir)
	cs.discover = false
	cs.cfgURL = deadWGrid(t)
	cs.base = cs.cfgURL
	cs.launcherURL = ""
	cs.enumerate = func() []int { return nil }

	_, err := cs.EnsureProvider("NoSuchList")
	if err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("EnsureProvider = %v, want the unreachable error", err)
	}
	if cs.baseURL() != cs.cfgURL {
		t.Errorf("base moved to %s with discovery disabled", cs.baseURL())
	}
	if _, err := os.Stat(filepath.Join(dir, "wgrid-endpoint.json")); !os.IsNotExist(err) {
		t.Errorf("endpoint file written with discovery disabled: %v", err)
	}
}

// TestLoopbackURLGate: discovered endpoints must stay on this machine.
func TestLoopbackURLGate(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:9106", "http://127.0.0.1:24512",
		"http://localhost:8770", "http://[::1]:8770",
	} {
		if !isLoopbackURL(u) {
			t.Errorf("isLoopbackURL(%q) = false, want true", u)
		}
	}
	for _, u := range []string{
		"http://203.0.113.10:9106", "http://10.0.0.5:8770", "",
		"http://[fe80::1]:8770", "not a url",
	} {
		if isLoopbackURL(u) {
			t.Errorf("isLoopbackURL(%q) = true, want false", u)
		}
	}
}

func TestBlockAddCountryViaAPI(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cs := NewCountrySource(t.TempDir())
	// wGrid is genuinely down here — keep relocation off so the test
	// never probes (or finds) a real wGrid on this machine
	cs.discover = false
	cs.ownCountryFn = func() (string, error) { return "CN", nil }
	ctx := &Ctx{Store: store, Country: cs}
	ctx.Enforcer = &Enforcer{Ctx: ctx} // mode "" until probed → queued
	handler := NewHandler(ctx)

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/blocks",
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// invalid codes are rejected
	for _, body := range []string{
		`{"action":"add","type":"country","cc":""}`,
		`{"action":"add","type":"country","cc":"C1"}`,
		`{"action":"add","type":"country","cc":"CHN"}`,
	} {
		if rec := post(body); rec.Code != 400 {
			t.Errorf("POST %s -> %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// own-country guardrail: refused without confirmation
	rec := post(`{"action":"add","type":"country","cc":"cn"}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "your own country") {
		t.Errorf("own country without confirm -> %d %s", rec.Code, rec.Body.String())
	}
	// ...accepted with it (wGrid is down here, so the rule lands queued)
	rec = post(`{"action":"add","type":"country","cc":"CN","confirm":true}`)
	if rec.Code != 200 {
		t.Fatalf("own country with confirm -> %d %s", rec.Code, rec.Body.String())
	}
	var added struct {
		OK     bool   `json:"ok"`
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if !added.OK || added.Status != "queued" {
		t.Errorf("add result = %+v, want ok with queued status", added)
	}

	// the stored rule normalizes to upper-case
	rules, err := store.ListBlocks()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListBlocks = %v, %v", rules, err)
	}
	if rules[0].Type != "country" || rules[0].Value != "CN" {
		t.Errorf("stored rule = %s/%s, want country/CN", rules[0].Type, rules[0].Value)
	}

	// GET /api/blocks carries the ipolice status + per-country CIDR counts
	req := httptest.NewRequest(http.MethodGet, "/api/blocks", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	var blocks struct {
		CountryCIDRs map[string]int `json:"country_cidrs"`
		WGrid        map[string]any `json:"wgrid"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &blocks); err != nil {
		t.Fatal(err)
	}
	if blocks.WGrid == nil {
		t.Error("blocks payload missing wgrid status")
	}
	if blocks.CountryCIDRs["CN"] != 0 {
		t.Errorf("country_cidrs[CN] = %d, want 0 (wGrid never answered)",
			blocks.CountryCIDRs["CN"])
	}

	// unknown types stay rejected
	if rec := post(`{"action":"add","type":"subnet","cc":"CN"}`); rec.Code != 400 {
		t.Errorf("unknown type -> %d, want 400", rec.Code)
	}
}

func TestCountryReconcileStaysQueuedWithoutPrivilege(t *testing.T) {
	if helperUsableOnHost() {
		t.Skip("a working firewall helper is installed on this host, so " +
			"rules enforce instead of staying queued — the no-privilege " +
			"expectation only holds on helper-less machines")
	}
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cs := NewCountrySource(t.TempDir())
	cs.discover = false // wGrid down: no relocation probing
	ctx := &Ctx{Store: store, Country: cs}
	ctx.Enforcer = &Enforcer{Ctx: ctx}
	bid, err := store.AddBlock("country", "block", "CN", nil, nil, RuleMeta{})
	if err != nil {
		t.Fatal(err)
	}

	// the test host has no helper installed and is not elevated, so the
	// reconcile must leave the rule queued (never error, never enforced)
	applied, err := ctx.Enforcer.Reconcile()
	if err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Errorf("Reconcile applied %d rules, want 1", applied)
	}
	rule, err := store.GetBlock(bid)
	if err != nil || rule == nil {
		t.Fatalf("GetBlock = %v, %v", rule, err)
	}
	if rule.Status == nil || *rule.Status != "queued" {
		t.Errorf("status = %v, want queued", rule.Status)
	}
	if rule.StatusDetail == nil || *rule.StatusDetail == "" {
		t.Error("status detail should carry the queued reason")
	}

	// unapply without privilege also queues (nothing to remove yet)
	status, _ := ctx.Enforcer.Unapply(rule)
	if status != "queued" {
		t.Errorf("Unapply status = %q, want queued", status)
	}
}

// osWriteCache writes the country cache file in the layout the source expects.
func osWriteCache(dir string, raw []byte) error {
	if err := os.MkdirAll(filepath.Join(dir, "country-cidrs"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "country-cidrs", "index.json"), raw, 0o600)
}

// TestCountrySourceFetchesFromFakewGrid walks the whole data path against
// a stub wGrid: provider missing -> monitor registers the firehol source
// -> refresh -> ranges served -> filtered + cached.
func TestCountrySourceFetchesFromFakewGrid(t *testing.T) {
	sourceAdded := false
	refreshed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/networks":
			providers := []map[string]any{}
			if sourceAdded && refreshed {
				providers = append(providers, map[string]any{
					"name":  "country/SG",
					"cidrs": []string{"8.8.4.0/24", "127.0.0.0/8", "bogus", "203.0.113.0/24"},
				})
			}
			json.NewEncoder(w).Encode(map[string]any{"providers": providers})
		case r.URL.Path == "/api/sources/add":
			var src map[string]any
			if err := json.NewDecoder(r.Body).Decode(&src); err != nil {
				http.Error(w, `{"error":"bad json"}`, 400)
				return
			}
			if src["name"] != "country/SG" {
				http.Error(w, `{"error":"unexpected source"}`, 400)
				return
			}
			if url, _ := src["url"].(string); !strings.HasPrefix(url, "https://") {
				http.Error(w, `{"error":"sources must be https"}`, 400)
				return
			}
			sourceAdded = true
			w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == "/api/refresh":
			refreshed = true
			w.Write([]byte(`{"ok":true}`))
		default:
			http.Error(w, `{"error":"not found"}`, 404)
		}
	}))
	defer srv.Close()

	cs := NewCountrySource(t.TempDir())
	cs.base = srv.URL
	oldGap := countryRetryGap
	countryRetryGap = 20 * time.Millisecond
	defer func() { countryRetryGap = oldGap }()
	cidrs, err := cs.Ensure("SG")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if !sourceAdded || !refreshed {
		t.Errorf("flow incomplete: sourceAdded=%v refreshed=%v", sourceAdded, refreshed)
	}
	if len(cidrs) != 2 || cidrs[0] != "203.0.113.0/24" {
		t.Errorf("Ensure = %v, want protected/junk filtered", cidrs)
	}
	// second Ensure serves the now-stale-free cache without any fetch
	refreshed = false
	if _, err := cs.Ensure("SG"); err != nil || refreshed {
		t.Errorf("fresh cache should not refetch: %v refreshed=%v", err, refreshed)
	}
}

func TestParseIPFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	content := `# comment line
203.0.113.10            # inline comment: single host
203.0.113.0/24
198.51.100.7

10.0.0.0/8              # protected: filtered
127.0.0.1/32            # protected: filtered
not-an-ip
2001:db8::/32           # ipv6: out of scope
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cidrs, err := ParseIPFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"198.51.100.7/32", "203.0.113.0/24", "203.0.113.10/32"}
	if len(cidrs) != len(want) {
		t.Fatalf("ParseIPFile = %v, want %v", cidrs, want)
	}
	for i := range want {
		if cidrs[i] != want[i] {
			t.Errorf("ParseIPFile[%d] = %q, want %q", i, cidrs[i], want[i])
		}
	}
	if _, err := ParseIPFile(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Error("missing file should error")
	}
}

func TestBlockAddListViaAPI(t *testing.T) {
	if helperUsableOnHost() {
		t.Skip("a working firewall helper is installed on this host, so " +
			"rules enforce instead of staying queued — the no-privilege " +
			"expectation only holds on helper-less machines")
	}
	store, err := NewStore(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := &Ctx{Store: store, Country: NewCountrySource(t.TempDir())}
	ctx.Enforcer = &Enforcer{Ctx: ctx}
	handler := NewHandler(ctx)

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/blocks",
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	writeList := func(t *testing.T, content string) string {
		path := filepath.Join(t.TempDir(), "my-blocklist.txt")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// postList marshals the request so Windows backslash paths arrive as
	// valid JSON (a raw "C:\Users" interpolates an invalid \U escape).

	// relative path refused
	if rec := post(`{"action":"add","type":"list","list":"blocklist.txt"}`); rec.Code != 400 {
		t.Errorf("relative path -> %d, want 400", rec.Code)
	}
	// missing file refused
	if rec := post(`{"action":"add","type":"list","list":"/nonexistent/bl.txt"}`); rec.Code != 400 {
		t.Errorf("missing file -> %d, want 400", rec.Code)
	}
	postList := func(list string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"action": "add", "type": "list", "list": list})
		return post(string(body))
	}
	// comments-only file refused with a format pointer
	empty := writeList(t, "# nothing here\n")
	rec := postList(empty)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "no blockable") {
		t.Errorf("empty list -> %d %s", rec.Code, rec.Body.String())
	}
	// valid file queues (no privilege in the test env)
	valid := writeList(t, "203.0.113.10\n198.51.100.0/24 # ok\n")
	rec = postList(valid)
	if rec.Code != 200 {
		t.Fatalf("valid list -> %d %s", rec.Code, rec.Body.String())
	}
	rules, err := store.ListBlocks()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListBlocks = %v, %v", rules, err)
	}
	rule := rules[0]
	if rule.Type != "list" || rule.Value != "my-blocklist" {
		t.Errorf("stored rule = %s/%s, want list/my-blocklist",
			rule.Type, rule.Value)
	}
	if rule.AppPath == nil || *rule.AppPath != valid {
		t.Errorf("stored path = %v, want %s", rule.AppPath, valid)
	}
	if rule.Status == nil || *rule.Status != "queued" {
		t.Errorf("status = %v, want queued", rule.Status)
	}

	// removing the rule unenforces cleanly (queued without privilege)
	status, _ := ctx.Enforcer.Unapply(rule)
	if status != "queued" {
		t.Errorf("Unapply status = %q, want queued (no privilege)", status)
	}
}

// TestProviderCacheRoundTrip guards the provider-key lookup: Cached used to
// run country-code validation over cache keys, so provider names (like
// "MyUpload") never resolved and the dashboard showed 0 ranges.
func TestProviderCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	seed := map[string]countryEntry{
		"MyUpload": {CC: "MyUpload",
			CIDRs:     []string{"203.0.113.0/24", "198.51.100.0/24", "10.0.0.0/8"},
			FetchedAt: Now()},
	}
	raw, _ := json.Marshal(countryCacheFile{Countries: seed})
	if err := osWriteCache(dir, raw); err != nil {
		t.Fatal(err)
	}
	cs := NewCountrySource(dir)
	if cs.CachedCount("MyUpload") != 2 {
		t.Errorf("CachedCount = %d, want 2 (protected filtered)", cs.CachedCount("MyUpload"))
	}
	cidrs, err := cs.EnsureProvider("MyUpload")
	if err != nil {
		t.Fatalf("EnsureProvider: %v", err)
	}
	if len(cidrs) != 2 {
		t.Errorf("EnsureProvider = %v, want 2", cidrs)
	}
	// unknown providers point at wGrid instead of silently queueing —
	// reachable wGrid, missing provider
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"providers": []any{}})
	}))
	defer fake.Close()
	cs2 := NewCountrySource(t.TempDir())
	cs2.base = fake.URL
	_, err2 := cs2.EnsureProvider("NoSuchList")
	if err2 == nil || !strings.Contains(err2.Error(), "add it in wGrid first") {
		t.Errorf("EnsureProvider(unknown) = %v, want an add-it-in-wGrid hint", err2)
	}
}
