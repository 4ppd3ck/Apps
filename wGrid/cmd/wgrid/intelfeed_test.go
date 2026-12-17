package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- feed format parsing ----------

func TestParseFeedColumn(t *testing.T) {
	tests := []struct {
		name   string
		format string
		raw    string
		column string
		want   []string
	}{
		{"goog", "goog", `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24","ipv6Prefix":"2001:4860::/32"},{"ipv4Prefix":"8.8.4.0/24"}]}`, "", []string{"8.8.8.0/24", "2001:4860::/32", "8.8.4.0/24"}},
		{"text strips comments and blanks", "text", "# comment\n1.1.1.0/24\n\n  \n2.2.2.2/32\n", "", []string{"1.1.1.0/24", "2.2.2.2/32"}},
		{"text BOM", "text", "\xef\xbb\xbf3.3.3.0/24\n", "", []string{"3.3.3.0/24"}},
		{"aws v4+v6", "aws", `{"prefixes":[{"ip_prefix":"13.32.0.0/15"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/24"}]}`, "", []string{"13.32.0.0/15", "2600:1f00::/24"}},
		{"csv by header name", "csv", "region,network\nus,4.4.4.0/24\neu,5.5.5.0/24\n", "network", []string{"4.4.4.0/24", "5.5.5.0/24"}},
		{"csv by 1-based index", "csv", "a1,9.9.9.0/24,x\n", "2", []string{"9.9.9.0/24"}},
		{"csv auto header", "csv", "ip_range,owner\n6.6.6.0/24,acme\n", "", []string{"6.6.6.0/24"}},
		{"csv skips comment rows", "csv", "# lead comment\nnet\n7.7.7.0/24\n", "net", []string{"7.7.7.0/24"}},
		{"ms365 normalizes bare ips", "ms365", `[{"ips":["72.16.0.1","20.20.20.0/24","junk"]}]`, "", []string{"72.16.0.1/32", "20.20.20.0/24"}},
		{"github-meta keeps string arrays", "github-meta", `{"git":["140.82.112.0/20"],"hooks":"x","verifiable_password_authentication":true,"web":["185.199.108.153/32"]}`, "", []string{"140.82.112.0/20", "185.199.108.153/32"}},
		{"fastly", "fastly", `{"addresses":["23.235.32.0/20"],"ipv6":["2a04:fa00::/24"]}`, "", []string{"23.235.32.0/20", "2a04:fa00::/24"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseFeedColumn(tt.format, []byte(tt.raw), tt.column)
			if err != nil {
				t.Fatalf("ParseFeedColumn(%q): %v", tt.format, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("entry %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
	// failures
	if _, err := ParseFeedColumn("nope", []byte("x"), ""); err == nil {
		t.Error("unknown format: want an error")
	}
	if _, err := ParseFeedColumn("csv", []byte("a,b\n1,2\n"), "99"); err == nil {
		t.Error("csv column out of range: want an error")
	}
	if _, err := ParseFeedColumn("goog", []byte("not json"), ""); err == nil {
		t.Error("broken json: want an error")
	}
}

func TestNormalizeNet(t *testing.T) {
	if got, ok := normalizeNet(" 1.2.3.4 "); !ok || got != "1.2.3.4/32" {
		t.Errorf("bare v4 = %q %v, want 1.2.3.4/32", got, ok)
	}
	if got, ok := normalizeNet("::1"); !ok || got != "::1/128" {
		t.Errorf("bare v6 = %q %v, want ::1/128", got, ok)
	}
	if _, ok := normalizeNet("10.0.0.0/8"); !ok {
		t.Error("cidr rejected")
	}
	for _, bad := range []string{"", "junk", "1.2.3.4/99", "10.0.0.0/8/9"} {
		if _, ok := normalizeNet(bad); ok {
			t.Errorf("normalizeNet(%q) accepted", bad)
		}
	}
}

// ---------- lookup determinism ----------

// Overlapping providers must resolve deterministically: the most specific
// network wins, not whichever map iteration happens to run first.
func TestLookupLongestPrefixWins(t *testing.T) {
	it := NewIntelFeed(t.TempDir(), time.Hour)
	it.mu.Lock()
	it.nets = map[string][]*net.IPNet{
		"Wide":   {mustNet("10.0.0.0/8")},
		"Narrow": {mustNet("10.1.0.0/16")},
		"Same":   {mustNet("10.1.0.0/16")}, // tie with Narrow: alphabetical
	}
	it.mu.Unlock()
	for ip, want := range map[string]string{"10.2.0.0": "Wide", "10.1.2.3": "Narrow"} {
		if got, ok := it.Lookup(ip); !ok || got != want {
			t.Errorf("Lookup(%s) = %q %v, want %q", ip, got, ok, want)
		}
	}
	// the tie must resolve the same way on every run
	for i := 0; i < 50; i++ {
		if got, _ := it.Lookup("10.1.0.1"); got != "Narrow" {
			t.Fatalf("tie flipped to %q on run %d", got, i)
		}
	}
	if _, ok := it.Lookup("192.0.2.1"); ok {
		t.Error("unknown ip matched")
	}
	if _, ok := it.Lookup("not-an-ip"); ok {
		t.Error("junk ip matched")
	}
}

func mustNet(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

// ---------- Refresh: healthy + failing + 304 + fallback ----------

func feedWithSources(dataDir string, srcs ...Source) *IntelFeed {
	it := NewIntelFeed(dataDir, time.Hour)
	it.sources = srcs
	return it
}

func textServer(t *testing.T, status func(*http.Request) (int, string, http.Header)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, body, hdr := status(r)
		for k, vs := range hdr {
			w.Header()[k] = vs
		}
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// providerNamed returns the provider with that name (Refresh always appends
// the bundled seeds, so caches must be searched, not indexed).
func providerNamed(t *testing.T, cs []Provider, name string) Provider {
	t.Helper()
	for _, p := range cs {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no provider named %q in %+v", name, cs)
	return Provider{}
}

func TestRefreshMergesHealthyWithFailing(t *testing.T) {
	good := textServer(t, func(*http.Request) (int, string, http.Header) {
		return 200, "10.0.0.0/8\n", nil
	})
	bad := textServer(t, func(*http.Request) (int, string, http.Header) {
		return 500, "boom", nil
	})
	it := feedWithSources(t.TempDir(),
		Source{Name: "Multi", URL: good.URL, Format: "text"},
		Source{Name: "Multi", URL: bad.URL, Format: "text"},
	)
	it.Refresh()
	p := providerNamed(t, it.Cache().Providers, "Multi")
	if len(p.Cidrs) != 1 || p.Cidrs[0] != "10.0.0.0/8" {
		t.Errorf("cidrs = %v, want the healthy source's data", p.Cidrs)
	}
	// a partially healthy provider carries no provider-level error (only the
	// all-failed case does), but the failing source is named in cache errors
	if errs := it.Cache().Errors; len(errs) == 0 || !strings.Contains(errs["Multi "+bad.URL], "500") {
		t.Errorf("cache errors = %v, want the failing source's HTTP 500", errs)
	}

	// now the healthy source dies too: the provider keeps its previous
	// networks and reports both failures instead of going dark
	it.sources = []Source{{Name: "Multi", URL: bad.URL, Format: "text"}}
	it.Refresh()
	p = providerNamed(t, it.Cache().Providers, "Multi")
	if len(p.Cidrs) != 1 || p.Cidrs[0] != "10.0.0.0/8" {
		t.Errorf("fallback cidrs = %v, want the previous data kept", p.Cidrs)
	}
	if p.Error == "" {
		t.Error("all-sources-failed refresh did not record an error")
	}
}

func TestRefresh304KeepsData(t *testing.T) {
	const etag = `"v1"`
	var hits int
	srv := textServer(t, func(r *http.Request) (int, string, http.Header) {
		if r.Header.Get("If-None-Match") == etag {
			return http.StatusNotModified, "", nil
		}
		hits++
		return 200, "10.0.0.0/8\n10.1.0.0/16\n", http.Header{"ETag": []string{etag}}
	})
	it := feedWithSources(t.TempDir(), Source{Name: "Cond", URL: srv.URL, Format: "text"})

	it.Refresh()
	if hits != 1 {
		t.Fatalf("first refresh hit the server %d times, want 1", hits)
	}
	it.Refresh() // must send If-None-Match and get 304
	it.Refresh()
	if hits != 1 {
		t.Errorf("server hit %d times across three refreshes, want 1 (304s thereafter)", hits)
	}
	provs := it.Cache().Providers
	p := providerNamed(t, provs, "Cond")
	if len(p.Cidrs) != 2 || p.Error != "" {
		t.Errorf("after 304: %+v, want both cidrs and no error", p)
	}
	// validators survive a restart via cache.json
	it2 := NewIntelFeed(it.dataDir, time.Hour)
	if !it2.loadCache() {
		t.Fatal("cached cache.json did not load")
	}
	it2.mu.Lock()
	stored := it2.cache.ETags
	it2.mu.Unlock()
	if len(stored) != 1 {
		t.Errorf("persisted etags = %v, want the one validator", stored)
	}
}

// ---------- cache persistence ----------

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	if err := writeFileAtomic(dir, "f.json", []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "f.json"))
	if err != nil || string(raw) != `{"a":1}` {
		t.Fatalf("read back %q %v", raw, err)
	}
	// concurrent writers leave a valid file and no .tmp litter
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := writeFileAtomic(dir, "shared.json", []byte(fmt.Sprintf(`{"i":%d}`, i))); err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	raw, err = os.ReadFile(filepath.Join(dir, "shared.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[0] != '{' {
		t.Errorf("shared.json torn: %q", raw)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

func TestFeedKindThreatVsProvider(t *testing.T) {
	if err := validateSource(Source{Name: "BadKind", Format: "text", URL: "https://example.com/list.txt", Kind: "bogus"}); err == nil {
		t.Fatal("expected error for unknown kind")
	}
	if err := validateSource(Source{Name: "ThreatList", Format: "text", URL: "https://example.com/c2.txt", Kind: "threat"}); err != nil {
		t.Fatalf("unexpected validation error for threat kind: %v", err)
	}

	it := &IntelFeed{
		cache: Cache{
			Providers: []Provider{
				{Name: "CloudProvider", Kind: "provider", Cidrs: []string{"198.51.100.0/24"}},
				{Name: "C2Feed", Kind: "threat", Cidrs: []string{"198.51.100.42/32", "203.0.113.0/24"}},
			},
		},
	}
	it.rebuildNetsLocked()

	p, k, ok := it.LookupKind("198.51.100.5")
	if !ok || p != "CloudProvider" || k != "provider" {
		t.Fatalf("LookupKind(198.51.100.5) = %q, %q, %v; want CloudProvider, provider, true", p, k, ok)
	}
	p, k, ok = it.LookupKind("198.51.100.42")
	if !ok || p != "C2Feed" || k != "threat" {
		t.Fatalf("LookupKind(198.51.100.42) = %q, %q, %v; want C2Feed, threat, true", p, k, ok)
	}
	if gotP, gotOK := it.Lookup("203.0.113.9"); !gotOK || gotP != "C2Feed" {
		t.Fatalf("Lookup(203.0.113.9) = %q, %v; want C2Feed, true", gotP, gotOK)
	}
}
