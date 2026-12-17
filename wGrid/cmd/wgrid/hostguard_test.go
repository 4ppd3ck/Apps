package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func serveReq(t *testing.T, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// The Origin header is attacker-chosen, so a bare non-loopback IP must not
// pass it the way an IP-literal Host does — otherwise a page on
// http://192.168.1.50 could POST here whenever Sec-Fetch-Site is absent.
func TestHostGuardOrigin(t *testing.T) {
	tests := []struct {
		name, bind, host, origin, fetchSite string
		want                                int
	}{
		{"sibling app on another loopback port", "127.0.0.1", "127.0.0.1:8768", "http://127.0.0.1:9123", "", 200},
		{"localhost origin", "127.0.0.1", "127.0.0.1:8768", "http://localhost:9123", "", 200},
		{"IPv6 loopback origin", "127.0.0.1", "127.0.0.1:8768", "http://[::1]:9123", "", 200},
		{"LAN IP origin, no Sec-Fetch-Site", "127.0.0.1", "127.0.0.1:8768", "http://192.168.1.50", "", 403},
		{"LAN IP origin on another port", "127.0.0.1", "127.0.0.1:8768", "http://192.168.1.50:3000", "", 403},
		{"public IP origin", "127.0.0.1", "127.0.0.1:8768", "http://203.0.113.9", "", 403},
		{"opaque origin", "127.0.0.1", "127.0.0.1:8768", "null", "", 403},
		{"rebound domain origin", "127.0.0.1", "127.0.0.1:8768", "http://evil.example:8768", "", 403},
		{"loopback origin but cross-site fetch", "127.0.0.1", "127.0.0.1:8768", "http://127.0.0.1:9123", "cross-site", 403},
		{"widened bind: own UI is same-origin", "0.0.0.0", "192.168.1.50:8768", "http://192.168.1.50:8768", "", 200},
		{"widened bind: page on another LAN port", "0.0.0.0", "192.168.1.50:8768", "http://192.168.1.50:3000", "", 403},
		{"widened bind: another LAN host", "0.0.0.0", "192.168.1.50:8768", "http://192.168.1.51:8768", "", 403},
		{"widened bind: loopback sibling", "0.0.0.0", "192.168.1.50:8768", "http://127.0.0.1:9123", "", 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://"+tt.host+"/api/refresh", nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.fetchSite)
			}
			if got := serveReq(t, hostGuard(tt.bind, nextOK()), req).Code; got != tt.want {
				t.Errorf("POST Host=%q Origin=%q Sec-Fetch-Site=%q: got %d, want %d",
					tt.host, tt.origin, tt.fetchSite, got, tt.want)
			}
		})
	}
}

func TestHostGuardHostHeader(t *testing.T) {
	tests := []struct {
		name, bind, host string
		want             int
	}{
		{"loopback", "127.0.0.1", "127.0.0.1:8768", 200},
		{"localhost", "127.0.0.1", "localhost:8768", 200},
		{"IPv6 loopback", "127.0.0.1", "[::1]:8768", 200},
		{"the bind host itself", "192.168.1.50", "192.168.1.50:8768", 200},
		{"rebound domain is refused", "127.0.0.1", "evil.example:8768", 403},
		{"plain domain is refused", "127.0.0.1", "example.com", 403},
		{"LAN address on a widened bind", "0.0.0.0", "192.168.1.50:8768", 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://"+tt.host+"/", nil)
			if got := serveReq(t, hostGuard(tt.bind, nextOK()), req).Code; got != tt.want {
				t.Errorf("GET Host=%q bind=%q: got %d, want %d", tt.host, tt.bind, got, tt.want)
			}
		})
	}
}

// Only state-changing methods are origin-checked; a GET cannot do harm and
// sibling apps fetch across ports freely.
func TestHostGuardGETIsNotOriginChecked(t *testing.T) {
	req := httptest.NewRequest("GET", "http://127.0.0.1:8768/api/status", nil)
	req.Header.Set("Origin", "http://192.168.1.50")
	if got := serveReq(t, hostGuard("127.0.0.1", nextOK()), req).Code; got != 200 {
		t.Errorf("GET with foreign Origin: got %d, want 200", got)
	}
}

func nextOK() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

// When APPDECK_TOKEN is set, /api/ requests from non-loopback callers must
// carry it; loopback callers and OPTIONS are exempt.
func TestTokenFence(t *testing.T) {
	probe := func(remoteAddr, header, method, path string) int {
		h := tokenFence("sekrit", nextOK())
		req := httptest.NewRequest(method, "http://127.0.0.1:8768"+path, nil)
		req.RemoteAddr = remoteAddr
		if header != "" {
			req.Header.Set("X-AppDeck-Token", header)
		}
		return serveReq(t, h, req).Code
	}
	nonLoopback := "192.0.2.1:4444"
	loopback := "127.0.0.1:5555"

	if got := probe(nonLoopback, "", "POST", "/api/refresh"); got != http.StatusUnauthorized {
		t.Errorf("non-loopback POST without token: got %d, want 401", got)
	}
	if got := probe(nonLoopback, "sekrit", "POST", "/api/refresh"); got != http.StatusOK {
		t.Errorf("non-loopback POST with token: got %d, want 200", got)
	}
	if got := probe(nonLoopback, "wrong", "POST", "/api/refresh"); got != http.StatusUnauthorized {
		t.Errorf("non-loopback POST with wrong token: got %d, want 401", got)
	}
	if got := probe(loopback, "", "POST", "/api/refresh"); got != http.StatusOK {
		t.Errorf("loopback POST without token: got %d, want 200 (exempt)", got)
	}
	if got := probe(nonLoopback, "", "OPTIONS", "/api/refresh"); got != http.StatusOK {
		t.Errorf("OPTIONS preflight: got %d, want 200 (exempt)", got)
	}
	if got := probe(nonLoopback, "", "GET", "/api/status"); got != http.StatusOK {
		t.Errorf("non-loopback GET: got %d, want 200 (fence covers /api/ mutations only here)", got)
	}
}
