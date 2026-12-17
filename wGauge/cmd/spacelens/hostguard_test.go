package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func serve(t *testing.T, h http.Handler, method, url string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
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
		{"sibling app on another loopback port", "127.0.0.1", "127.0.0.1:8767", "http://127.0.0.1:9123", "", 200},
		{"localhost origin", "127.0.0.1", "127.0.0.1:8767", "http://localhost:9123", "", 200},
		{"IPv6 loopback origin", "127.0.0.1", "127.0.0.1:8767", "http://[::1]:9123", "", 200},
		{"LAN IP origin, no Sec-Fetch-Site", "127.0.0.1", "127.0.0.1:8767", "http://192.168.1.50", "", 403},
		{"LAN IP origin on another port", "127.0.0.1", "127.0.0.1:8767", "http://192.168.1.50:3000", "", 403},
		{"public IP origin", "127.0.0.1", "127.0.0.1:8767", "http://203.0.113.9", "", 403},
		{"opaque origin", "127.0.0.1", "127.0.0.1:8767", "null", "", 403},
		{"rebound domain origin", "127.0.0.1", "127.0.0.1:8767", "http://evil.example:8767", "", 403},
		{"loopback origin but cross-site fetch", "127.0.0.1", "127.0.0.1:8767", "http://127.0.0.1:9123", "cross-site", 403},

		// a widened bind keeps working: the app's own UI and loopback siblings
		// pass, other LAN pages do not
		{"widened bind: own UI is same-origin", "0.0.0.0", "192.168.1.50:8767", "http://192.168.1.50:8767", "", 200},
		{"widened bind: page on another LAN port", "0.0.0.0", "192.168.1.50:8767", "http://192.168.1.50:3000", "", 403},
		{"widened bind: another LAN host", "0.0.0.0", "192.168.1.50:8767", "http://192.168.1.51:8767", "", 403},
		{"widened bind: loopback sibling", "0.0.0.0", "192.168.1.50:8767", "http://127.0.0.1:9123", "", 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hdr := map[string]string{}
			if tt.origin != "" {
				hdr["Origin"] = tt.origin
			}
			if tt.fetchSite != "" {
				hdr["Sec-Fetch-Site"] = tt.fetchSite
			}
			rec := serve(t, hostGuard(tt.bind, okHandler()), "POST", "http://"+tt.host+"/api/scan", hdr)
			if rec.Code != tt.want {
				t.Errorf("POST Host=%q Origin=%q Sec-Fetch-Site=%q: got %d, want %d",
					tt.host, tt.origin, tt.fetchSite, rec.Code, tt.want)
			}
		})
	}
}

func TestHostGuardHostHeader(t *testing.T) {
	tests := []struct {
		name, bind, host string
		want             int
	}{
		{"loopback", "127.0.0.1", "127.0.0.1:8767", 200},
		{"localhost", "127.0.0.1", "localhost:8767", 200},
		{"IPv6 loopback", "127.0.0.1", "[::1]:8767", 200},
		{"the bind host itself", "192.168.1.50", "192.168.1.50:8767", 200},
		{"rebound domain is refused", "127.0.0.1", "evil.example:8767", 403},
		{"plain domain is refused", "127.0.0.1", "example.com", 403},
		// the Host header is browser-set, so an IP literal is trusted here
		{"LAN address on a widened bind", "0.0.0.0", "192.168.1.50:8767", 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(t, hostGuard(tt.bind, okHandler()), "GET", "http://"+tt.host+"/", nil)
			if rec.Code != tt.want {
				t.Errorf("GET Host=%q bind=%q: got %d, want %d", tt.host, tt.bind, rec.Code, tt.want)
			}
		})
	}
}

// Only state-changing methods are origin-checked; a GET cannot do harm and
// sibling apps fetch across ports freely.
func TestHostGuardGETIsNotOriginChecked(t *testing.T) {
	rec := serve(t, hostGuard("127.0.0.1", okHandler()), "GET", "http://127.0.0.1:8767/api/status",
		map[string]string{"Origin": "http://192.168.1.50"})
	if rec.Code != 200 {
		t.Errorf("GET with foreign Origin: got %d, want 200", rec.Code)
	}
}
