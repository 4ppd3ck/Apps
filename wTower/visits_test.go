package wtower

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// buildConn is a connection-snapshot row the recorders accept.
func buildConn(app, remoteIP, remotePort string, bytesIn, bytesOut int64) map[string]any {
	conn := map[string]any{
		"app": app, "pid": "42", "proto": "tcp",
		"local_ip": "192.168.1.2", "local_port": "51000",
		"remote_ip": remoteIP, "remote_port": remotePort,
		"state": "ESTABLISHED",
	}
	if bytesIn > 0 || bytesOut > 0 {
		conn["bytes_in"] = bytesIn
		conn["bytes_out"] = bytesOut
	}
	return conn
}

// TestVisitBytesAndSessions walks the whole path: connection snapshots with
// per-socket counters persist per-lifecycle bytes, and BuildVisits merges
// same-site sockets into one visit closed when the NETWORK closes.
func TestVisitBytesAndSessions(t *testing.T) {
	ctx, store := testCtx(t)

	// visit 1: two back-to-back sockets to the same IP (same app),
	// 250/25 bytes total, closed by two missing snapshots. The second
	// socket starts 75s after the first one's last activity: one visit
	// under the 5-minute merge gap, two under a 60s gap.
	t0 := Now() - 3600
	snap := func(ts float64, conns ...map[string]any) {
		if err := store.RecordConnectionSnapshot(ts, conns); err != nil {
			t.Fatal(err)
		}
	}
	snap(t0, buildConn("Browser", "203.0.113.9", "443", 100, 10))
	snap(t0+5, buildConn("Browser", "203.0.113.9", "443", 200, 20))
	snap(t0 + 10) // socket gone
	snap(t0 + 15) // second miss -> ended_at = t0+15
	snap(t0+80, buildConn("Browser", "203.0.113.9", "443", 50, 5))
	snap(t0+85, buildConn("Browser", "203.0.113.9", "443", 50, 5))
	snap(t0 + 90)
	snap(t0 + 95)

	lifecycles, err := store.SiteLifecycles(t0 - 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lifecycles) != 2 {
		t.Fatalf("SiteLifecycles = %d rows, want 2", len(lifecycles))
	}
	if lifecycles[0].BytesIn != 200 || lifecycles[0].BytesOut != 20 {
		t.Fatalf("lifecycle bytes = %d/%d, want 200/20 (socket cumulative)",
			lifecycles[0].BytesIn, lifecycles[0].BytesOut)
	}

	// 5-minute gap: both sockets are one visit, closed by the network
	visits, err := BuildVisits(ctx, t0-10, 300)
	if err != nil {
		t.Fatal(err)
	}
	browser := 0
	for _, v := range visits {
		if v.App != "Browser" {
			continue
		}
		browser++
		if v.Domain != "203.0.113.9" {
			t.Errorf("unresolved IP should be its own domain, got %q", v.Domain)
		}
		if v.Connections != 2 {
			t.Errorf("visit connections = %d, want 2 (merged)", v.Connections)
		}
		if v.Open {
			t.Error("visit must be closed: every socket ended")
		}
		if v.Ended == nil || *v.Ended < t0+90 {
			t.Errorf("visit ended = %v, want the last network close", v.Ended)
		}
		if v.BytesIn != 250 || v.BytesOut != 25 {
			t.Errorf("visit bytes = %d/%d, want 250/25 (sum of lifecycles)",
				v.BytesIn, v.BytesOut)
		}
		if v.Span <= 0 || v.Active <= 0 {
			t.Errorf("span/active = %.1f/%.1f, both must be positive", v.Span, v.Active)
		}
	}
	if browser != 1 {
		t.Fatalf("got %d browser visits, want 1 (merged under the 5 min gap)", browser)
	}

	// a 60-second gap splits the same sockets into two visits: the second
	// socket started 75s after the first one's last network activity
	small, err := BuildVisits(ctx, t0-10, 60)
	if err != nil {
		t.Fatal(err)
	}
	if countVisits(small, "Browser") != 2 {
		t.Fatalf("60s gap should split into 2 visits, got %d", countVisits(small, "Browser"))
	}
}

func countVisits(visits []VisitSession, app string) int {
	n := 0
	for _, v := range visits {
		if v.App == app {
			n++
		}
	}
	return n
}

// TestVisitOpenAndNaming pins the "still open" state and the DNS shield's
// exact naming (the machine asked for the domain, so it wins over rDNS).
func TestVisitOpenAndNaming(t *testing.T) {
	ctx, store := testCtx(t)
	shield := NewDNSShield(ctx)
	shield.SetLogEnabled(true)
	ctx.DNSShield = shield
	shield.recordAnswers(map[string]string{
		"203.0.113.77": "www.youtube.com",
		"203.0.113.78": "cdn.example.net",
	})

	t0 := Now() - 600
	// open visit: youtube's socket stays up through every snapshot
	yt := buildConn("Browser", "203.0.113.77", "443", 500, 50)
	if err := store.RecordConnectionSnapshot(t0, []map[string]any{yt}); err != nil {
		t.Fatal(err)
	}
	// closed visit: example.net, different app; closes after two misses
	if err := store.RecordConnectionSnapshot(t0+10,
		[]map[string]any{yt, buildConn("Updater", "203.0.113.78", "80", 20, 2)}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(t0+20, []map[string]any{yt}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConnectionSnapshot(t0+30, []map[string]any{yt}); err != nil {
		t.Fatal(err)
	}

	visits, err := BuildVisits(ctx, t0-5, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(visits) != 2 {
		t.Fatalf("visits = %d, want 2 (different domains/apps never merge)", len(visits))
	}
	var sawOpen, sawNamed bool
	for _, v := range visits {
		switch {
		case v.Open:
			sawOpen = true
			if v.Domain != "youtube.com" || v.Label != "YouTube" {
				t.Errorf("open visit named %q/%q, want youtube.com/YouTube (shield answer)",
					v.Domain, v.Label)
			}
			if v.Ended != nil {
				t.Errorf("open visit must not carry an end time, got %v", *v.Ended)
			}
		default:
			sawNamed = true
			if v.Domain != "example.net" {
				t.Errorf("closed visit named %q, want example.net", v.Domain)
			}
		}
	}
	if !sawOpen || !sawNamed {
		t.Fatalf("expected one open and one closed visit, got %+v", visits)
	}

	// the answer map is the only naming source here; turning the log off
	// wipes it, and sessions fall back to bare IPs
	shield.SetLogEnabled(false)
	if _, ok := shield.AnswerDomain("203.0.113.77"); ok {
		t.Fatal("answer map must be wiped when the log is disabled")
	}
}

// TestParseDNSAnswers decodes a hand-built upstream response carrying an A
// record (compression pointer in the answer name) and an AAAA record.
func TestParseDNSAnswers(t *testing.T) {
	pkt := []byte{}
	pkt = append(pkt, 0xAB, 0xCD)             // id
	pkt = append(pkt, 0x81, 0x80)             // flags: response, recursion
	pkt = append(pkt, 0x00, 0x01)             // qdcount
	pkt = append(pkt, 0x00, 0x02)             // ancount
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00) // ns/arcount
	// question: www.youtube.com A IN
	for _, label := range []string{"www", "youtube", "com"} {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x01) // QTYPE=A QCLASS=IN
	// answer 1: name = pointer to offset 12, A 300s, 203.0.113.77
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x01) // A IN
	pkt = append(pkt, 0x00, 0x00, 0x01, 0x2C) // ttl 300
	pkt = append(pkt, 0x00, 0x04)
	pkt = append(pkt, 203, 0, 113, 77)
	// answer 2: name = pointer again, AAAA, 2001:db8::1
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = append(pkt, 0x00, 0x1C, 0x00, 0x01) // AAAA IN
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x3C) // ttl 60
	pkt = append(pkt, 0x00, 0x10)
	pkt = append(pkt, 0x20, 0x01, 0x0d, 0xb8) // 2001:db8::
	pkt = append(pkt, make([]byte, 11)...)
	pkt = append(pkt, 0x01) // ...:1

	resolved := parseDNSAnswers(pkt)
	if resolved == nil {
		t.Fatal("parseDNSAnswers returned nil for a valid response")
	}
	if resolved["203.0.113.77"] != "www.youtube.com" {
		t.Fatalf("A answer = %q", resolved["203.0.113.77"])
	}
	if resolved["2001:db8::1"] != "www.youtube.com" {
		t.Fatalf("AAAA answer = %q", resolved["2001:db8::1"])
	}

	// a query-only packet (zero answers) yields nothing
	query := []byte{0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range []string{"www", "youtube", "com"} {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0x00, 0x00, 0x01, 0x00, 0x01)
	if parseDNSAnswers(query) != nil {
		t.Fatal("query-only packets must not yield answers")
	}
}

// TestVisitsEndpoint walks the HTTP surface: parameters validate and a
// recorded visit comes back named and open.
func TestVisitsEndpoint(t *testing.T) {
	ctx, store := testCtx(t)
	handler := NewHandler(ctx)
	if rec := get(t, handler, "/api/visits?hours=bad"); rec.Code == http.StatusOK ||
		!strings.Contains(rec.Body.String(), "invalid hours") {
		t.Fatalf("invalid hours = %d %s, want an error naming the parameter",
			rec.Code, rec.Body.String())
	}
	t0 := Now() - 120
	if err := store.RecordConnectionSnapshot(t0,
		[]map[string]any{buildConn("Browser", "203.0.113.9", "443", 10, 1)}); err != nil {
		t.Fatal(err)
	}
	rec := get(t, handler, "/api/visits?hours=24&gap=300")
	if rec.Code != http.StatusOK {
		t.Fatalf("visits GET = %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Visits []VisitSession `json:"visits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Visits) != 1 {
		t.Fatalf("visits = %d, want 1", len(payload.Visits))
	}
	v := payload.Visits[0]
	if v.App != "Browser" || v.Domain != "203.0.113.9" || !v.Open || v.Connections != 1 {
		t.Fatalf("visit = %+v", v)
	}
}
