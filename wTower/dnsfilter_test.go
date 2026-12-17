package wtower

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseDomainLine(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"ads.example.com", "ads.example.com", true},
		{"0.0.0.0 ads.example.com", "ads.example.com", true}, // HOSTS format
		{"127.0.0.1 tracker.example.net", "tracker.example.net", true},
		{"  0.0.0.0  doubleclick.net  ", "doubleclick.net", true},
		{"# comment", "", false},
		{"0.0.0.0 # comment only after ip", "", false},
		{"", "", false},
		{"localhost", "", false},                       // must never be blocked
		{"0.0.0.0 localhost", "", false},               // hosts files carry this
		{"0.0.0.0 0.0.0.0", "", false},                 // junk self-reference
		{"0.0.0.0 192.0.2.55", "", false},              // IP literals are not domains
		{"*.doubleclick.net", "doubleclick.net", true}, // wildcard stripped
		{"NOT-VALID..com", "", false},
		{"bad!chars.example.com", "", false},
		{"0.0.0.0 mybox.local", "", false}, // mDNS namespace stays usable
	}
	for _, c := range cases {
		got, ok := parseDomainLine(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("parseDomainLine(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func testQuery(t *testing.T, name string) []byte {
	t.Helper()
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1234)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT
	for _, label := range splitName(name) {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	pkt = append(pkt, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	return pkt
}

func splitName(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				out = append(out, name[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestParseQuestion(t *testing.T) {
	pkt := testQuery(t, "Ads.Example.COM.")
	q, ok := parseQuestion(pkt)
	if !ok {
		t.Fatal("parseQuestion failed on a well-formed query")
	}
	if q.id != 0x1234 || !q.rd || q.name != "ads.example.com" {
		t.Errorf("parsed query = id %#x rd %v name %q", q.id, q.rd, q.name)
	}
	if q.qStart != 12 || q.qEnd != len(pkt) {
		t.Errorf("question span = %d..%d, want 12..%d", q.qStart, q.qEnd, len(pkt))
	}
	// a reply built from the query must carry the id, QR|RA|NXDOMAIN and the
	// original question verbatim
	resp := nxdomainResponse(q)
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Error("reply id mismatch")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x0080 == 0 || flags&0xF != 3 {
		t.Errorf("reply flags = %#04x, want QR|RA with rcode 3", flags)
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 {
		t.Error("reply QDCOUNT != 1")
	}
	if string(resp[12:]) != string(pkt[12:]) {
		t.Error("reply question section differs from the query's")
	}
}

func newTestShield(t *testing.T) *DNSShield {
	t.Helper()
	dir := t.TempDir()
	cfg := &Config{Path: filepath.Join(dir, "config.json"), Data: map[string]any{}}
	return NewDNSShield(&Ctx{Cfg: cfg})
}

func writeDNSList(t *testing.T, d *DNSShield, name, body string) {
	t.Helper()
	dir := d.listsDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClassifySuffixAndAllowWins(t *testing.T) {
	d := newTestShield(t)
	writeDNSList(t, d, "ads.txt", "example.com\ndoubleclick.net\n")
	writeDNSList(t, d, "allow-mine.txt", "docs.example.com\n")
	d.Reload()

	if allowed, blocked := d.classify("ads.example.com"); !blocked || allowed {
		t.Error("subdomain of a blocked name must be blocked")
	}
	if _, blocked := d.classify("example.com"); !blocked {
		t.Error("exact blocklist hit must block")
	}
	if allowed, blocked := d.classify("docs.example.com"); !allowed || blocked {
		t.Error("allowlist hit must win over a parent blocklist entry")
	}
	if allowed, blocked := d.classify("other.org"); allowed || blocked {
		t.Error("unlisted name must pass through")
	}
	// a deeper allow carves out only its own subtree
	if _, blocked := d.classify("api.example.com"); !blocked {
		t.Error("sibling of an allowlisted name stays blocked")
	}
}

// End-to-end: a fake upstream, a blocked name answered locally with
// NXDOMAIN, a live name relayed from the upstream, an allowlist exception
// carved out of a blocked parent, and TCP serving.
func TestDNSShieldEndToEnd(t *testing.T) {
	// fake upstream: answers every A query with 198.51.100.7
	upAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	up, err := net.ListenUDP("udp4", upAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := up.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := make([]byte, len(buf[:n])+16)
			copy(resp, buf[:n])
			flags := binary.BigEndian.Uint16(resp[2:4])
			binary.BigEndian.PutUint16(resp[2:4], flags|0x8000|0x0080) // QR|RA
			binary.BigEndian.PutUint16(resp[6:8], 1)                   // ANCOUNT
			off := len(buf[:n])
			resp[off] = 0xC0 // pointer to the question's name at offset 12
			resp[off+1] = 12
			resp[off+2], resp[off+3] = 0, 1 // TYPE A
			resp[off+4], resp[off+5] = 0, 1 // CLASS IN
			resp[off+6], resp[off+7], resp[off+8], resp[off+9] = 0, 0, 0, 30
			resp[off+10], resp[off+11] = 0, 4 // RDLENGTH
			copy(resp[off+12:], net.IPv4(198, 51, 100, 7).To4())
			up.WriteToUDP(resp, from)
		}
	}()

	d := newTestShield(t)
	d.ctx.Cfg.Data["dns_port"] = 0 // ephemeral: parallel-test safe
	_, upPort, _ := net.SplitHostPort(up.LocalAddr().String())
	d.ctx.Cfg.Data["dns_upstreams"] = "127.0.0.1:" + upPort
	writeDNSList(t, d, "ads.txt", "doubleclick.net\nexample.com\n")
	writeDNSList(t, d, "allow-mine.txt", "docs.example.com\n")
	if err := d.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer d.Stop()

	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: d.port})
	if err != nil {
		t.Fatal(err)
	}

	// blocked: NXDOMAIN built locally (the fake upstream is never consulted)
	c.Write(testQuery(t, "ads.doubleclick.net"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, _ := c.Read(buf)
	if n < 12 || binary.BigEndian.Uint16(buf[2:4])&0xF != 3 {
		t.Fatalf("blocked query not answered with NXDOMAIN (n=%d flags=%#04x)", n, binary.BigEndian.Uint16(buf[2:4]))
	}

	// live: relayed from the upstream (answer count 1, rcode 0)
	c.Write(testQuery(t, "example.org"))
	n, _ = c.Read(buf)
	if n < 12 || binary.BigEndian.Uint16(buf[2:4])&0xF != 0 || binary.BigEndian.Uint16(buf[6:8]) != 1 {
		t.Fatalf("live query not relayed (n=%d flags=%#04x an=%d)", n, binary.BigEndian.Uint16(buf[2:4]), binary.BigEndian.Uint16(buf[6:8]))
	}

	// allowlist exception under a blocked parent still relays
	c.Write(testQuery(t, "docs.example.com"))
	n, _ = c.Read(buf)
	if n < 12 || binary.BigEndian.Uint16(buf[2:4])&0xF != 0 {
		t.Fatalf("allowlisted name was not forwarded (flags=%#04x)", binary.BigEndian.Uint16(buf[2:4]))
	}

	// TCP path answers the same way (length-prefixed NXDOMAIN for a
	// blocked name)
	tc, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: d.port})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close() // closing first keeps Stop()'s wg.Wait from stalling
	q := testQuery(t, "ads.doubleclick.net")
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	tc.Write(msg)
	tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(tc)
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	n = int(binary.BigEndian.Uint16(lenBuf))
	tcpResp := make([]byte, n)
	if _, err := io.ReadFull(r, tcpResp); err != nil {
		t.Fatalf("tcp read body: %v", err)
	}
	if n < 12 || binary.BigEndian.Uint16(tcpResp[2:4])&0xF != 3 {
		t.Fatalf("tcp blocked query not NXDOMAIN (n=%d flags=%#04x)", n, binary.BigEndian.Uint16(tcpResp[2:4]))
	}

	// stats: one blocked for each blocked query so far
	if d.blockedN.Load() < 2 {
		t.Errorf("blocked counter = %d, want >= 2", d.blockedN.Load())
	}
}

// Lists hot-reload when a file changes on disk (the housekeeping trigger).
func TestDNSShieldReloadOnEdit(t *testing.T) {
	d := newTestShield(t)
	writeDNSList(t, d, "ads.txt", "doubleclick.net\n")
	d.Reload()
	if _, blocked := d.classify("x.doubleclick.net"); !blocked {
		t.Fatal("precondition: name should be blocked")
	}
	// edit the file, reload, and the entry is gone
	writeDNSList(t, d, "ads.txt", "other.example\n")
	d.Reload()
	if _, blocked := d.classify("x.doubleclick.net"); blocked {
		t.Error("removed entry still blocks after reload")
	}
}

// AddList persists a pasted list (HOSTS format accepted) and Reload picks
// it up; RemoveList takes it back out.
func TestDNSShieldAddRemoveList(t *testing.T) {
	d := newTestShield(t)
	n, err := d.AddList("mvps", "# pasted\n0.0.0.0 ad.doubleclick.net\nbaddomain.example.com\n")
	if err != nil || n != 2 {
		t.Fatalf("AddList = %d, %v; want 2 domains", n, err)
	}
	if _, blocked := d.classify("ad.doubleclick.net"); !blocked {
		t.Error("pasted list not applied")
	}
	if err := d.RemoveList("mvps"); err != nil {
		t.Fatal(err)
	}
	if _, blocked := d.classify("ad.doubleclick.net"); blocked {
		t.Error("removed list still blocks")
	}
	if _, err := d.AddList("empty", "just some junk"); err == nil {
		t.Error("a list with no parseable domains must be refused")
	}
}
