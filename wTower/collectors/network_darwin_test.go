//go:build darwin

package collectors

import (
	"testing"

	"wtower"
)

func TestParseNettopCSV(t *testing.T) {
	sampleCSV := "" +
		"time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,rtt_avg,rcvsize,tx_win,tc_class,tc_mgt,cc_algo,P,C,R,W,arch,\n" +
		"08:47:10.985791,nsurlsessiond.464,,,285626973,2047,11808,0,0,,,,,,,,,,,,\n" +
		"08:47:10.985329,tcp4 192.168.1.3:62618<->17.253.18.198:443,en0,Established,285626973,2047,11808,0,0,38.03 ms,4194240,70144,BE,-,cubic,-,-,-,-,so,\n" +
		"08:47:10.985694,launchd.1,,,0,0,0,0,0,,,,,,,,,,,,\n" +
		"08:47:10.982671,tcp6 ::1.8021<->*.*,lo0,Listen,,,,,,,,,,-,cubic,-,-,-,-,so,\n" +
		"08:47:10.985774,mDNSResponder.462,,,11407116,10588374,0,0,0,,,,,,,,,,,,\n" +
		"08:47:10.947379,udp4 *:5353<->*:*,en0,,5865775,5306382,,,,,786896,,CTL,,,,,,,so,\n" +
		"08:47:10.946283,udp4 *:*<->*:*,,,,,,,,,,,,,,,,,,so,\n" +
		"08:47:10.985900,Brave Browser H.96358,,,17065,15141,84,0,29,,,,,,,,,,,,\n" +
		"08:47:10.985901,tcp4 192.168.1.3:50000<->1.1.1.1:443,en0,Established,17065,15141,0,0,0,10 ms,131072,70144,BE,-,cubic,-,-,-,-,so,\n"

	got := parseNettopCSV(sampleCSV)

	// 4 valid sockets (udp4 *:*<->*:* has no local port and must be skipped)
	if len(got.conns) != 4 {
		t.Fatalf("len(conns) = %d, want 4: %+v", len(got.conns), got.conns)
	}

	c0 := got.conns[0]
	if c0.pid != 464 || c0.app != "nsurlsessiond" || c0.proto != "tcp" || c0.state != "Established" ||
		c0.localIP != "192.168.1.3" || c0.localPort != 62618 ||
		c0.remoteIP != "17.253.18.198" || c0.remotePort != 443 {
		t.Errorf("nsurlsessiond conn = %+v", c0)
	}

	c1 := got.conns[1]
	if c1.pid != 1 || c1.proto != "tcp" || c1.state != "Listen" ||
		c1.localIP != "::1" || c1.localPort != 8021 || c1.remoteIP != "" || c1.remotePort != nil {
		t.Errorf("launchd ipv6 listen conn = %+v", c1)
	}

	c2 := got.conns[2]
	if c2.pid != 462 || c2.proto != "udp" || c2.state != "BOUND" ||
		c2.localIP != "*" || c2.localPort != 5353 || c2.remoteIP != "" || c2.remotePort != nil {
		t.Errorf("mDNSResponder udp conn = %+v", c2)
	}

	c3 := got.conns[3]
	if c3.pid != 96358 || c3.app != "Brave Browser H" {
		t.Errorf("space-in-name conn = %+v", c3)
	}

	// Per-socket byte counters
	key := wtower.ConnBytesKey("tcp4", "192.168.1.3:62618", "17.253.18.198:443")
	if b, ok := got.connBytes[key]; !ok || b != [2]int64{285626973, 2047} {
		t.Errorf("connBytes[%q] = %v, %v; want [285626973 2047]", key, b, ok)
	}

	// Per-process totals (including names with spaces)
	if b := got.appBytes["nsurlsessiond"]; b != [2]int64{285626973, 2047} {
		t.Errorf("appBytes[nsurlsessiond] = %v", b)
	}
	if b := got.appBytes["Brave Browser H"]; b != [2]int64{17065, 15141} {
		t.Errorf("appBytes[Brave Browser H] = %v", b)
	}
}

func TestMergeConns(t *testing.T) {
	c := &NetworkMacOS{
		pidMeta: map[int]pidInfo{
			464: {user: "_nsurlsessiond", app: "nsurlsessiond"},
		},
	}
	lsof := []darwinConn{
		{pid: 96358, app: "Brave Browser Helper (Aperitif)", user: "mguri", proto: "tcp", state: "ESTABLISHED", localIP: "192.168.1.3", localPort: 50000, remoteIP: "1.1.1.1", remotePort: 443},
	}
	nettop := []darwinConn{
		{pid: 96358, app: "Brave Browser H", proto: "tcp", state: "Established", localIP: "192.168.1.3", localPort: 50000, remoteIP: "1.1.1.1", remotePort: 443},
		{pid: 464, app: "nsurlsessiond", proto: "tcp", state: "Established", localIP: "192.168.1.3", localPort: 62618, remoteIP: "17.253.18.198", remotePort: 443},
	}

	merged := c.mergeConns(lsof, nettop)
	if len(merged) != 2 {
		t.Fatalf("len(merged) = %d, want 2: %+v", len(merged), merged)
	}
	if merged[0].app != "Brave Browser Helper (Aperitif)" || merged[0].user != "mguri" {
		t.Errorf("lsof row altered: %+v", merged[0])
	}
	if merged[1].pid != 464 || merged[1].app != "nsurlsessiond" || merged[1].user != "_nsurlsessiond" {
		t.Errorf("nettop system row = %+v", merged[1])
	}
}
