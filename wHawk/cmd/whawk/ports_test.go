package main

import (
	"strings"
	"testing"
)

func TestParseProcEndpoint(t *testing.T) {
	tests := []struct {
		name, endpoint string
		ipv6           bool
		wantIP         string
		wantPort       int
	}{
		{"ipv4", "0100007F:1F90", false, "127.0.0.1", 8080},
		{"ipv6 loopback", "00000000000000000000000001000000:0050", true, "::1", 80},
		{"ipv6 wildcard", "00000000000000000000000000000000:0016", true, "::", 22},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, port, ok := parseProcEndpoint(tt.endpoint, tt.ipv6)
			if !ok || ip != tt.wantIP || port != tt.wantPort {
				t.Fatalf("parseProcEndpoint(%q) = %q:%d, %v; want %q:%d",
					tt.endpoint, ip, port, ok, tt.wantIP, tt.wantPort)
			}
		})
	}
}

func TestParseLsofEndpoint(t *testing.T) {
	tests := []struct {
		input, wantIP string
		wantPort      int
	}{
		{"*:3306", "0.0.0.0", 3306},
		{"[::1]:5432", "::1", 5432},
		{"127.0.0.1:8080->127.0.0.1:50000", "127.0.0.1", 8080},
	}
	for _, tt := range tests {
		ip, port, ok := parseLsofEndpoint(tt.input)
		if !ok || ip != tt.wantIP || port != tt.wantPort {
			t.Errorf("parseLsofEndpoint(%q) = %q:%d, %v; want %q:%d",
				tt.input, ip, port, ok, tt.wantIP, tt.wantPort)
		}
	}
}

func TestLsofProcessAndRemoteEndpoint(t *testing.T) {
	if got := decodeLsofCommand(`Brave\x20Browser\x20Helper`); got != "Brave Browser Helper" {
		t.Fatalf("decoded lsof command = %q", got)
	}
	ip, port := parseLsofRemoteEndpoint("192.168.1.4:55117->172.64.41.3:443")
	if ip != "172.64.41.3" || port != 443 {
		t.Fatalf("remote endpoint = %q:%d; want 172.64.41.3:443", ip, port)
	}
}

func TestLocalPortGuidanceAndRisk(t *testing.T) {
	tests := []struct {
		protocol, address string
		port              int
		process           string
		wantExposure      string
		wantRisk          string
	}{
		{"tcp", "127.0.0.1", 5432, "postgres", "loopback", "medium"},
		{"tcp", "0.0.0.0", 5432, "postgres", "all_interfaces", "high"},
		{"tcp", "192.168.1.8", 5173, "node", "network_interface", "medium"},
		{"tcp", "::", 44444, "", "all_interfaces", "high"},
	}
	for _, tt := range tests {
		port := enrichLocalPorts([]rawLocalPort{{
			protocol: tt.protocol, localIP: tt.address, port: tt.port,
			pid: 42, process: tt.process, state: "listening",
		}})[0]
		if port.Exposure != tt.wantExposure || port.Risk != tt.wantRisk {
			t.Errorf("%s/%d at %s: exposure/risk = %s/%s; want %s/%s",
				tt.protocol, tt.port, tt.address, port.Exposure, port.Risk,
				tt.wantExposure, tt.wantRisk)
		}
		if port.Purpose == "" || port.Advice == "" || port.Service == "" {
			t.Errorf("%s/%d lacks service guidance: %+v", tt.protocol, tt.port, port)
		}
	}
}

func TestLocalPortFindingsAvoidLoopbackNoise(t *testing.T) {
	loopback := enrichLocalPorts([]rawLocalPort{{
		protocol: "tcp", localIP: "127.0.0.1", port: 5432,
		state: "listening", process: "postgres",
	}})
	if got := localPortFindings(PortScan{Complete: true, Ports: loopback}); len(got) != 0 {
		t.Fatalf("loopback database generated findings: %+v", got)
	}

	exposed := enrichLocalPorts([]rawLocalPort{{
		protocol: "tcp", localIP: "0.0.0.0", port: 44444,
		state: "listening",
	}})
	findings := localPortFindings(PortScan{Complete: true, Ports: exposed})
	if len(findings) != 1 || findings[0].Severity != SevHigh ||
		!strings.Contains(findings[0].Detail, "Identify the process") {
		t.Fatalf("unexpected exposed unknown-process finding: %+v", findings)
	}

	dev := enrichLocalPorts([]rawLocalPort{{
		protocol: "tcp", localIP: "192.168.1.8", port: 5173,
		state: "listening", pid: 42, process: "node",
	}})
	findings = localPortFindings(PortScan{Complete: true, Ports: dev})
	if len(findings) != 1 || findingApp(findings[0]) != "node" {
		t.Fatalf("process name is not available to alert exclusions: %+v", findings)
	}

	partial := localPortFindings(PortScan{Complete: false, Error: "permission denied"})
	if len(partial) != 1 || !strings.Contains(partial[0].Detail, "partial") {
		t.Fatalf("incomplete scan was not surfaced: %+v", partial)
	}
}

func TestLocalPortScanHasExplicitStatus(t *testing.T) {
	scan := scanLocalPorts()
	if scan.Method == "" || scan.ScannedAt == 0 || scan.Ports == nil {
		t.Fatalf("scanner returned an incomplete response shape: %+v", scan)
	}
	if !scan.Complete && scan.Error == "" {
		t.Fatalf("incomplete scan has no explanation: %+v", scan)
	}
}

func TestPortConnectionsFromMonitor(t *testing.T) {
	conns := portConnectionsFromMonitor([]MonitorConn{
		{App: "Browser", Proto: "tcp", State: "ESTABLISHED", LocalIP: "192.168.1.4",
			LocalPort: 51234, RemoteIP: "1.1.1.1", RemotePort: 443},
		{App: "Local app", Proto: "tcp", State: "ESTABLISHED", LocalIP: "127.0.0.1",
			LocalPort: "50000", RemoteIP: "127.0.0.1", RemotePort: "8080"},
	})
	if len(conns) != 2 {
		t.Fatalf("got %d connection rows, want 2", len(conns))
	}
	if conns[0].App != "Browser" || conns[0].RemoteType != "public" ||
		conns[0].Risk != "medium" || conns[0].RemotePort != 443 {
		t.Fatalf("unexpected public connection: %+v", conns[0])
	}
	if conns[1].RemoteType != "loopback" || conns[1].Risk != "low" {
		t.Fatalf("unexpected loopback connection: %+v", conns[1])
	}
}
