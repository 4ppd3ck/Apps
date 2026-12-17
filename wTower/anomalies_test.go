package wtower

import (
	"fmt"
	"testing"
)

func TestNetworkAnomalyRules(t *testing.T) {
	var conns []map[string]any
	for p := 1000; p < 1015; p++ {
		conns = append(conns, map[string]any{
			"app": "scanner", "remote_ip": "203.0.113.5", "remote_port": p, "scope": "external",
		})
	}
	for i := 1; i <= 9; i++ {
		conns = append(conns, map[string]any{
			"app": "worm", "remote_ip": fmt.Sprintf("192.168.1.%d", i), "remote_port": 445, "scope": "lan",
		})
	}
	anoms := DetectPortScanAndLateral(conns)
	if len(anoms) != 2 {
		t.Fatalf("expected 2 anomalies (port_scan + lateral_movement), got %+v", anoms)
	}

	bl := &rateBaseline{ewma: map[string]float64{"curl": 10000}}
	spikes := DetectExfilSpikes(map[string]map[string]any{
		"external": {"curl": map[string]any{"out_bps": float64(700 * 1024)}},
	}, bl)
	if len(spikes) != 1 || spikes[0].Kind != "exfil_spike" {
		t.Fatalf("expected exfil_spike, got %+v", spikes)
	}

	dns := DetectDNSTunneling([]string{
		"www.example.com",
		"a9f8c7b6e5d4k3j2h1g0m9n8p7q6r5.tunnel.example.com",
	})
	if len(dns) != 1 || dns[0].Kind != "dns_tunneling" {
		t.Fatalf("expected 1 dns_tunneling anomaly, got %+v", dns)
	}
}
