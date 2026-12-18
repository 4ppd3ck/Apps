//go:build windows

package wtower

import "testing"

func TestWindowsARPSkipsMulticastAndBroadcast(t *testing.T) {
	sample := `
Interface: 192.168.1.4 --- 0x13
  Internet Address      Physical Address      Type
  192.168.1.1           08-63-32-64-87-2c     dynamic
  192.168.1.2           12-f1-7d-34-08-7a     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  224.0.0.251           01-00-5e-00-00-fb     static
  224.0.0.252           01-00-5e-00-00-fc     static
  224.77.77.77          01-00-5e-4d-4d-4d     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static

Interface: 172.27.160.1 --- 0x2d
  Internet Address      Physical Address      Type
  172.27.165.14         00-15-5d-4d-69-83     dynamic
  172.27.175.255        ff-ff-ff-ff-ff-ff     static
`
	m := ParseARPTable(sample)
	if len(m) != 3 {
		t.Fatalf("got %d entries, want 3 real hosts: %+v", len(m), m)
	}
	if m["08:63:32:64:87:2c"] != "192.168.1.1" ||
		m["12:f1:7d:34:08:7a"] != "192.168.1.2" ||
		m["00:15:5d:4d:69:83"] != "172.27.165.14" {
		t.Fatalf("missing expected real host: %+v", m)
	}
	for _, bad := range []string{"01:00:5e:00:00:16", "01:00:5e:00:00:fb", "01:00:5e:7f:ff:fa", "ff:ff:ff:ff:ff:ff"} {
		if _, ok := m[bad]; ok {
			t.Errorf("multicast/broadcast MAC %s should have been skipped", bad)
		}
	}
}

func TestParseWinRouteGateway(t *testing.T) {
	sample := `
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      10.10.0.1        10.10.0.2     90
          0.0.0.0          0.0.0.0      192.168.1.1      192.168.1.4   40
`
	if got := parseWinRouteGateway(sample); got != "192.168.1.1" {
		t.Fatalf("parseWinRouteGateway = %q, want 192.168.1.1", got)
	}
}

func TestListLANDevicesPurgesWindowsMulticastRows(t *testing.T) {
	ctx, store := testCtx(t)
	now := Now()
	store.mu.Lock()
	_, err := store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen) VALUES
		 ('08:63:32:64:87:2c', '192.168.1.1', 'gw.local', '', '', '', 'gateway', 0, ?, ?),
		 ('01:00:5e:00:00:fb', '224.0.0.251', 'mdns.mcast.net', '', '', '', '', 0, ?, ?),
		 ('01:00:5e:7f:ff:fa', '239.255.255.250', '', '', '', '', '', 0, ?, ?)`,
		now, now, now, now, now, now)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	devs, err := ListLANDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].IP != "192.168.1.1" {
		t.Fatalf("ListLANDevices = %+v, want only 192.168.1.1", devs)
	}
}
