//go:build darwin

package wtower

import "testing"

// TestParseListenPorts pins the lsof LISTEN-line parsing the relocation
// scan relies on: IPv4, wildcard and IPv6 NAME forms, junk lines ignored.
func TestParseListenPorts(t *testing.T) {
	out := `COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
launchd       1   root   28u  IPv6  0x376894b2b26545f7      0t0  TCP *:9106 (LISTEN)
wgrid     6749  mguri    3u  IPv4  0x54c299dbee32c24f      0t0  TCP 127.0.0.1:24512 (LISTEN)
rapportd   541  mguri    7u  IPv4  0x465ec442aab0eefb      0t0  TCP 127.0.0.1:49153 (LISTEN)
SharingPix  411  mguri   15u  IPv6  0xa5a0ebb121f4c88      0t0  TCP [::1]:7000 (LISTEN)
monitor    19388 mguri   12u  IPv4  0x203a65ad11605650      0t0  TCP 127.0.0.1:8765 (LISTEN)
wgrid     6749  mguri    4u  IPv4  0x54c299dbee32c24f      0t0  TCP 127.0.0.1:24512 (LISTEN)
`
	want := []int{9106, 24512, 49153, 7000, 8765}
	got := parseListenPorts(out)
	if len(got) != len(want) {
		t.Fatalf("parseListenPorts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("parseListenPorts[%d] = %d, want %d (deduped, in order)", i, got[i], want[i])
		}
	}
	if ports := parseListenPorts(""); len(ports) != 0 {
		t.Errorf("parseListenPorts(\"\") = %v, want empty", ports)
	}
}
