//go:build darwin

package wtower

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
)

// nativeARPTable reads the IPv4 neighbor (ARP) table straight from the
// kernel's routing RIB. macOS hands exec'd `arp -a` an empty neighbor table
// whenever its parent is an ad-hoc signed binary — every Go build here —
// while the sysctl RIB stays readable in-process (as long as the launching
// app holds the Local Network grant, see landiscovery_darwin.go). Returns
// mac -> ip with multicast,
// broadcast, link-local and loopback rows dropped — the same rows
// ParseARPTable skips.
func nativeARPTable() map[string]string {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	res := map[string]string{}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		dst, _ := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		gw, _ := rm.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
		if dst == nil || gw == nil || len(gw.Addr) != 6 {
			continue
		}
		ip := net.IPv4(dst.IP[0], dst.IP[1], dst.IP[2], dst.IP[3])
		if ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		mac := normalizeMAC(net.HardwareAddr(gw.Addr).String())
		if mac == "" {
			continue // broadcast ff:ff:ff:ff:ff:ff and malformed rows
		}
		if _, exists := res[mac]; !exists {
			res[mac] = ip.String()
		}
	}
	return res
}
