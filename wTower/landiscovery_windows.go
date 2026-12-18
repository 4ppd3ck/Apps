//go:build windows

package wtower

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func init() {
	windowsDefaultGatewayFn = windowsDefaultGatewayIP
}

// windowsDefaultGatewayIP reads the active IPv4 default gateway from `route.exe print 0.0.0.0`
// with a hidden console window, picking the default route with the lowest metric.
func windowsDefaultGatewayIP() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "route.exe", "print", "0.0.0.0")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return parseWinRouteGateway(string(out))
}

func parseWinRouteGateway(out string) string {
	bestGW := ""
	bestMetric := int(^uint(0) >> 1)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		ip := net.ParseIP(fields[2])
		if ip == nil || ip.To4() == nil {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil {
			metric = bestMetric - 1
		}
		if bestGW == "" || metric < bestMetric {
			bestGW = fields[2]
			bestMetric = metric
		}
	}
	return bestGW
}
