// Active LAN liveness probes: one ICMP ping via the OS binary plus a small
// set of concurrent TCP connects per host. This is the one discovery source
// that keeps working while macOS withholds the neighbor table (no Local
// Network grant for the launching app — see landiscovery_darwin.go) — devices
// found here are recorded by IP (MAC-less "ip:" rows) until ARP reveals their
// hardware address.
package wtower

import (
	"context"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"
)

// sweepPorts are the TCP ports probed for liveness hints — router/admin UIs,
// web servers, SSH/SMB and the iOS lockdown port.
var sweepPorts = []int{80, 443, 8080, 22, 445, 62078}

// pingFlags returns the OS-specific "one count, short wait" flags.
func pingFlags() (bin string, args []string) {
	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd":
		return "ping", []string{"-c", "1", "-W", "700", "-t", "1"}
	case "windows":
		return "ping", []string{"-n", "1", "-w", "700"}
	default: // linux
		return "ping", []string{"-c", "1", "-W", "1"}
	}
}

// sweepAlive probes hosts for liveness and returns the set that answered.
// A host counts when ping replies or any probed TCP port accepts — devices
// that drop ICMP (common on phones) still surface through open ports.
func sweepAlive(hosts []string, timeout time.Duration) map[string]bool {
	alive := map[string]bool{}
	if len(hosts) == 0 {
		return alive
	}
	if timeout <= 0 {
		timeout = 700 * time.Millisecond
	}
	bin, flags := pingFlags()

	var mu sync.Mutex
	var wg sync.WaitGroup
	// Ping and the TCP connects race per host, so one host costs at most one
	// probe timeout; 64 in flight keeps a /24 of silent addresses near 5s.
	sem := make(chan struct{}, 64)
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			if hostAlive(bin, flags, host, timeout) {
				mu.Lock()
				alive[host] = true
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return alive
}

// hostAlive reports whether ping or any TCP probe answered. It returns at
// the first answer; the loser keeps running on its own and ends within one
// timeout (the result channel is buffered for both).
func hostAlive(bin string, flags []string, host string, timeout time.Duration) bool {
	res := make(chan bool, 2)
	go func() { res <- pingOnce(bin, flags, host, timeout) }()
	go func() { res <- tcpAlive(host, sweepPorts, timeout) }()
	for range 2 {
		if <-res {
			return true
		}
	}
	return false
}

func pingOnce(bin string, flags []string, host string, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+600*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, findSysBin(bin), append(append([]string{}, flags...), host)...)
	return cmd.Run() == nil
}

// tcpAlive dials the port set concurrently and reports whether any accepted.
func tcpAlive(host string, ports []int, timeout time.Duration) bool {
	found := make(chan struct{}, 1)
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), timeout)
			if err != nil {
				return
			}
			conn.Close()
			select {
			case found <- struct{}{}:
			default:
			}
		}(p)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-found:
		return true
	case <-done:
		return false
	}
}
