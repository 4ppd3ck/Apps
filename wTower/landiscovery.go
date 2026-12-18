// LAN device discovery: ARP table parsing, MAC OUI vendor & randomized-MAC
// detection, gateway/self identification, and new-device event emission.
package wtower

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type LANDevice struct {
	MAC           string  `json:"mac"`
	IP            string  `json:"ip"`
	Hostname      string  `json:"hostname"`
	CustomName    string  `json:"custom_name"`
	Vendor        string  `json:"vendor"`
	Services      string  `json:"services"`
	Role          string  `json:"role"` // "gateway" | "self" | ""
	RandomizedMAC bool    `json:"randomized_mac"`
	FirstSeen     float64 `json:"first_seen"`
	LastSeen      float64 `json:"last_seen"`
	Online        bool    `json:"online"`
}

var arpParenRe = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:.-]+)`)
var arpWinRe = regexp.MustCompile(`^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{11,17})\s+`)

func normalizeMAC(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(strings.ReplaceAll(raw, "-", ":")))
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		} else if len(p) != 2 {
			return ""
		}
		if _, err := strconv.ParseUint(parts[i], 16, 8); err != nil {
			return ""
		}
	}
	mac := strings.Join(parts, ":")
	if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" || mac == "02:00:00:00:00:00" {
		return ""
	}
	return mac
}

// dhcpChaddr pulls the client hardware address out of `ipconfig getpacket`
// output ("chaddr = aa:bb:cc:dd:ee:ff"), or "" when there is none.
func dhcpChaddr(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "chaddr = "); ok {
			return normalizeMAC(v)
		}
	}
	return ""
}

// IsRandomizedMAC reports whether a unicast MAC has the locally administered
// bit (bit 1 of the first octet) set — used by iOS/macOS/Android/Windows
// private Wi-Fi addresses.
func IsRandomizedMAC(mac string) bool {
	m := normalizeMAC(mac)
	if len(m) < 2 {
		return false
	}
	b, err := strconv.ParseUint(m[:2], 16, 8)
	if err != nil {
		return false
	}
	return (b&0x02) != 0 && (b&0x01) == 0
}

var ouiVendors = map[string]string{
	"00:03:93": "Apple", "00:05:02": "Apple", "00:17:f2": "Apple",
	"00:1b:63": "Apple", "00:25:00": "Apple", "28:cf:e9": "Apple",
	"3c:15:c2": "Apple", "5c:f9:38": "Apple", "a4:83:e7": "Apple",
	"ac:bc:32": "Apple", "f0:18:98": "Apple", "f4:5c:89": "Apple",
	"00:1b:21": "Intel", "00:1e:64": "Intel", "3c:97:0e": "Intel",
	"8c:8d:28": "Intel", "a4:4c:c8": "Intel", "d4:3d:7e": "Intel",
	"3c:5a:b4": "Google", "54:60:09": "Google", "94:eb:2c": "Google",
	"f4:f5:d8": "Google",
	"b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
	"24:5e:be": "Synology", "00:11:32": "Synology",
	"18:e8:29": "Ubiquiti", "24:a4:3c": "Ubiquiti", "74:83:c2": "Ubiquiti",
	"fc:ec:da": "Ubiquiti",
	"50:c7:bf": "TP-Link", "b0:be:76": "TP-Link", "c0:25:e9": "TP-Link",
	"00:14:6c": "Netgear", "28:c6:8e": "Netgear", "9c:3d:cf": "Netgear",
	"00:1a:2b": "Cisco", "00:40:96": "Cisco",
	"24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "84:cc:a8": "Espressif",
	"00:0e:58": "Sonos", "5c:aa:fd": "Sonos", "94:9f:3e": "Sonos",
	"b8:3e:59": "Roku", "d8:31:34": "Roku",
	"00:1e:c9": "Dell", "f8:ca:b8": "Dell",
	"00:21:5a": "HP", "3c:d9:2b": "HP",
	"00:12:fb": "Samsung", "50:01:bb": "Samsung", "8c:77:12": "Samsung",
	"00:e0:4c": "Realtek", "52:54:00": "QEMU/KVM",
}

// LookupMACVendor returns a best-effort vendor name from the MAC OUI prefix.
func LookupMACVendor(mac string) string {
	m := normalizeMAC(mac)
	if m == "" {
		return ""
	}
	if v, ok := ouiVendors[m[:8]]; ok {
		return v
	}
	if IsRandomizedMAC(m) {
		return "Private / Randomized MAC"
	}
	return ""
}

// windowsDefaultGatewayFn is wired in landiscovery_windows.go so Windows
// resolves the default gateway without altering macOS/Linux routing code.
var windowsDefaultGatewayFn func() string

func isWinLANNeighbor(ip net.IP, mac string) bool {
	if ip == nil || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[3] == 255 {
		return false
	}
	if len(mac) >= 2 {
		if b, err := strconv.ParseUint(mac[:2], 16, 8); err == nil && (b&0x01) != 0 {
			return false // Ethernet multicast/broadcast MAC (e.g. 01:00:5e:...)
		}
	}
	return true
}

func purgeWindowsMulticastLANDevices(ctx *Ctx) {
	if runtime.GOOS != "windows" || ctx == nil || ctx.Store == nil {
		return
	}
	ctx.Store.mu.Lock()
	_, _ = ctx.Store.db.Exec(
		`DELETE FROM lan_devices
		 WHERE mac LIKE '01:00:5e:%' OR mac LIKE '33:33:%'
		    OR ip LIKE '224.%' OR ip LIKE '239.%'`)
	ctx.Store.mu.Unlock()
}

// ParseARPTable extracts (ip, mac) pairs from `arp -a` output on macOS, Linux,
// and Windows.
func ParseARPTable(out string) map[string]string {
	res := map[string]string{} // mac -> ip
	for _, line := range strings.Split(out, "\n") {
		if m := arpParenRe.FindStringSubmatch(line); len(m) == 3 {
			if mac := normalizeMAC(m[2]); mac != "" && net.ParseIP(m[1]) != nil {
				res[mac] = m[1]
			}
			continue
		}
		if m := arpWinRe.FindStringSubmatch(line); len(m) == 3 {
			if mac := normalizeMAC(m[2]); mac != "" {
				if ip := net.ParseIP(m[1]); ip != nil && isWinLANNeighbor(ip, mac) {
					res[mac] = m[1]
				}
			}
		}
	}
	return res
}

func findSysBin(name string, fallbacks ...string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, fb := range fallbacks {
		if _, err := os.Stat(fb); err == nil {
			return fb
		}
	}
	return name
}

// sweepStats reports what one subnet sweep did — for the landiag CLI.
type sweepStats struct {
	Prefixes []string
	Probes   int
	Elapsed  time.Duration
}

// sweepLocalSubnet sends non-privileged 1-byte UDP probes to port 9 across
// the host's active IPv4 /24 subnets so the OS ARP cache populates without sudo.
func sweepLocalSubnet() sweepStats {
	stats := sweepStats{}
	start := time.Now()
	ifaces, err := net.Interfaces()
	if err != nil {
		stats.Elapsed = time.Since(start)
		return stats
	}
	var prefixes []string
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagLoopback) != 0 || (ifc.Flags&net.FlagUp) == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLinkLocalUnicast() {
				continue
			}
			prefixes = append(prefixes, fmt.Sprintf("%d.%d.%d.", v4[0], v4[1], v4[2]))
			break
		}
	}
	stats.Prefixes = prefixes
	if len(prefixes) == 0 {
		stats.Elapsed = time.Since(start)
		return stats
	}
	var wg sync.WaitGroup
	// Generous concurrency so platforms whose probe writes block until ARP
	// settles (~3s per absent address) still finish a full /24 inside the
	// 10s wait below.
	sem := make(chan struct{}, 128)
	for _, pfx := range prefixes {
		for host := 1; host <= 254; host++ {
			target := fmt.Sprintf("%s%d:9", pfx, host)
			stats.Probes++
			wg.Add(1)
			sem <- struct{}{}
			go func(addr string) {
				defer wg.Done()
				defer func() { <-sem }()
				conn, err := net.DialTimeout("udp4", addr, 400*time.Millisecond)
				if err == nil {
					_, _ = conn.Write([]byte{0})
					_ = conn.Close()
				}
			}(target)
		}
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	// macOS probe writes return immediately and the kernel finishes ARP
	// resolution in the background over its ~3s retry window, so give the
	// table time to settle before it is read — reading too early (the old
	// 450ms cutoff) saw a mostly incomplete cache.
	time.Sleep(3 * time.Second)
	stats.Elapsed = time.Since(start)
	return stats
}

// LANDiagReport is one standalone discovery pass with per-stage results —
// the landiag CLI (cmd/landiag) prints it so LAN discovery can be checked
// from a terminal without the dashboard.
type LANDiagReport struct {
	Prefixes     []string    `json:"prefixes"`
	Probes       int         `json:"udp_probes"`
	SweepTook    string      `json:"sweep_took"`
	ProbedAlive  int         `json:"probed_alive"`
	Gateway      string      `json:"gateway"`
	ARPRawLines  int         `json:"arp_raw_lines"`
	ARPExecPairs int         `json:"arp_exec_pairs"`
	ARPExecErr   string      `json:"arp_exec_error,omitempty"`
	NativeRIB    int         `json:"native_rib_pairs"`
	Devices      []LANDevice `json:"devices"`
	Verdict      string      `json:"verdict"`
}

// DiagLANScan runs the same stages as DiscoverLANDevices — subnet sweep,
// `arp -a`, native RIB read, merge — but without touching the database.
func DiagLANScan() LANDiagReport {
	rep := LANDiagReport{Devices: []LANDevice{}}
	stats := sweepLocalSubnet()
	rep.Prefixes = stats.Prefixes
	rep.Probes = stats.Probes
	rep.SweepTook = stats.Elapsed.Round(time.Millisecond).String()

	c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	arpBin := findSysBin("arp", "/usr/sbin/arp", "/sbin/arp")
	out, execErr := exec.CommandContext(c, arpBin, "-a").Output()
	if execErr != nil {
		rep.ARPExecErr = execErr.Error()
	} else {
		trimmed := strings.TrimSpace(string(out))
		rep.ARPRawLines = 0
		if trimmed != "" {
			rep.ARPRawLines = len(strings.Split(trimmed, "\n"))
		}
		rep.ARPExecPairs = len(ParseARPTable(string(out)))
	}

	native := nativeARPTable()
	rep.NativeRIB = len(native)
	rep.Gateway = defaultGatewayIP()

	// Active probe pass, same as DiscoverLANDevices: hosts that answer
	// ping/TCP but have no neighbor entry get MAC-less "ip:" rows.
	alive := map[string]bool{}
	for _, pfx := range stats.Prefixes {
		hosts := make([]string, 0, 254)
		for host := 1; host <= 254; host++ {
			hosts = append(hosts, pfx+strconv.Itoa(host))
		}
		for ip := range sweepAlive(hosts, 700*time.Millisecond) {
			alive[ip] = true
		}
	}
	rep.ProbedAlive = len(alive)

	// Same merge order as DiscoverLANDevices: parsed arp rows first, native
	// RIB rows fill the gaps.
	seen := map[string]string{}
	if execErr == nil {
		seen = ParseARPTable(string(out))
	}
	for mac, ip := range native {
		if _, ok := seen[mac]; !ok {
			seen[mac] = ip
		}
	}
	for _, ip := range seen {
		alive[ip] = false // covered by a MAC row
	}
	for mac, ip := range seen {
		role := ""
		if ip != "" && ip == rep.Gateway {
			role = "gateway"
		}
		hostname := ""
		if names, err := net.LookupAddr(ip); err == nil && len(names) > 0 {
			hostname = strings.TrimSuffix(names[0], ".")
		}
		rep.Devices = append(rep.Devices, LANDevice{
			MAC: mac, IP: ip, Hostname: hostname,
			Vendor: LookupMACVendor(mac), Role: role,
			RandomizedMAC: IsRandomizedMAC(mac),
		})
	}
	for ip, ok := range alive {
		if !ok {
			continue
		}
		hostname := ""
		if names, err := net.LookupAddr(ip); err == nil && len(names) > 0 {
			hostname = strings.TrimSuffix(names[0], ".")
		}
		role := ""
		if ip == rep.Gateway {
			role = "gateway"
		}
		rep.Devices = append(rep.Devices, LANDevice{MAC: "ip:" + ip, IP: ip, Hostname: hostname, Role: role})
	}

	switch {
	case len(rep.Devices) > 0 && rep.ARPRawLines == 0 && rep.NativeRIB == 0:
		rep.Verdict = fmt.Sprintf("OK — %d device(s) found by active probing; macOS is withholding the neighbor table from this process — the dashboard reads it through wTower's own helper app (Local Network access)", len(rep.Devices))
	case len(rep.Devices) > 0:
		rep.Verdict = fmt.Sprintf("OK — pipeline sees %d device(s)", len(rep.Devices))
	case rep.ARPRawLines > 0 && rep.ARPExecPairs == 0 && rep.NativeRIB == 0:
		rep.Verdict = "arp -a printed rows but nothing parsed — send the raw output"
	case rep.ARPRawLines == 0 && rep.NativeRIB == 0 && rep.ProbedAlive == 0:
		rep.Verdict = "No neighbors visible to this binary and nothing answered the probes — devices may all be idle/asleep, or the LAN is unreachable from here"
	default:
		rep.Verdict = "Neighbors seen but merged list is empty — unexpected, please report"
	}
	return rep
}

func defaultGatewayIP() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, findSysBin("route", "/sbin/route"), "-n", "get", "default")
	case "linux":
		cmd = exec.CommandContext(ctx, findSysBin("ip", "/sbin/ip", "/usr/sbin/ip"), "route", "show", "default")
	case "windows":
		if windowsDefaultGatewayFn != nil {
			return windowsDefaultGatewayFn()
		}
		return ""
	default:
		return ""
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
		if strings.HasPrefix(line, "default via ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				return fields[2]
			}
		}
	}
	return ""
}

// LANRescanInterval is how often discovery reruns in the background. A
// device counts as online only while it was seen in the last 10 minutes
// (ListLANDevices), so without a rescan every row would read offline ten
// minutes after the last Scan click.
const LANRescanInterval = 5 * time.Minute

// LANDeviceRetention is how long an unseen device stays in the list before
// a background rescan drops it. Online ends at 10 minutes, so a device that
// goes offline briefly stays visible under "Offline only" without piling up
// stale rows from earlier networks or hours ago.
const LANDeviceRetention = 30 * time.Minute

// lanScanMu serializes scans: the dashboard's Scan button and the
// background rescan can overlap, and two passes probing and writing at once
// is wasted work.
var lanScanMu sync.Mutex

// LANScanner reruns DiscoverLANDevices on a ticker. The first pass runs
// shortly after Start so the panel opens on current data.
type LANScanner struct {
	stop     chan struct{}
	stopOnce sync.Once
}

func StartLANScanner(ctx *Ctx) *LANScanner {
	s := &LANScanner{stop: make(chan struct{})}
	go func() {
		first := time.NewTimer(3 * time.Second)
		defer first.Stop()
		select {
		case <-s.stop:
			return
		case <-first.C:
		}
		_, _ = DiscoverLANDevices(ctx)
		t := time.NewTicker(LANRescanInterval)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				_, _ = DiscoverLANDevices(ctx)
			}
		}
	}()
	return s
}

// Stop ends the loop. It does not wait: a scan in flight is idempotent and
// its writes are journal-protected, so shutdown need not sit out its probes.
func (s *LANScanner) Stop() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stop) })
}

// DiscoverLANDevices reads the OS ARP table + local interfaces, probes the
// subnet, updates lan_devices, and emits a `lan_new_device` event when
// note_new_devices is on.
func DiscoverLANDevices(ctx *Ctx) ([]LANDevice, error) {
	return discoverLAN(ctx, false)
}

// discoverLAN is the scan itself. forget wipes the device list first (the
// panel's Scan button): the scan rebuilds it from scratch. Devices the list
// already knew are re-recorded without re-noting them as new — the note-new
// alert stays reserved for devices joining the network — and the name book
// (lanhelper.go) gives whatever it finds the names it holds for it.
func discoverLAN(ctx *Ctx, forget bool) ([]LANDevice, error) {
	if ctx == nil || ctx.Store == nil {
		return nil, nil
	}
	lanScanMu.Lock()
	defer lanScanMu.Unlock()
	knownBefore := map[string]bool{}
	if forget {
		knownBefore = forgetLANDevices(ctx)
	}
	stats := sweepLocalSubnet()
	// Active probe pass: confirms which hosts answer at all — the one
	// source that keeps working while macOS withholds the neighbor table
	// (see lansweep.go).
	var alive map[string]bool
	if len(stats.Prefixes) > 0 {
		hosts := make([]string, 0, 254*len(stats.Prefixes))
		for _, pfx := range stats.Prefixes {
			for host := 1; host <= 254; host++ {
				hosts = append(hosts, pfx+strconv.Itoa(host))
			}
		}
		alive = sweepAlive(hosts, 700*time.Millisecond)
	}
	c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	arpBin := findSysBin("arp", "/usr/sbin/arp", "/sbin/arp")
	seen := map[string]string{}
	if out, err := exec.CommandContext(c, arpBin, "-a").Output(); err == nil {
		seen = ParseARPTable(string(out))
	}
	arpPairs := len(seen)
	// darwin: exec'd arp comes back empty under any ad-hoc signed parent
	// (every Go build), so the kernel RIB is the source that can see the
	// table there — whenever macOS allows the process to.
	native := nativeARPTable()
	for mac, ip := range native {
		if _, ok := seen[mac]; !ok {
			seen[mac] = ip
		}
	}
	// The panel explains a withheld table instead of listing every device
	// as MAC-less (see landiscovery_darwin.go).
	hidden := neighborTableHidden(arpPairs, len(native), len(stats.Prefixes))
	gwIP := defaultGatewayIP()
	now := Now()
	noteNew := lanNoteNew(ctx)

	// This host: its interfaces count as neighbors with the "self" role.
	local, selfMACs := localInterfaces()
	for mac, ip := range local {
		seen[mac] = ip
	}
	if hidden {
		// macOS withheld the table from this process; wTower's own helper
		// app can read it (see landiscovery_darwin.go). An answer takes a
		// moment when the helper was already allowed, and as long as the
		// user needs while macOS is still asking — the scan goes ahead
		// without it then, and watchLANGrant folds the answer in.
		if snap, ok := lanHelperSnapshot(ctx, lanHelperAnswer); ok {
			mergeLANSnapshot(seen, selfMACs, snap)
			hidden = false
		}
	}
	setLANHidden(hidden)

	ctx.Store.mu.Lock()
	_, _ = ctx.Store.db.Exec("DELETE FROM lan_devices WHERE mac = '02:00:00:00:00:00'")
	ctx.Store.mu.Unlock()
	purgeWindowsMulticastLANDevices(ctx)

	addLANNeighbors(ctx, seen, selfMACs, gwIP, now, noteNew, knownBefore)
	// Probed-alive IPs the neighbor table doesn't cover get MAC-less rows
	// keyed "ip:<addr>" — the panel still lists them (rename/forget accept
	// the key form) until ARP reveals a hardware address.
	covered := map[string]bool{}
	for _, ip := range seen {
		covered[ip] = true
	}
	for ip := range alive {
		if covered[ip] {
			continue
		}
		covered[ip] = true
		macKey := "ip:" + ip
		role := ""
		if ip == gwIP {
			role = "gateway"
		}
		hostname := ""
		if names, err := net.LookupAddr(ip); err == nil && len(names) > 0 {
			hostname = strings.TrimSuffix(names[0], ".")
		}
		var existed int
		ctx.Store.mu.Lock()
		_ = ctx.Store.db.QueryRow("SELECT COUNT(*) FROM lan_devices WHERE mac = ?", macKey).Scan(&existed)
		_, err := ctx.Store.db.Exec(
			`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
			 VALUES (?, ?, ?, '', '', '', ?, 0, ?, ?)
			 ON CONFLICT(mac) DO UPDATE SET
			   ip = excluded.ip,
			   role = CASE WHEN excluded.role != '' THEN excluded.role ELSE lan_devices.role END,
			   hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE lan_devices.hostname END,
			   last_seen = excluded.last_seen`,
			macKey, ip, hostname, role, now, now)
		ctx.Store.mu.Unlock()
		_, wasKnown := knownBefore[macKey]
		if err == nil && existed == 0 && noteNew && !wasKnown {
			detail := "New LAN device " + ip + " (probe)"
			_ = ctx.Store.Insert(&Event{
				Ts:       now,
				Category: "network",
				Kind:     "lan_new_device",
				App:      hostname,
				Remote:   ip,
				Detail:   detail,
			})
		}
	}
	// names follow the devices: the book fills in whatever came back unnamed
	restoreLANNames(ctx, lanNames(ctx))
	if !forget {
		pruneLANDevices(ctx, now-LANDeviceRetention.Seconds())
	}
	watchLANGrant(ctx, hidden)
	return ListLANDevices(ctx)
}

// lanWatch holds the last scan's verdict and picks the live grant wait.
var lanWatch struct {
	sync.Mutex
	gen    int // bumped by every scan: only the newest scan's wait may rescan
	hidden bool
}

func setLANHidden(hidden bool) {
	lanWatch.Lock()
	lanWatch.hidden = hidden
	lanWatch.Unlock()
}

// lanMACHidden reports whether the last scan ended without MAC addresses —
// macOS withheld the table and the helper had not answered yet. The panel's
// Local Network notice keys off it.
func lanMACHidden() bool {
	lanWatch.Lock()
	defer lanWatch.Unlock()
	return lanWatch.hidden
}

// watchLANGrant follows a scan that found the neighbor table withheld and
// left wTower's helper waiting on the Allow prompt: when the helper's answer
// arrives, the devices it read are folded in, so the panel fills in by
// itself right after the user clicks Allow. Every scan resets the wait — a
// later scan supersedes an earlier one, and a scan that got its answer ends it.
func watchLANGrant(ctx *Ctx, hidden bool) {
	lanWatch.Lock()
	lanWatch.gen++
	gen := lanWatch.gen
	lanWatch.Unlock()
	if !hidden {
		return
	}
	dir := lanHelperDir(ctx)
	go func() {
		answered := waitLANGrant(func() bool { return lanHelperAnswered(ctx) },
			2*time.Second, lanHelperTimeout+time.Minute)
		lanWatch.Lock()
		stale := gen != lanWatch.gen
		lanWatch.Unlock()
		if !answered || stale {
			return
		}
		snap, ok := readLANSnapshot(filepath.Join(dir, lanHelperSnapshotFile))
		if !ok {
			return
		}
		seen := map[string]string{}
		selfMACs := map[string]bool{}
		mergeLANSnapshot(seen, selfMACs, snap)
		addLANNeighbors(ctx, seen, selfMACs, defaultGatewayIP(), Now(), lanNoteNew(ctx), nil)
		restoreLANNames(ctx, lanNames(ctx))
		setLANHidden(len(snap.Neighbors) == 0)
	}()
}

// waitLANGrant polls until poll reports true, every interval, giving up at
// timeout. It reports whether the grant landed in time.
func waitLANGrant(poll func() bool, every, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if poll() {
			return true
		}
		if !time.Now().Add(every).Before(deadline) {
			return false
		}
		time.Sleep(every)
	}
}

// mergeProbeRow folds a MAC-less "ip:<addr>" row (an earlier probe-only
// sighting of the same device) into the row keyed by its hardware address:
// the custom name is handed over when the MAC row has none, and the probe
// row is dropped so the device is listed once. Its name book entry moves
// to the hardware address with it.
func mergeProbeRow(ctx *Ctx, ip, mac string) {
	ctx.Store.mu.Lock()
	_, _ = ctx.Store.db.Exec(`UPDATE lan_devices SET custom_name =
		(SELECT custom_name FROM lan_devices WHERE mac = 'ip:' || ?)
		WHERE mac = ? AND custom_name = ''`, ip, mac)
	_, _ = ctx.Store.db.Exec("DELETE FROM lan_devices WHERE mac = 'ip:' || ?", ip)
	ctx.Store.mu.Unlock()
	moveLANName(ctx, "ip:"+ip, mac)
}

// forgetLANDevices clears the device list — first-seen times go with it, the
// names stay in the name book — and returns the keys it held ("ip:<addr>"
// for MAC-less probe rows), so a fresh scan can re-record the devices it
// finds again without noting them as new.
func forgetLANDevices(ctx *Ctx) map[string]bool {
	known := map[string]bool{}
	ctx.Store.mu.Lock()
	defer ctx.Store.mu.Unlock()
	if rows, err := ctx.Store.db.Query("SELECT mac FROM lan_devices"); err == nil {
		for rows.Next() {
			var mac string
			if rows.Scan(&mac) == nil {
				known[mac] = true
			}
		}
		rows.Close()
	}
	_, _ = ctx.Store.db.Exec("DELETE FROM lan_devices")
	return known
}

// pruneLANDevices drops rows whose last sighting is older than cutoff.
// Custom names stay in the name book so a device that returns later gets
// its name back.
func pruneLANDevices(ctx *Ctx, cutoff float64) {
	ctx.Store.mu.Lock()
	_, _ = ctx.Store.db.Exec("DELETE FROM lan_devices WHERE last_seen < ?", cutoff)
	ctx.Store.mu.Unlock()
}

func ListLANDevices(ctx *Ctx) ([]LANDevice, error) {
	if ctx == nil || ctx.Store == nil {
		return []LANDevice{}, nil
	}
	purgeWindowsMulticastLANDevices(ctx)
	now := Now()
	ctx.Store.mu.Lock()
	rows, err := ctx.Store.db.Query(
		`SELECT mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen
		 FROM lan_devices ORDER BY last_seen DESC, ip ASC`)
	ctx.Store.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LANDevice{}
	for rows.Next() {
		var d LANDevice
		var randInt int
		if err := rows.Scan(&d.MAC, &d.IP, &d.Hostname, &d.CustomName, &d.Vendor, &d.Services, &d.Role, &randInt, &d.FirstSeen, &d.LastSeen); err != nil {
			return nil, err
		}
		d.RandomizedMAC = randInt != 0
		d.Online = now-d.LastSeen <= 600 // seen in last 10 min
		out = append(out, d)
	}
	return out, rows.Err()
}

// lanDeviceKey validates the mac field of rename/forget requests: either a
// real MAC or the "ip:<addr>" form used for MAC-less probe-discovered rows.
func lanDeviceKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "ip:") {
		ip := net.ParseIP(strings.TrimPrefix(raw, "ip:"))
		if ip == nil || ip.To4() == nil {
			return ""
		}
		return raw
	}
	return normalizeMAC(raw)
}

func handleLANDevicesPost(ctx *Ctx, data map[string]any, w http.ResponseWriter) {
	action := StrOf(data["action"])
	switch action {
	case "scan":
		// the panel's Scan forgets the list and rebuilds it from the scan
		devs, err := discoverLAN(ctx, true)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "devices": devs, "mac_hidden": lanMACHidden()})
	case "open_lan_settings":
		if err := openLANSettings(); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case "rename":
		mac := lanDeviceKey(StrOf(data["mac"]))
		if mac == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "invalid mac"})
			return
		}
		name := strings.TrimSpace(StrOf(data["name"]))
		ctx.Store.mu.Lock()
		_, err := ctx.Store.db.Exec("UPDATE lan_devices SET custom_name = ? WHERE mac = ?", name, mac)
		ctx.Store.mu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// the name book keeps it for the next time the list is rebuilt
		setLANName(ctx, mac, name)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "forget":
		mac := lanDeviceKey(StrOf(data["mac"]))
		if mac == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "invalid mac"})
			return
		}
		ctx.Store.mu.Lock()
		_, err := ctx.Store.db.Exec("DELETE FROM lan_devices WHERE mac = ?", mac)
		ctx.Store.mu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// forgotten for good: the name goes with the row, or it would come
		// back with the device at the next scan
		setLANName(ctx, mac, "")
		writeJSON(w, 200, map[string]any{"ok": true})
	case "note_new":
		enabled, _ := data["enabled"].(bool)
		val := "0"
		if enabled {
			val = "1"
		}
		if err := ctx.Store.SetMeta("lan_note_new_devices", val); err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "note_new_devices": enabled})
	default:
		writeJSON(w, 400, map[string]any{"ok": false, "error": "unknown lan action"})
	}
}
