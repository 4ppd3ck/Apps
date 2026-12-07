// wTower's LAN helper and the shared steps of recording a scan: what the
// helper answers, how this host's interfaces and a scan's neighbors are
// folded in, and how one sighting is stored. The macOS side that launches
// the helper is landiscovery_darwin.go.
package wtower

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// lanHelperBundle / lanHelperExec name the helper app and its executable
	// inside it; lanHelperSnapshotFile is where the helper writes its answer.
	lanHelperBundle       = "wTower.app"
	lanHelperExec         = "WTowerLAN"
	lanHelperSnapshotFile = "snapshot.json"

	// lanHelperTimeout is how long the helper keeps asking for Local Network
	// access before it gives up — the time the user has to answer the Allow
	// prompt.
	lanHelperTimeout = 2 * time.Minute

	// lanHelperAnswer is how long a scan waits for that answer: an
	// already-allowed helper takes about a second, the Allow prompt takes as
	// long as the user does — the scan goes ahead without it then, and
	// watchLANGrant folds the answer in when it comes.
	lanHelperAnswer = 6 * time.Second
)

// lanHelperDir is where the helper app and its answer live, under the data
// dir ("" when there is no config to resolve it from).
func lanHelperDir(ctx *Ctx) string {
	if ctx == nil || ctx.Cfg == nil {
		return ""
	}
	return filepath.Join(ctx.Cfg.DataDir(), "lan-helper")
}

// LANSnapshot is what the LAN helper hands back: the neighbor table and this
// host's interfaces as seen with Local Network access (macOS).
type LANSnapshot struct {
	Neighbors  map[string]string `json:"neighbors"`  // mac -> ip
	Interfaces map[string]string `json:"interfaces"` // this host's: mac -> ip
}

// readLANSnapshot reads a helper answer; ok stays false until it exists and
// parses.
func readLANSnapshot(path string) (LANSnapshot, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return LANSnapshot{}, false
	}
	var snap LANSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return LANSnapshot{}, false
	}
	return snap, true
}

// waitLANSnapshotFile reports whether the helper's answer shows up at path
// within wait. The helper writes it through a temp file + rename, so a file
// that exists is always complete.
func waitLANSnapshotFile(path string, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// lanHelperInfoPlist renders the helper app's Info.plist. The usage
// description is the one thing macOS needs to be able to show its prompt.
func lanHelperInfoPlist() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>` + lanHelperExec + `</string>
  <key>CFBundleIdentifier</key><string>local.wtower.lan</string>
  <key>CFBundleName</key><string>wTower</string>
  <key>CFBundleDisplayName</key><string>wTower</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>wTower lists the devices on your local network with their hardware addresses.</string>
</dict>
</plist>
`
}

// localInterfaces lists this host's non-loopback interfaces that carry an
// IPv4 address: each MAC -> its first IPv4 address, and the MACs as the set
// behind the "self" role. macOS anonymizes a hardware address to
// 02:00:00:00:00:00 while Local Network access is missing, so an interface
// that reports no usable MAC asks the DHCP lease for the address in use.
func localInterfaces() (map[string]string, map[string]bool) {
	addrs := map[string]string{}
	self := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return addrs, self
	}
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagLoopback) != 0 || (ifc.Flags&net.FlagUp) == 0 {
			continue
		}
		mac := normalizeMAC(ifc.HardwareAddr.String())
		list, _ := ifc.Addrs()
		for _, a := range list {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}
			if mac == "" {
				mac = interfaceMAC(ifc.Name)
			}
			if mac != "" {
				addrs[mac] = ipNet.IP.String()
				self[mac] = true
			}
			break
		}
	}
	return addrs, self
}

// mergeLANSnapshot folds a helper answer into a scan: the neighbor table it
// read, and this host's interfaces as seen with access (the "self" role).
// Rows the scan already has are kept — it only fills gaps.
func mergeLANSnapshot(seen map[string]string, selfMACs map[string]bool, snap LANSnapshot) {
	for mac, ip := range snap.Interfaces {
		if mac == "" {
			continue
		}
		selfMACs[mac] = true
		if _, ok := seen[mac]; !ok {
			seen[mac] = ip
		}
	}
	for mac, ip := range snap.Neighbors {
		if _, ok := seen[mac]; !ok {
			seen[mac] = ip
		}
	}
}

// lanNoteNew reports whether the user asked to be told about new devices.
func lanNoteNew(ctx *Ctx) bool {
	v, _ := ctx.Store.GetMeta("lan_note_new_devices")
	return v == "1"
}

// lanNamesKey is the meta row holding the name book.
const lanNamesKey = "lan_device_names"

// lanNamesMu serializes the name book's read-modify-write.
var lanNamesMu sync.Mutex

// lanNames is the name book: the custom names given to devices, by device
// key ("ip:<addr>" for as long as a device is known by address only). It
// lives apart from the rows so a name outlives them — every Scan rebuilds
// the list and drops whatever that one scan misses, a phone asleep at that
// moment — and hands a device its name back when it answers again. A book
// that fails to parse reads as empty.
func lanNames(ctx *Ctx) map[string]string {
	names := map[string]string{}
	if raw, _ := ctx.Store.GetMeta(lanNamesKey); raw != "" {
		_ = json.Unmarshal([]byte(raw), &names)
	}
	return names
}

// saveLANNames stores the name book; callers hold lanNamesMu.
func saveLANNames(ctx *Ctx, names map[string]string) {
	data, err := json.Marshal(names)
	if err != nil {
		return
	}
	_ = ctx.Store.SetMeta(lanNamesKey, string(data))
}

// setLANName writes one entry of the name book. An empty name removes the
// entry: that is how forget — and a rename back to the host name — let go
// of a device for good.
func setLANName(ctx *Ctx, mac, name string) {
	lanNamesMu.Lock()
	defer lanNamesMu.Unlock()
	names := lanNames(ctx)
	if name = strings.TrimSpace(name); name == "" {
		if _, ok := names[mac]; !ok {
			return
		}
		delete(names, mac)
	} else {
		names[mac] = name
	}
	saveLANNames(ctx, names)
}

// moveLANName re-keys a device's entry from its probe key to its hardware
// address — the device's key from then on — unless that key already carries
// a name of its own.
func moveLANName(ctx *Ctx, from, to string) {
	lanNamesMu.Lock()
	defer lanNamesMu.Unlock()
	names := lanNames(ctx)
	if _, ok := names[from]; !ok {
		return
	}
	if names[to] == "" {
		names[to] = names[from]
	}
	delete(names, from)
	saveLANNames(ctx, names)
}

// restoreLANNames hands the name book to the rows a scan recorded: each
// named key fills in a row that came back without a custom name. A row that
// already carries one keeps it.
func restoreLANNames(ctx *Ctx, names map[string]string) {
	for mac, name := range names {
		if name == "" {
			continue
		}
		ctx.Store.mu.Lock()
		_, _ = ctx.Store.db.Exec(
			`UPDATE lan_devices SET custom_name = ? WHERE mac = ? AND custom_name = ''`,
			name, mac)
		ctx.Store.mu.Unlock()
	}
}

// recordLANSighting stores one neighbor sighting — upsert keyed by MAC, with
// its role, vendor and reverse-DNS name — folding in any earlier MAC-less
// probe row and noting a first sighting as a lan_new_device event. known
// holds the MAC keys the list held before a fresh scan wiped it (nil after
// an ordinary scan): those re-record silently instead of re-noting. It
// returns whether the device was already known.
func recordLANSighting(ctx *Ctx, mac, ip, role string, now float64, noteNew bool, known map[string]bool) bool {
	var existed int
	ctx.Store.mu.Lock()
	_ = ctx.Store.db.QueryRow("SELECT COUNT(*) FROM lan_devices WHERE mac = ?", mac).Scan(&existed)
	ctx.Store.mu.Unlock()

	vendor := LookupMACVendor(mac)
	randMAC := 0
	if IsRandomizedMAC(mac) {
		randMAC = 1
	}
	hostname := ""
	if names, err := net.LookupAddr(ip); err == nil && len(names) > 0 {
		hostname = strings.TrimSuffix(names[0], ".")
	}

	ctx.Store.mu.Lock()
	_, err := ctx.Store.db.Exec(
		`INSERT INTO lan_devices (mac, ip, hostname, custom_name, vendor, services, role, randomized_mac, first_seen, last_seen)
		 VALUES (?, ?, ?, '', ?, '', ?, ?, ?, ?)
		 ON CONFLICT(mac) DO UPDATE SET
		   ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE lan_devices.ip END,
		   hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE lan_devices.hostname END,
		   vendor = CASE WHEN lan_devices.vendor = '' THEN excluded.vendor ELSE lan_devices.vendor END,
		   role = CASE WHEN excluded.role != '' THEN excluded.role ELSE lan_devices.role END,
		   randomized_mac = excluded.randomized_mac,
		   last_seen = excluded.last_seen`,
		mac, ip, hostname, vendor, role, randMAC, now, now)
	ctx.Store.mu.Unlock()
	if err != nil {
		return existed > 0
	}
	mergeProbeRow(ctx, ip, mac)
	if existed == 0 && noteNew && role != "self" && !known[mac] {
		detail := fmt.Sprintf("New LAN device %s (%s)", ip, mac)
		if vendor != "" {
			detail += " — " + vendor
		}
		_ = ctx.Store.Insert(&Event{
			Ts:       now,
			Category: "network",
			Kind:     "lan_new_device",
			App:      hostname,
			Remote:   ip,
			Detail:   detail,
		})
	}
	return existed > 0
}

// addLANNeighbors records a scan's neighbors (mac -> ip), giving the gateway
// and this host their roles. known is the fresh-scan suppression set (nil is
// fine — nothing reads as suppressed).
func addLANNeighbors(ctx *Ctx, seen map[string]string, selfMACs map[string]bool, gwIP string, now float64, noteNew bool, known map[string]bool) {
	for mac, ip := range seen {
		role := ""
		if ip != "" && ip == gwIP {
			role = "gateway"
		} else if selfMACs[mac] {
			role = "self"
		}
		recordLANSighting(ctx, mac, ip, role, now, noteNew, known)
	}
}
