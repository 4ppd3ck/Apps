//go:build darwin

package wtower

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// lanHelperIcon is the app icon — the file the launcher shows too — embedded
// so the helper bundle carries it however wTower itself was installed.
//
//go:embed icon.png
var lanHelperIcon []byte

// launchServicesRegister is the system tool that re-registers an app bundle
// with Launch Services.
const launchServicesRegister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

// macOS 15+ gates the local network per app. Until the app macOS holds
// responsible for a process is allowed Local Network access, the kernel
// withholds the neighbor (ARP) table and anonymizes interface MACs, while
// unicast still flows. The prompt only exists for apps, so a plain binary is
// never asked — whatever launched it would be asked in its place. wTower
// keeps this to itself instead: it copies its own binary into a tiny app
// bundle (ensureLANHelperBundle) and has Launch Services run that copy
// (lanHelperSnapshot). macOS treats that copy as its own app, asks for wTower
// by name, and lets it read the table once allowed.

// neighborTableHidden reports whether macOS withheld the neighbor table on a
// subnet this host demonstrably sits on: not one row from either source,
// although the sweep just probed the subnet (the gateway's entry alone would
// show otherwise).
func neighborTableHidden(arpPairs, nativePairs, subnets int) bool {
	return subnets > 0 && arpPairs == 0 && nativePairs == 0
}

// ensureLANHelperBundle writes wTower's helper app into dir — this binary in
// an app bundle carrying NSLocalNetworkUsageDescription — refreshing it
// whenever the binary or the plist changes. It returns the bundle path.
func ensureLANHelperBundle(dir string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	src, err := os.Stat(self)
	if err != nil {
		return "", err
	}
	plist := lanHelperInfoPlist()
	// The stamp lives next to the bundle, never inside it: anything extra in
	// Contents/ breaks the seal codesign puts on it.
	stamp := fmt.Sprintf("%x", sha256.Sum256([]byte(
		fmt.Sprintf("%d:%d\n%s", src.Size(), src.ModTime().UnixNano(), plist))))
	stampPath := filepath.Join(dir, "helper.stamp")
	bundle := filepath.Join(dir, lanHelperBundle)
	if old, err := os.ReadFile(stampPath); err == nil && string(old) == stamp {
		return bundle, nil
	}
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	target := filepath.Join(macOS, lanHelperExec)
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		return "", err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	// temp file + rename: a helper still running an earlier answer keeps
	// running its own image
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"),
		[]byte(plist), 0o644); err != nil {
		return "", err
	}
	// the app icon, as macOS draws it in the prompt and in Settings
	if icns, err := icnsFromPNG(lanHelperIcon); err == nil {
		res := filepath.Join(bundle, "Contents", "Resources")
		if os.MkdirAll(res, 0o755) == nil {
			_ = os.WriteFile(filepath.Join(res, "AppIcon.icns"), icns, 0o644)
		}
	}
	// A helper renamed since the last build must not leave its earlier
	// bundle behind: with two apps sharing the identifier, Launch Services
	// could answer with either one's name and icon.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if n == lanHelperBundle || !strings.HasSuffix(n, ".app") {
				continue
			}
			old := filepath.Join(dir, n)
			_ = os.RemoveAll(old)
			_ = exec.Command(launchServicesRegister, "-u", old).Run()
		}
	}
	// ad-hoc, no keychain: seals the bundle around the copied binary
	if codesign, err := exec.LookPath("codesign"); err == nil {
		_ = exec.Command(codesign, "--force", "--sign", "-", bundle).Run()
	}
	// a fresh Launch Services registration, so the name and icon show at once
	_ = exec.Command(launchServicesRegister, "-f", bundle).Run()
	if err := os.WriteFile(stampPath, []byte(stamp), 0o644); err != nil {
		return "", err
	}
	return bundle, nil
}

// lanHelperSnapshot launches the helper and waits up to wait for its answer.
// ok is false when no table arrived in time — most often the Allow prompt is
// still up; the helper keeps running on its own then and writes the answer
// for lanHelperAnswered to pick up.
func lanHelperSnapshot(ctx *Ctx, wait time.Duration) (LANSnapshot, bool) {
	dir := lanHelperDir(ctx)
	if dir == "" {
		return LANSnapshot{}, false
	}
	bundle, err := ensureLANHelperBundle(dir)
	if err != nil {
		return LANSnapshot{}, false
	}
	path := filepath.Join(dir, lanHelperSnapshotFile)
	_ = os.Remove(path)
	if open, err := exec.LookPath("open"); err == nil {
		// -W makes open wait for the helper; its exit status is ignored on
		// purpose — a helper that answers at once can exit before open gets
		// a handle on it, which open reports as an error.
		go func() {
			_ = exec.Command(open, "-n", "-W", bundle, "--args", "--lan-snapshot", path).Run()
		}()
	}
	if !waitLANSnapshotFile(path, wait) {
		return LANSnapshot{}, false
	}
	snap, ok := readLANSnapshot(path)
	_ = os.Remove(path)
	return snap, ok && len(snap.Neighbors) > 0
}

// lanHelperAnswered reports whether a helper launched by an earlier scan has
// written an answer holding a neighbor table.
func lanHelperAnswered(ctx *Ctx) bool {
	dir := lanHelperDir(ctx)
	if dir == "" {
		return false
	}
	snap, ok := readLANSnapshot(filepath.Join(dir, lanHelperSnapshotFile))
	return ok && len(snap.Neighbors) > 0
}

// lanSnapshot reads what Local Network access reveals: the neighbor table
// and this host's own interfaces.
func lanSnapshot() LANSnapshot {
	interfaces, _ := localInterfaces()
	return LANSnapshot{Neighbors: nativeARPTable(), Interfaces: interfaces}
}

// RunLANHelper is the `--lan-snapshot PATH` mode: the copy of this binary
// inside the helper bundle starts here. It asks for the grant (knockLAN)
// until the neighbor table opens up, writes what it read, and exits.
func RunLANHelper(path string) int {
	deadline := time.Now().Add(lanHelperTimeout)
	for {
		knockLAN()
		snap := lanSnapshot()
		if len(snap.Neighbors) == 0 && time.Now().Before(deadline) {
			time.Sleep(2 * time.Second)
			continue
		}
		data, err := json.Marshal(snap)
		if err != nil {
			return 1
		}
		// temp file + rename, so a reader never sees a half-written answer
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return 1
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return 1
		}
		if len(snap.Neighbors) == 0 {
			return 1 // never allowed — the answer says so by being empty
		}
		return 0
	}
}

// knockLAN makes one attempt macOS refuses until the app is allowed Local
// Network access: a datagram to the global broadcast address. The attempt is
// what makes the system show its Allow prompt — unicast (the sweep's probes)
// never trips the gate, and reading the table is refused silently, so
// without this the helper would wait for a prompt that never comes.
// Port 9 is discard, and nothing answers a broadcast.
func knockLAN() {
	c, err := net.DialTimeout("udp4", "255.255.255.255:9", time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte{0})
}

// interfaceMAC returns the hardware address in use on an interface when the
// interface list anonymizes it. ipconfig is served by a system daemon, so the
// lease's client hardware address (chaddr) is still the real one.
func interfaceMAC(iface string) string {
	if iface == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, findSysBin("ipconfig", "/usr/sbin/ipconfig"),
		"getpacket", iface).Output()
	if err != nil {
		return ""
	}
	return dhcpChaddr(string(out))
}

// openLANSettings opens System Settings › Privacy & Security › Local Network,
// where wTower's Local Network access is granted or revoked.
func openLANSettings() error {
	return exec.Command(findSysBin("open", "/usr/bin/open"),
		"x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork").Start()
}
