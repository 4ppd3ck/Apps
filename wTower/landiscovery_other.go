//go:build !darwin

package wtower

import (
	"errors"
	"time"
)

// Only macOS withholds the neighbor table (see landiscovery_darwin.go); the
// other platforms read `arp -a` outright, so there is nothing to detect,
// recover, ask for or open.
func neighborTableHidden(arpPairs, nativePairs, subnets int) bool { return false }

func interfaceMAC(iface string) string { return "" }

func knockLAN() {}

// lanHelperIcon has no bundle to go into here; the icon test skips on nil.
var lanHelperIcon []byte

func openLANSettings() error {
	return errors.New("Local Network settings exist only on macOS")
}

func lanHelperSnapshot(ctx *Ctx, wait time.Duration) (LANSnapshot, bool) {
	return LANSnapshot{}, false
}

func lanHelperAnswered(ctx *Ctx) bool { return false }

// RunLANHelper has no helper to run here; the flag is still accepted so the
// one binary behaves the same everywhere.
func RunLANHelper(path string) int { return 1 }
