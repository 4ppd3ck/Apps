// Command landiag runs wTower's LAN discovery pipeline standalone — the same
// subnet sweep, `arp -a` read and native RIB read the dashboard's Scan button
// triggers — and prints every stage, so discovery can be checked from a
// terminal without the dashboard or the launcher.
//
// From the app folder:   go run ./cmd/landiag
// Machine-readable:      go run ./cmd/landiag -json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"wtower"
)

func main() {
	asJSON := flag.Bool("json", false, "print the raw JSON report")
	flag.Parse()

	rep := wtower.DiagLANScan()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	fmt.Printf("subnets swept : %v  (%d UDP probes, took %s)\n", rep.Prefixes, rep.Probes, rep.SweepTook)
	fmt.Printf("gateway       : %s\n", rep.Gateway)
	fmt.Printf("arp -a        : %d raw lines, %d parsed pairs", rep.ARPRawLines, rep.ARPExecPairs)
	if rep.ARPExecErr != "" {
		fmt.Printf("  [error: %s]", rep.ARPExecErr)
	}
	fmt.Println()
	fmt.Printf("native RIB    : %d pairs\n", rep.NativeRIB)
	fmt.Printf("probed alive  : %d hosts (ping + TCP)\n", rep.ProbedAlive)
	fmt.Printf("devices       : %d\n", len(rep.Devices))
	for _, d := range rep.Devices {
		vendor := d.Vendor
		if vendor == "" {
			vendor = "-"
		}
		name := d.Hostname
		if name == "" {
			name = "-"
		}
		role := d.Role
		if role == "" {
			role = "-"
		}
		fmt.Printf("  %-15s %-32s %-30s %s\n", d.IP, name, vendor, role)
	}
	fmt.Println("verdict       :", rep.Verdict)
}
