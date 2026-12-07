//go:build !darwin

package wtower

// nativeARPTable is the darwin RIB reader; other platforms keep parsing
// `arp -a` output via ParseARPTable, which works normally there.
func nativeARPTable() map[string]string { return nil }
