//go:build !windows

package main

import (
	"os"
	"syscall"
)

// diskUsage returns total and available bytes on the filesystem containing path.
func diskUsage(path string) (total, free int64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := int64(st.Bsize)
	total = int64(st.Blocks) * bsize
	free = int64(st.Bavail) * bsize
	return total, free
}

// fileDiskSize returns the effective on-disk byte size of a regular file,
// capping sparse files at their actually allocated 512-byte blocks.
func fileDiskSize(info os.FileInfo, _ string) int64 {
	sz := info.Size()
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		alloc := int64(st.Blocks) * 512
		if alloc < sz {
			return alloc
		}
	}
	return sz
}
