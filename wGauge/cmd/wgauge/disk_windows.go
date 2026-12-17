//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	getDiskFreeSpaceEx    = kernel32.NewProc("GetDiskFreeSpaceExW")
	getCompressedFileSize = kernel32.NewProc("GetCompressedFileSizeW")
)

// diskUsage returns total and available bytes on the filesystem containing path.
func diskUsage(path string) (total, free int64) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0
	}
	var avail, tot, totFree uint64
	r1, _, _ := getDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&avail)),
		uintptr(unsafe.Pointer(&tot)),
		uintptr(unsafe.Pointer(&totFree)),
	)
	if r1 == 0 {
		return 0, 0
	}
	return int64(tot), int64(avail)
}

// fileDiskSize returns the effective on-disk byte size of a regular file,
// capping sparse or NTFS-compressed files at their allocated bytes on disk.
func fileDiskSize(info os.FileInfo, path string) int64 {
	sz := info.Size()
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return sz
	}
	var high uint32
	low, _, callErr := getCompressedFileSize.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&high)))
	if low == 0xFFFFFFFF && callErr != syscall.Errno(0) {
		return sz
	}
	alloc := int64(high)<<32 | int64(low)
	if alloc < sz {
		return alloc
	}
	return sz
}
