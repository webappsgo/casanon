//go:build !windows

package app

import (
	"fmt"
	"syscall"
)

func backupVolumeBytes(path string) (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, fmt.Errorf("inspect backup volume: %w", err)
	}
	if stat.Bsize <= 0 {
		return 0, fmt.Errorf("backup volume block size is invalid")
	}
	if stat.Blocks > uint64(^uint64(0)>>1)/uint64(stat.Bsize) {
		return 0, fmt.Errorf("backup volume capacity overflows")
	}
	return int64(stat.Blocks * uint64(stat.Bsize)), nil
}
