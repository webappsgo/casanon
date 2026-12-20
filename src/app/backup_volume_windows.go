//go:build windows

package app

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func backupVolumeBytes(path string) (int64, error) {
	directory, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &free); err != nil {
		return 0, fmt.Errorf("inspect backup volume: %w", err)
	}
	if total > uint64(^uint64(0)>>1) {
		return 0, fmt.Errorf("backup volume capacity overflows")
	}
	return int64(total), nil
}
