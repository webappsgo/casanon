//go:build !windows

package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func openNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openStagedFile(path string, expectedOwner string) (*os.File, error) {
	file, err := openNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("open staged binary without following symlinks: %w", err)
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged binary is not a regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid, parseErr := strconv.ParseUint(expectedOwner, 10, 32)
	if !ok || parseErr != nil || stat.Uid != uint32(uid) {
		_ = file.Close()
		return nil, errors.New("staged binary owner does not match the service user")
	}
	return file, nil
}

// FileOwnerIdentity returns the numeric Unix UID that must own a staged
// update before the privileged startup copies it into the install directory.
func FileOwnerIdentity(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("file owner identity is unavailable")
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), nil
}

func openPendingFile(path string) (*os.File, error) {
	return openNoFollow(path)
}

func openMarker(path string) (*os.File, error) {
	return openNoFollow(path)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func restorePreviousBinary(currentPath, previousPath string) error {
	info, err := os.Lstat(previousPath)
	if err != nil {
		return fmt.Errorf("inspect preserved binary: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("preserved binary is not a regular file")
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		return fmt.Errorf("restore preserved binary: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}
