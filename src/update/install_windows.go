//go:build windows

package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openStagedFile(path, expectedOwner string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errors.New("staged binary is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open staged binary: %w", err)
	}
	after, statErr := file.Stat()
	if statErr != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged binary changed while it was opened")
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = file.Close()
		return nil, errors.New("staged binary owner does not match the service account")
	}
	ownerSID, _, ownerErr := descriptor.Owner()
	if ownerErr != nil || ownerSID == nil || expectedOwner == "" || ownerSID.String() != expectedOwner {
		_ = file.Close()
		return nil, errors.New("staged binary owner does not match the service account")
	}
	return file, nil
}

func FileOwnerIdentity(path string) (string, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	return owner.String(), nil
}

func openPendingFile(path string) (*os.File, error) {
	return openRegularFile(path)
}

func openMarker(path string) (*os.File, error) {
	return openRegularFile(path)
}

func openRegularFile(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("update state is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, statErr := file.Stat()
	if statErr != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("update state changed while it was opened")
	}
	return file, nil
}

func syncDirectory(path string) error {
	return nil
}

func restorePreviousBinary(currentPath, previousPath string) error {
	info, err := os.Lstat(previousPath)
	if err != nil {
		return fmt.Errorf("inspect preserved binary: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("preserved binary is not a regular file")
	}
	failedPath := currentPath + ".failed"
	if _, err := os.Lstat(failedPath); err == nil {
		return errors.New("failed candidate file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(currentPath, failedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("move failed candidate aside: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		if restoreErr := os.Rename(failedPath, currentPath); restoreErr != nil {
			return errors.Join(fmt.Errorf("restore preserved binary: %w", err), fmt.Errorf("put failed candidate back: %w", restoreErr))
		}
		return fmt.Errorf("restore preserved binary: %w", err)
	}
	if err := os.Remove(failedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove failed candidate: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}
