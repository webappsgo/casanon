package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func cleanupSecurityFiles(configDir, backupDir string, now time.Time) error {
	var failures []error
	if configDir != "" {
		retiredKey := filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")
		if err := removeSecurityFileBefore(retiredKey, now.Add(-30*24*time.Hour)); err != nil {
			failures = append(failures, err)
		}
	}
	if backupDir != "" {
		if err := removePremigrationSnapshots(filepath.Join(backupDir, "premigration"), now.Add(-7*24*time.Hour)); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func removeSecurityFileBefore(path string, cutoff time.Time) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect security-retention file: %w", err)
	}
	if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove expired security-retention file: %w", err)
	}
	return nil
}

func removePremigrationSnapshots(dir string, cutoff time.Time) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pre-migration snapshots: %w", err)
	}
	var failures []error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		parts := strings.Split(entry.Name(), ".")
		if len(parts) < 3 {
			continue
		}
		createdAt, parseErr := time.Parse("20060102T150405Z", parts[len(parts)-2])
		if parseErr != nil || !createdAt.Before(cutoff) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, statErr := os.Lstat(path)
		if statErr != nil {
			failures = append(failures, fmt.Errorf("inspect pre-migration snapshot %q: %w", entry.Name(), statErr))
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if removeErr := os.Remove(path); removeErr != nil {
			failures = append(failures, fmt.Errorf("remove pre-migration snapshot %q: %w", entry.Name(), removeErr))
		}
	}
	return errors.Join(failures...)
}
