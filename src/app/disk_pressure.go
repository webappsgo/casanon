package app

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/server"
)

func cleanupDiskPressure(ctx context.Context, logDir, cacheDir, internalName string, logRetentionDays int, backups server.BackupAdminOperations, activeLogs ...string) error {
	var cleanupErrors []error
	if backups != nil {
		if err := backups.ApplyRetention(ctx); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	cutoff := time.Now().UTC().Add(-time.Duration(logRetentionDays) * 24 * time.Hour)
	if logRetentionDays > 0 && logDir != "" {
		active := make(map[string]struct{}, len(activeLogs))
		for _, name := range activeLogs {
			active[filepath.Base(name)] = struct{}{}
		}
		if err := removeOlderRegularFiles(ctx, logDir, cutoff, func(name string) bool {
			_, isActive := active[name]
			return !isActive
		}); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	if cacheDir != "" && internalName != "" {
		temporaryDir := filepath.Join(cacheDir, "tmp")
		prefix := internalName + "-"
		if err := removeOlderRegularFiles(ctx, temporaryDir, time.Now().UTC().Add(-24*time.Hour), func(name string) bool {
			return strings.HasPrefix(name, prefix)
		}); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	return errors.Join(cleanupErrors...)
}

func removeOlderRegularFiles(ctx context.Context, root string, cutoff time.Time, eligible func(string) bool) error {
	var cleanupErrors []error
	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if path == root && errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			cleanupErrors = append(cleanupErrors, walkErr)
			if entry != nil && entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() || !eligible(entry.Name()) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			cleanupErrors = append(cleanupErrors, err)
			return nil
		}
		if !info.ModTime().Before(cutoff) {
			return nil
		}
		if err := os.Remove(path); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
		return nil
	})
	if walkErr != nil {
		cleanupErrors = append(cleanupErrors, walkErr)
	}
	return errors.Join(cleanupErrors...)
}
