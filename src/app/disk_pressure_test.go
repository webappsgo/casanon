package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/server"
)

type diskCleanupBackupStub struct {
	server.BackupAdminOperations
	called bool
}

func (s *diskCleanupBackupStub) ApplyRetention(context.Context) error {
	s.called = true
	return nil
}

func TestCleanupDiskPressureConfinesTemporaryCleanupToOwnedCacheFiles(t *testing.T) {
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	tempDir := filepath.Join(cacheDir, "tmp")
	logDir := filepath.Join(root, "logs")
	dataDir := filepath.Join(root, "data")
	nestedTempDir := filepath.Join(tempDir, "nested")
	outsideTempDir := filepath.Join(root, "outside")
	for _, dir := range []string{nestedTempDir, logDir, dataDir, outsideTempDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	old := time.Now().Add(-48 * time.Hour)
	paths := map[string]time.Time{
		filepath.Join(tempDir, "casanon-owned-old"):             old,
		filepath.Join(nestedTempDir, "casanon-nested-old"):      old,
		filepath.Join(tempDir, "operator-old"):                  old,
		filepath.Join(tempDir, "casanon"):                       old,
		filepath.Join(tempDir, "casanon-owned-new"):             time.Now(),
		filepath.Join(dataDir, "casanon-outside-old"):           old,
		filepath.Join(outsideTempDir, "casanon-symlink-target"): old,
		filepath.Join(logDir, "old.log"):                        old,
		filepath.Join(logDir, "current.log"):                    time.Now(),
	}
	for path := range paths {
		if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for path, modified := range paths {
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
	}

	link := filepath.Join(tempDir, "casanon-symlink")
	target := filepath.Join(outsideTempDir, "casanon-symlink-target")
	symlinkCreated := false
	if err := os.Symlink(target, link); err != nil {
		t.Logf("symlink is unavailable in this environment: %v", err)
	} else {
		symlinkCreated = true
	}
	linkDir := filepath.Join(tempDir, "casanon-linked-dir")
	if err := os.Symlink(outsideTempDir, linkDir); err != nil {
		t.Logf("directory symlink is unavailable in this environment: %v", err)
	} else {
		if _, err := os.Stat(filepath.Join(linkDir, "casanon-symlink-target")); err != nil {
			t.Fatalf("directory symlink does not expose its target: %v", err)
		}
	}

	backups := &diskCleanupBackupStub{}
	activeLog := filepath.Join(logDir, "scheduler.log")
	if err := os.WriteFile(activeLog, []byte("active"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(activeLog, old, old); err != nil {
		t.Fatal(err)
	}
	if err := cleanupDiskPressure(context.Background(), logDir, cacheDir, "casanon", 1, backups, "scheduler.log"); err != nil {
		t.Fatal(err)
	}
	if !backups.called {
		t.Fatal("backup retention was not applied")
	}

	for _, path := range []string{
		filepath.Join(tempDir, "casanon-owned-old"),
		filepath.Join(nestedTempDir, "casanon-nested-old"),
		filepath.Join(logDir, "old.log"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("expired owned file %q remains, lstat error = %v", path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(tempDir, "operator-old"),
		filepath.Join(tempDir, "casanon"),
		filepath.Join(tempDir, "casanon-owned-new"),
		filepath.Join(dataDir, "casanon-outside-old"),
		filepath.Join(outsideTempDir, "casanon-symlink-target"),
		filepath.Join(logDir, "current.log"),
		activeLog,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("unrelated, recent, outside-root, or active file %q was removed: %v", path, err)
		}
	}
	if symlinkCreated {
		info, err := os.Lstat(link)
		if err != nil {
			t.Errorf("symlink %q was removed: %v", link, err)
		} else if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("path %q is no longer a symlink", link)
		}
	}
	if info, err := os.Lstat(linkDir); err == nil && info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("path %q is no longer a symlink", linkDir)
	} else if err != nil && !os.IsNotExist(err) {
		t.Errorf("could not inspect directory symlink %q: %v", linkDir, err)
	}

	if err := cleanupDiskPressure(context.Background(), logDir, cacheDir, "casanon", 1, backups, "scheduler.log"); err != nil {
		t.Fatalf("second cleanup was not idempotent: %v", err)
	}
}

func TestCleanupDiskPressureAllowsMissingCacheTempDirectory(t *testing.T) {
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cleanupDiskPressure(context.Background(), logDir, cacheDir, "casanon", 0, nil); err != nil {
		t.Fatalf("cleanup with no cache temp directory failed: %v", err)
	}
}
