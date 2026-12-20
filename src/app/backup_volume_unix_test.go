//go:build !windows

package app

import (
	"testing"
)

func TestBackupVolumeBytesReportsCapacityAndMissingPath(t *testing.T) {
	bytes, err := backupVolumeBytes(t.TempDir())
	if err != nil || bytes <= 0 {
		t.Fatalf("backup volume capacity = %d, err = %v", bytes, err)
	}
	if _, err := backupVolumeBytes(t.TempDir() + "/missing"); err == nil {
		t.Fatal("missing backup volume path was accepted")
	}
}
