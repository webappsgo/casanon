//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareConfigParentMakesServiceConfigTraversable(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "webappsgo")
	configDir := filepath.Join(parent, "casanon")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := prepareConfigParent(configDir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("config parent mode = %04o, want 0755", info.Mode().Perm())
	}
}
