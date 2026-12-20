package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAppPathResolvesRelativeAndDanglingLinks(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(root, "config-link")
	if err := os.Symlink("target", dirLink); err != nil {
		t.Fatal(err)
	}
	resolvedDir, linked, err := resolveAppPath(dirLink)
	if err != nil || !linked || resolvedDir != targetDir {
		t.Fatalf("resolveAppPath(%q) = %q, %t, %v", dirLink, resolvedDir, linked, err)
	}
	fileLink := filepath.Join(targetDir, "secrets.yml")
	fileTarget := filepath.Join(targetDir, "credentials", "secrets.yml")
	if err := os.Symlink(filepath.Join("credentials", "secrets.yml"), fileLink); err != nil {
		t.Fatal(err)
	}
	resolvedFile, linked, err := resolveAppPath(fileLink)
	if err != nil || !linked || resolvedFile != fileTarget {
		t.Fatalf("resolveAppPath(%q) = %q, %t, %v", fileLink, resolvedFile, linked, err)
	}
}

func TestResolveAppPathRejectsSymlinkLoops(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.Symlink(second, first); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(first, second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveAppPath(first); err == nil {
		t.Fatal("resolveAppPath accepted a symlink loop")
	}
}

func TestResolveAppPathResolvesDanglingDirectoryLink(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(root, "server.d")
	target := filepath.Join(root, "drop-ins")
	if err := os.Symlink("drop-ins", link); err != nil {
		t.Fatal(err)
	}
	resolved, linked, err := resolveAppPath(link)
	if err != nil || !linked || resolved != target {
		t.Fatalf("resolveAppPath(%q) = %q, %t, %v", link, resolved, linked, err)
	}
	if err := os.MkdirAll(resolved, 0700); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.d symlink was replaced: mode=%v err=%v", info, err)
	}
}

func TestWritePrivateFilePreservesAppFileSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "secrets-target.yml")
	link := filepath.Join(root, "secrets.yml")
	if err := os.WriteFile(target, []byte("old: value\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(link, []byte("server:\n  token: secret\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("secrets.yml symlink was replaced: mode=%v err=%v", info, err)
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "server:\n  token: secret\n" {
		t.Fatalf("symlink target contents = %q, err=%v", contents, err)
	}
	info, err = os.Stat(target)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("symlink target mode = %v, err=%v", info, err)
	}
}

func TestPrivateFileEnforcementFollowsOnlyAppPathSymlinks(t *testing.T) {
	root := t.TempDir()
	privateTarget := filepath.Join(root, "private.yml")
	privateLink := filepath.Join(root, "server.yml")
	if err := os.WriteFile(privateTarget, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(privateTarget, privateLink); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivateFile(privateLink); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(privateLink); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml symlink was replaced: mode=%v err=%v", info, err)
	}
	if info, err := os.Stat(privateTarget); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("app file target mode = %v, err=%v", info, err)
	}

	dropInTarget := filepath.Join(root, "drop-in.yml")
	dropInLink := filepath.Join(root, "20-settings.yml")
	if err := os.WriteFile(dropInTarget, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dropInTarget, dropInLink); err != nil {
		t.Fatal(err)
	}
	if err := enforceReadOnlyPrivateFile(dropInLink); err == nil {
		t.Fatal("group-readable symlinked drop-in was accepted")
	}
	if info, err := os.Stat(dropInTarget); err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("symlinked drop-in target was changed: mode=%v err=%v", info, err)
	}

	if err := os.Chmod(dropInTarget, 0600); err != nil {
		t.Fatal(err)
	}
	if err := enforceReadOnlyPrivateFile(dropInLink); err != nil {
		t.Fatalf("private symlinked drop-in was rejected: %v", err)
	}
}
