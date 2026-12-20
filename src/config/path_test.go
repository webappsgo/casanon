package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafePath(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "/myadmin/", want: "myadmin"},
		{input: "//admin", want: "admin"},
		{input: "/my//admin", want: "my/admin"},
		{input: "///a//b///", want: "a/b"},
	} {
		got, err := SafePath(test.input)
		if err != nil || got != test.want {
			t.Errorf("SafePath(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, test := range []struct {
		input string
		want  error
	}{
		{input: "/../admin", want: ErrPathTraversal},
		{input: "/server/admin/../secret", want: ErrPathTraversal},
		{input: "....", want: ErrPathTraversal},
		{input: "/Admin", want: ErrInvalidPath},
		{input: "/server/admin/<script>", want: ErrInvalidPath},
		{input: strings.Repeat("a", 65), want: ErrPathTooLong},
		{input: strings.Repeat("a", 2049), want: ErrPathTooLong},
	} {
		if _, err := SafePath(test.input); !errors.Is(err, test.want) {
			t.Errorf("SafePath(%q) error = %v, want %v", test.input, err, test.want)
		}
	}
}

func TestSafeResourcePath(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "/static/css/main.css", want: "static/css/main.css"},
		{input: "Reports/Report_2024.pdf", want: "Reports/Report_2024.pdf"},
		{input: "folder//file..txt", want: "folder/file..txt"},
	} {
		got, err := SafeResourcePath(test.input)
		if err != nil || got != test.want {
			t.Errorf("SafeResourcePath(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", ".env", "../secret", "folder/..", "folder\\secret", "file name.txt", strings.Repeat("a", 256)} {
		if _, err := SafeResourcePath(input); err == nil {
			t.Errorf("SafeResourcePath(%q) unexpectedly succeeded", input)
		}
	}
}

func TestSafeDirPath(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "/var/lib/casanon/../data", want: ""},
		{input: "/var/lib/casanon", want: filepath.Clean("/var/lib/casanon")},
		{input: "relative/data", want: filepath.Clean("relative/data")},
	} {
		got, err := SafeDirPath(test.input)
		if test.want == "" {
			if !errors.Is(err, ErrPathTraversal) {
				t.Errorf("SafeDirPath(%q) error = %v, want path traversal", test.input, err)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("SafeDirPath(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "/tmp/with\nnewline", "/tmp/with\x00nul"} {
		if _, err := SafeDirPath(input); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("SafeDirPath(%q) error = %v, want invalid path", input, err)
		}
	}
}

func TestSafeFilePath(t *testing.T) {
	base := t.TempDir()
	got, err := SafeFilePath(base, "reports/2026/report.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(base, "reports", "2026", "report.txt")
	if got != want {
		t.Fatalf("SafeFilePath = %q, want %q", got, want)
	}
	if _, err := SafeFilePath(base, "../outside.txt"); err == nil {
		t.Fatal("traversal path was accepted")
	}
}

func TestInvalidDirectoryDropInFallsBackToLowerLayer(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := "data:\n  dir: /srv/casanon-data\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	invalidDropIn := "data:\n  dir: ../outside\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "90-invalid.yml"), []byte(invalidDropIn), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "LISTEN", "PORT", "MODE", "DEBUG"} {
		t.Setenv(name, "")
	}
	cfg, err := Load([]string{"--config", configDir, "--address", "127.0.0.1"}, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != "/srv/casanon-data" {
		t.Fatalf("data directory = %q, want lower-layer path /srv/casanon-data", cfg.DataDir)
	}
}

func TestDatabaseDirectoryUsesEveryStartOverrideAndEffectiveDataDirectory(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "configured-data")
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR", "LISTEN", "PORT", "MODE", "DEBUG", "PID_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("DATA_DIR", dataDir)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load([]string{"--config", configDir}, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dataDir, "db"); cfg.DatabaseDir != want {
		t.Fatalf("default database directory = %q, want %q", cfg.DatabaseDir, want)
	}

	override := filepath.Join(root, "separate-databases")
	t.Setenv("DATABASE_DIR", override)
	cfg, err = Load([]string{"--config", configDir, "--data", filepath.Join(root, "flag-data")}, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseDir != override {
		t.Fatalf("DATABASE_DIR override = %q, want %q", cfg.DatabaseDir, override)
	}
}
