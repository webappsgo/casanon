package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestUpdateCommandSetsCanonicalBranchAndRejectsInvalidCommands(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("update:\n  branch: stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cfg := config.ServerConfig{Update: "branch development", ConfigDir: configDir, ProjectName: "casanon"}
	if code := UpdateCommand(cfg, &stdout, &stderr); code != 0 {
		t.Fatalf("UpdateCommand(branch development) = %d, stderr %q", code, stderr.String())
	}
	settings, err := config.ReadUpdateSettings(configDir)
	if err != nil || settings["update.branch"] != "devel" {
		t.Fatalf("stored update channel = %#v, %v", settings, err)
	}
	stdout.Reset()
	stderr.Reset()
	cfg.Update = "branch nightly"
	if code := UpdateCommand(cfg, &stdout, &stderr); code != 1 || !bytes.Contains(stderr.Bytes(), []byte("unsupported update channel")) {
		t.Fatalf("UpdateCommand(invalid branch) = %d, stderr %q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	cfg.Update = "unsupported"
	if code := UpdateCommand(cfg, &stdout, &stderr); code != 2 || !bytes.Contains(stderr.Bytes(), []byte("invalid update command")) {
		t.Fatalf("UpdateCommand(invalid command) = %d, stderr %q", code, stderr.String())
	}
}

func TestUpdateCommandProtectsDevelFromAgentMinimumVersion(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("update:\n  branch: stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteServerSettings(configDir, nil, map[string]any{"update.agent_min_version": "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cfg := config.ServerConfig{Update: "branch devel", ConfigDir: configDir, ProjectName: "casanon"}
	if code := UpdateCommand(cfg, &stdout, &stderr); code != 1 || !bytes.Contains(stderr.Bytes(), []byte("must be empty on the devel channel")) {
		t.Fatalf("UpdateCommand(devel with minimum) = %d, stderr %q", code, stderr.String())
	}
	settings, err := config.ReadUpdateSettings(configDir)
	if err != nil || settings["update.branch"] != "stable" {
		t.Fatalf("invalid devel update changed channel: %#v, %v", settings, err)
	}
}
