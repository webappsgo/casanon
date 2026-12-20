package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadNormalizesAllowlistEntries(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nsecurity:\n  allowlist:\n    - cidr: 192.0.2.8/24\n      description: office\n    - cidr: 192.0.2.0/24\n      description: duplicate\n    - cidr: 0.0.0.0/7\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SecurityAllowlist) != 1 {
		t.Fatalf("allowlist entries = %+v, want one normalized entry", cfg.SecurityAllowlist)
	}
	entry := cfg.SecurityAllowlist[0]
	if entry.CIDR != "192.0.2.0/24" || entry.Description != "office" || entry.AddedBy != "config" {
		t.Fatalf("allowlist entry = %+v", entry)
	}
}
