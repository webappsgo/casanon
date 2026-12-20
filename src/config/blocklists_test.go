package config

import (
	"testing"

	"github.com/webappsgo/casanon/src/blocklist"
)

func TestParseBlocklistSourcesAppliesDefaultsAndSkipsInvalidSources(t *testing.T) {
	raw := []any{
		map[string]any{"id": "extra", "type": "ip", "url": "https://lists.example.test/ip.txt"},
		map[string]any{"id": "extra", "type": "ip", "url": "https://lists.example.test/duplicate.txt"},
		map[string]any{"id": "bad", "type": "domain", "url": "http://lists.example.test/domain.txt"},
	}
	sources, skipped, valid := parseBlocklistSources(raw)
	if !valid || skipped != 2 || len(sources) != 1 {
		t.Fatalf("parseBlocklistSources() = (%+v, %d, %t), want one valid source and two skips", sources, skipped, valid)
	}
	if sources[0].Format != blocklist.AutoFormat || !sources[0].Enabled {
		t.Fatalf("source defaults = %+v", sources[0])
	}
}

func TestApplyBlocklistSettingsUsesSecureDefaultsAndValidatesAction(t *testing.T) {
	cfg := ServerConfig{Blocklists: BlocklistSettings{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true}}
	applyBlocklistSettings(&cfg, map[string]any{"enabled": false, "auto_update": false, "action": "drop", "log_blocked": false, "reject_message": "Blocked"})
	if cfg.Blocklists.Enabled || cfg.Blocklists.AutoUpdate || cfg.Blocklists.LogBlocked || cfg.Blocklists.Action != "drop" || cfg.Blocklists.RejectMessage != "Blocked" {
		t.Fatalf("blocklist settings = %+v", cfg.Blocklists)
	}
	applyBlocklistSettings(&cfg, map[string]any{"action": "redirect"})
	if cfg.Blocklists.Action != "reject" {
		t.Fatalf("invalid action = %q, want reject", cfg.Blocklists.Action)
	}
}
