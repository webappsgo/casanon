package config

import (
	"log/slog"
	"strings"

	"github.com/webappsgo/casanon/src/blocklist"
)

func applyBlocklistSettings(cfg *ServerConfig, raw any) {
	settings, ok := raw.(map[string]any)
	if !ok {
		slog.Warn("invalid blocklist settings; using defaults", "key", "security.blocklists")
		return
	}
	if value, exists := settings["enabled"]; exists {
		if parsed, valid := parseConfigBool(value); valid {
			cfg.Blocklists.Enabled = parsed
		} else {
			slog.Warn("invalid blocklist enabled setting; using default", "key", "security.blocklists.enabled")
		}
	}
	if value, exists := settings["auto_update"]; exists {
		if parsed, valid := parseConfigBool(value); valid {
			cfg.Blocklists.AutoUpdate = parsed
		} else {
			slog.Warn("invalid blocklist auto-update setting; using default", "key", "security.blocklists.auto_update")
		}
	}
	if value, exists := settings["log_blocked"]; exists {
		if parsed, valid := parseConfigBool(value); valid {
			cfg.Blocklists.LogBlocked = parsed
		} else {
			slog.Warn("invalid blocklist logging setting; using default", "key", "security.blocklists.log_blocked")
		}
	}
	if value, exists := settings["action"]; exists {
		if action, valid := value.(string); valid && (action == "reject" || action == "drop") {
			cfg.Blocklists.Action = action
		} else {
			slog.Warn("invalid blocklist action; using reject", "key", "security.blocklists.action")
			cfg.Blocklists.Action = "reject"
		}
	}
	if value, exists := settings["reject_message"]; exists {
		if message, valid := value.(string); valid && len(message) <= 1024 && !strings.ContainsAny(message, "\r\n\x00") {
			cfg.Blocklists.RejectMessage = message
		} else {
			slog.Warn("invalid blocklist reject message; using the translated default", "key", "security.blocklists.reject_message")
		}
	}
	if value, exists := settings["extra_sources"]; exists {
		sources, skipped, valid := parseBlocklistSources(value)
		if !valid {
			slog.Warn("invalid blocklist source list; preserving valid configured sources", "key", "security.blocklists.extra_sources")
		} else {
			cfg.Blocklists.ExtraSources = sources
			if skipped > 0 {
				slog.Warn("invalid blocklist sources were skipped", "key", "security.blocklists.extra_sources", "skipped", skipped)
			}
		}
	}
}

func parseBlocklistSources(raw any) ([]blocklist.Source, int, bool) {
	values, ok := raw.([]any)
	if !ok {
		if raw == nil {
			return []blocklist.Source{}, 0, true
		}
		return nil, 0, false
	}
	sources := make([]blocklist.Source, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	skipped := 0
	for _, value := range values {
		fields, valid := value.(map[string]any)
		if !valid {
			return nil, skipped, false
		}
		source := blocklist.Source{Enabled: true, Format: blocklist.AutoFormat}
		for key, value := range fields {
			switch key {
			case "id":
				source.ID, valid = value.(string)
			case "type":
				var text string
				text, valid = value.(string)
				source.Type = blocklist.SourceType(text)
			case "url":
				source.URL, valid = value.(string)
			case "format":
				var text string
				text, valid = value.(string)
				source.Format = blocklist.Format(text)
			case "enabled":
				source.Enabled, valid = parseConfigBool(value)
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if !valid {
			skipped++
			continue
		}
		normalized, err := blocklist.ValidateSource(source)
		if err != nil {
			skipped++
			continue
		}
		if _, exists := seen[normalized.ID]; exists {
			skipped++
			continue
		}
		seen[normalized.ID] = struct{}{}
		sources = append(sources, normalized)
	}
	return sources, skipped, true
}
