package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/casanon/src/common/i18n"
	resolverdns "github.com/webappsgo/casanon/src/dns"
	"github.com/webappsgo/casanon/src/geoip"
	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"
)

var serverSettingKeys = []string{
	"web.announcements.enabled", "web.announcements.messages",
	"backup.retention.max_backups", "backup.retention.keep_weekly", "backup.retention.keep_monthly", "backup.retention.keep_yearly", "backup.retention.max_total_size", "dns.address", "dns.allowed_sources", "dns.enabled", "dns.port", "healthz.root.enabled", "i2p.binary", "i2p.enabled", "i2p.sam_address", "metrics.allow_unauthenticated", "metrics.duration_buckets", "metrics.enabled", "metrics.include_runtime", "metrics.include_system", "metrics.root.enabled", "metrics.size_buckets", "notify.email.from_email", "notify.email.from_name", "notify.email.smtp_host", "notify.email.smtp_port", "notify.email.smtp_tls", "notify.email.smtp_username", "notify.email.events_startup", "notify.email.events_shutdown", "notify.email.events_backup_complete", "notify.email.events_backup_failed", "notify.email.events_ssl_expiring", "notify.email.events_ssl_renewed", "notify.email.events_ssl_renewal_failed", "notify.email.events_login_alert", "notify.email.events_security_alert", "notify.email.events_scheduler_error", "notify.email.events_password_changed", "notify.email.events_token_regenerated", "notify.email.events_update_available", "notify.email.events_update_installed", "notify.email.events_update_failed", "notify.email.events_update_staged", "notify.email.events_welcome", "notify.email.ssl_expiring_days", "notify.database_error.enabled", "notify.database_error.failures", "notify.database_error.repeat", "notify.disk_low.enabled", "notify.disk_low.threshold_percent", "notify.disk_low.repeat", "notify.retention_days", "notify.webui.duration", "notify.webui.position", "notify.webui.warning_duration", "page.contact.captcha", "page.contact.captcha_site_key", "page.contact.enabled", "page.contact.success_message", "page.help.content", "page.help.mcp", "proxy.ip_header", "proxy.trusted", "scheduler.backup_daily.enabled", "scheduler.backup_daily.schedule", "scheduler.backup_hourly.enabled", "server.address", "server.daemonize", "server.fqdn", "server.mode", "server.pid", "server.port", "ssl.cert", "ssl.enabled", "ssl.key", "ssl.letsencrypt.enabled", "ssl.letsencrypt.email", "ssl.letsencrypt.staging", "ssl.letsencrypt.challenge", "ssl.letsencrypt.dns_provider", "ssl.letsencrypt.domains", "web.cors", "web.robots.allow", "web.robots.deny", "web.ui.accent", "geoip.deny_countries", "geoip.allow_countries", "geoip.unknown_behavior", "geoip.tor_behavior", "geoip.content_restrictions", "geoip.presets", "security.blocklists.enabled", "security.blocklists.auto_update", "security.blocklists.action", "security.blocklists.reject_message", "security.blocklists.log_blocked", "security.blocklists.extra_sources",
	"limit.read.requests", "limit.read.window", "limit.write.requests", "limit.write.window", "limit.health.requests", "limit.health.window", "limit.strict.requests", "limit.strict.window", "limit.auth_failures.requests", "limit.auth_failures.window", "limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests", "limit.file_upload.requests", "limit.file_upload.window", "limit.global_burst",
	"security.ip_block.enabled", "security.ip_block.escalation", "security.ip_block.first_duration", "security.ip_block.max_duration", "security.ip_block.history_retention_days",
	"security.account_lockout.soft_lock_attempts", "security.account_lockout.soft_lock_window", "security.account_lockout.soft_lock_duration", "security.account_lockout.hard_lock_attempts", "security.account_lockout.hard_lock_window", "security.account_lockout.hard_lock_duration", "security.account_lockout.permanent_lock_attempts", "security.account_lockout.permanent_lock_window",
	"security.reports.retention_days",
	"maintenance.self_healing.retry_interval", "maintenance.self_healing.max_attempts",
	"maintenance.cleanup.disk_threshold", "maintenance.cleanup.log_retention_days",
	"maintenance.notify.on_enter", "maintenance.notify.on_exit",
	"server.admin_path", "web.cors", "web.csp.enabled", "web.hsts.enabled", "web.hsts.max_age_seconds",
	"update.branch", "update.auto_install", "update.defer_days", "update.cli_min_version", "update.agent_min_version",
	"server.public_origin", "url_detection.learning", "url_detection.min_samples", "url_detection.sample_window", "url_detection.log_changes", "url_detection.live_reload",
	"privacy.data.sold", "privacy.data.sharing", "privacy.retention.period", "privacy.retention.export_available", "privacy.retention.deletion_available", "privacy.consent.show_until_acknowledged", "privacy.consent.message", "privacy.consent.message_if_sold", "privacy.consent.policy_text", "privacy.consent.policy_url", "privacy.consent.policy_version", "privacy.consent.buttons_decline", "privacy.consent.buttons_accept", "privacy.consent.show_preferences", "privacy.consent.preferences_text", "privacy.cookies.preferences_enabled", "privacy.cookies.analytics_enabled", "privacy.third_party.services",
	"contact.general.email",
	"web.security.policy",
}

var defaultAnnouncementSettings = map[string]any{
	"web.announcements.enabled":  true,
	"web.announcements.messages": []any{},
}

func ReadDisclosurePolicy(configDir string) (string, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	policy := ""
	for index, file := range files {
		layer, readErr := readSettingLayer(file)
		if readErr != nil {
			if index == 0 {
				return "", readErr
			}
			continue
		}
		value := settingValue(layer, "web.security.policy")
		if value == nil {
			continue
		}
		if text, ok := value.(string); ok && settingIsUsable("web.security.policy", text) {
			policy = text
			continue
		}
		slog.Warn("invalid disclosure policy setting ignored", "file", file, "key", "web.security.policy")
	}
	return policy, nil
}

// ReadAnnouncementSettings returns the merged announcement configuration.
// Invalid higher-layer values do not discard a valid lower-layer value.
func ReadAnnouncementSettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	settings := make(map[string]any, len(defaultAnnouncementSettings))
	for key, value := range defaultAnnouncementSettings {
		settings[key] = value
	}
	for _, file := range files {
		layer, readErr := readSettingLayer(file)
		if readErr != nil {
			if file == files[0] {
				return nil, readErr
			}
			continue
		}
		for key := range defaultAnnouncementSettings {
			value := settingValue(layer, key)
			if value != nil && settingIsUsable(key, value) {
				settings[key] = value
			} else if value != nil {
				slog.Warn("invalid announcement setting ignored", "file", file, "key", key)
			}
		}
	}
	return settings, nil
}

var defaultUpdateSettings = map[string]any{"update.branch": "stable", "update.auto_install": false, "update.defer_days": 0, "update.cli_min_version": "", "update.agent_min_version": ""}

func ReadUpdateSettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	settings := make(map[string]any, len(defaultUpdateSettings))
	for key, value := range defaultUpdateSettings {
		settings[key] = value
	}
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			continue
		}
		var document yaml.Node
		if yamlErr := yaml.Unmarshal(data, &document); yamlErr != nil {
			continue
		}
		var layer map[string]any
		if decodeErr := document.Decode(&layer); decodeErr != nil {
			continue
		}
		validateUpdateLayer(layer, &document, file)
		for key := range defaultUpdateSettings {
			raw := settingValue(layer, key)
			if raw == nil {
				continue
			}
			value, valid := parseUpdateSetting(key, raw)
			if valid {
				settings[key] = value
			}
		}
	}
	return settings, nil
}

func parseUpdateSetting(key string, raw any) (any, bool) {
	switch key {
	case "update.branch":
		value, ok := raw.(string)
		if !ok {
			return nil, false
		}
		normalized, err := normalizeUpdateBranch(value)
		return normalized, err == nil
	case "update.auto_install":
		value, err := ParseBool(scalarString(raw), false)
		return value, err == nil
	case "update.defer_days":
		value, err := strconv.Atoi(scalarString(raw))
		return value, err == nil && value >= 0 && value <= 365
	case "update.cli_min_version", "update.agent_min_version":
		value := scalarString(raw)
		if key == "update.agent_min_version" && strings.EqualFold(strings.TrimSpace(fmt.Sprint(raw)), "devel") {
			return nil, false
		}
		return value, value == "" || validUpdateMinimum(value)
	default:
		return nil, false
	}
}

func normalizeUpdateBranch(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("unsupported update branch")
	}
}

func validUpdateMinimum(value string) bool {
	if strings.HasSuffix(value, "-beta") {
		_, err := time.Parse("20060102150405-beta", value)
		return err == nil
	}
	value = strings.TrimPrefix(value, "v")
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

var defaultSecuritySettings = map[string]any{
	"security.ip_block.enabled": true, "security.ip_block.escalation": true,
	"security.ip_block.first_duration": "1h", "security.ip_block.max_duration": "7d", "security.ip_block.history_retention_days": 90,
	"security.account_lockout.soft_lock_attempts": 5, "security.account_lockout.soft_lock_window": "15m", "security.account_lockout.soft_lock_duration": "15m",
	"security.account_lockout.hard_lock_attempts": 10, "security.account_lockout.hard_lock_window": "1h", "security.account_lockout.hard_lock_duration": "1h",
	"security.account_lockout.permanent_lock_attempts": 15, "security.account_lockout.permanent_lock_window": "24h",
	"security.reports.retention_days": 365,
	"server.admin_path":               "administration", "web.cors": "*", "web.csp.enabled": true, "web.hsts.enabled": true, "web.hsts.max_age_seconds": 63072000,
}

// ReadSecuritySettings returns the effective IP-block and account-lockout
// settings. Invalid values in a higher layer leave the lower value in place.
func ReadSecuritySettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			settings := make(map[string]any, len(defaultSecuritySettings))
			for key, value := range defaultSecuritySettings {
				settings[key] = value
			}
			return settings, nil
		}
		return nil, err
	}
	settings := make(map[string]any, len(defaultSecuritySettings))
	for key, value := range defaultSecuritySettings {
		settings[key] = value
	}
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if readErr != nil {
			if file == files[0] {
				return nil, readErr
			}
			continue
		}
		var document yaml.Node
		if yamlErr := yaml.Unmarshal(data, &document); yamlErr != nil {
			if file == files[0] {
				return nil, yamlErr
			}
			continue
		}
		layer, layerErr := readSettingLayer(file)
		if layerErr != nil {
			if file == files[0] {
				return nil, layerErr
			}
			continue
		}
		layerValues := make(map[string]any)
		for key := range defaultSecuritySettings {
			node, duplicate := rateLimitSettingNode(&document, key)
			if node == nil {
				continue
			}
			value := settingValue(layer, key)
			parsed, valid := parseSecuritySetting(key, value)
			if duplicate || !valid {
				slog.Warn("invalid configuration value ignored", "file", file, "line", limitNodeLine(node), "key", key)
				continue
			}
			layerValues[key] = parsed
		}
		first := settings["security.ip_block.first_duration"]
		maximum := settings["security.ip_block.max_duration"]
		if value, ok := layerValues["security.ip_block.first_duration"]; ok {
			first = value
		}
		if value, ok := layerValues["security.ip_block.max_duration"]; ok {
			maximum = value
		}
		firstDuration, firstOK := securityDuration(first)
		maxDuration, maxOK := securityDuration(maximum)
		if firstOK && maxOK && firstDuration > maxDuration {
			_, setsFirst := layerValues["security.ip_block.first_duration"]
			_, setsMaximum := layerValues["security.ip_block.max_duration"]
			switch {
			case setsFirst && setsMaximum:
				slog.Warn("invalid configuration values ignored", "file", file, "key", "security.ip_block.first_duration,security.ip_block.max_duration")
				delete(layerValues, "security.ip_block.first_duration")
				delete(layerValues, "security.ip_block.max_duration")
			case setsFirst:
				slog.Warn("invalid configuration value ignored", "file", file, "key", "security.ip_block.first_duration")
				delete(layerValues, "security.ip_block.first_duration")
			case setsMaximum:
				slog.Warn("invalid configuration value ignored", "file", file, "key", "security.ip_block.max_duration")
				delete(layerValues, "security.ip_block.max_duration")
			}
		}
		for key, value := range layerValues {
			settings[key] = value
		}
	}
	return settings, nil
}

func parseSecuritySetting(key string, value any) (any, bool) {
	if key == "server.admin_path" {
		text, ok := value.(string)
		return text, ok && validAdminPath(text)
	}
	if key == "web.cors" {
		text, ok := value.(string)
		return text, ok && validCORSPolicy(text)
	}
	if key == "web.csp.enabled" || key == "web.hsts.enabled" {
		return parseConfigBool(value)
	}
	if key == "web.hsts.max_age_seconds" {
		seconds, ok := securityInteger(value)
		return seconds, ok && seconds >= 0 && seconds <= 63072000
	}
	if key == "security.ip_block.enabled" || key == "security.ip_block.escalation" {
		return parseConfigBool(value)
	}
	if strings.HasSuffix(key, "_attempts") || key == "security.ip_block.history_retention_days" || key == "security.reports.retention_days" {
		number, ok := securityInteger(value)
		maximum := 1_000_000
		if key == "security.ip_block.history_retention_days" || key == "security.reports.retention_days" {
			maximum = 3650
		}
		minimum := 1
		if !ok || number < minimum || number > maximum {
			return nil, false
		}
		return number, true
	}
	if strings.HasSuffix(key, "_duration") || strings.HasSuffix(key, "_window") {
		duration, ok := securityDuration(value)
		if !ok || duration < time.Minute || duration > 365*24*time.Hour {
			return nil, false
		}
		return strings.TrimSpace(scalarString(value)), true
	}
	return nil, false
}

func securityInteger(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, true
	case int32:
		return int(number), true
	case int64:
		if int64(int(number)) != number {
			return 0, false
		}
		return int(number), true
	case float64:
		maxInt := int(^uint(0) >> 1)
		minInt := -maxInt - 1
		if math.IsNaN(number) || math.IsInf(number, 0) || number != math.Trunc(number) || number > float64(maxInt) || number < float64(minInt) {
			return 0, false
		}
		return int(number), true
	default:
		parsed, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return parsed, err == nil
	}
}

func securityDuration(value any) (time.Duration, bool) {
	text := strings.TrimSpace(scalarString(value))
	if strings.HasSuffix(text, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(text, "d"))
		if err != nil || days < 1 || days > 365 {
			return 0, false
		}
		return time.Duration(days) * 24 * time.Hour, true
	}
	duration, err := time.ParseDuration(text)
	return duration, err == nil && duration > 0
}

// ValidCORSPolicy reports whether a configured CORS policy uses supported
// origins and special values.
func ValidCORSPolicy(value string) bool { return validCORSPolicy(value) }

var defaultRateLimitSettings = map[string]int{
	"limit.read.requests": 120, "limit.read.window": 60,
	"limit.write.requests": 10, "limit.write.window": 60,
	"limit.health.requests": 120, "limit.health.window": 60,
	"limit.strict.requests": 10, "limit.strict.window": 900,
	"limit.auth_failures.requests": 5, "limit.auth_failures.window": 900,
	"limit.auth_failures.prefix_requests": 20, "limit.auth_failures.global_requests": 1000,
	"limit.file_upload.requests": 10, "limit.file_upload.window": 3600,
	"limit.global_burst": 240,
}

// ReadRateLimitSettings returns the merged, validated rate-limit settings.
// Invalid values in higher layers do not discard valid lower-layer values.
func ReadRateLimitSettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			settings := make(map[string]any, len(defaultRateLimitSettings))
			for key, value := range defaultRateLimitSettings {
				settings[key] = value
			}
			return settings, nil
		}
		return nil, err
	}
	settings := make(map[string]any, len(defaultRateLimitSettings))
	for key, value := range defaultRateLimitSettings {
		settings[key] = value
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			if path == files[0] {
				return nil, err
			}
			continue
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			if path == files[0] {
				return nil, err
			}
			continue
		}
		var layer map[string]any
		if err := document.Decode(&layer); err != nil {
			if path == files[0] {
				return nil, err
			}
			continue
		}
		for key := range defaultRateLimitSettings {
			node, duplicate := rateLimitSettingNode(&document, key)
			if node == nil {
				continue
			}
			if duplicate {
				slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
				continue
			}
			value, parseErr := strconv.Atoi(strings.TrimSpace(scalarString(settingValue(layer, key))))
			maximum := 1_000_000
			if strings.HasSuffix(key, ".window") {
				maximum = 86_400
			}
			if parseErr != nil || value < 1 || value > maximum {
				slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
				continue
			}
			settings[key] = value
		}
	}
	return settings, nil
}

// ReadMaintenanceSettings returns validated self-healing retry settings.
func ReadMaintenanceSettings(configDir string) (map[string]any, error) {
	defaults := map[string]any{
		"maintenance.self_healing.retry_interval": 30 * time.Second,
		"maintenance.self_healing.max_attempts":   0,
		"maintenance.cleanup.disk_threshold":      90,
		"maintenance.cleanup.log_retention_days":  7,
		"maintenance.notify.on_enter":             true,
		"maintenance.notify.on_exit":              true,
	}
	files, err := serverConfigFiles(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaults, nil
		}
		return nil, err
	}
	settings := make(map[string]any, len(defaults))
	for key, value := range defaults {
		settings[key] = value
	}
	for _, path := range files {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			if path == files[0] {
				return nil, readErr
			}
			continue
		}
		var document yaml.Node
		if yamlErr := yaml.Unmarshal(data, &document); yamlErr != nil {
			if path == files[0] {
				return nil, yamlErr
			}
			continue
		}
		var layer map[string]any
		if decodeErr := document.Decode(&layer); decodeErr != nil {
			if path == files[0] {
				return nil, decodeErr
			}
			continue
		}
		for key := range defaults {
			node, duplicate := rateLimitSettingNode(&document, key)
			if node == nil {
				continue
			}
			if duplicate {
				slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
				continue
			}
			value := settingValue(layer, key)
			switch key {
			case "maintenance.self_healing.retry_interval":
				text := strings.TrimSpace(scalarString(value))
				interval, parseErr := time.ParseDuration(text)
				if parseErr != nil || interval <= 0 || interval > 24*time.Hour {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
					continue
				}
				settings[key] = interval
			case "maintenance.self_healing.max_attempts":
				attempts, valid := securityInteger(value)
				if !valid || attempts < 0 || attempts > 1_000_000 {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
					continue
				}
				settings[key] = attempts
			case "maintenance.cleanup.disk_threshold":
				threshold, valid := securityInteger(value)
				if !valid || threshold < 1 || threshold > 100 {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
					continue
				}
				settings[key] = threshold
			case "maintenance.cleanup.log_retention_days":
				days, valid := securityInteger(value)
				if !valid || days < 1 || days > 3650 {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
					continue
				}
				settings[key] = days
			default:
				parsed, valid := parseConfigBool(value)
				if !valid {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(node), "key", key)
					continue
				}
				settings[key] = parsed
			}
		}
	}
	return settings, nil
}

func rateLimitSettingNode(document *yaml.Node, key string) (*yaml.Node, bool) {
	current := document
	duplicate := false
	for _, part := range strings.Split(key, ".") {
		if mappingKeyCount(current, part) > 1 {
			duplicate = true
		}
		current = mappingValue(current, part)
		if current == nil {
			return nil, duplicate
		}
	}
	return current, duplicate
}

// ServerSettingSources returns the configuration file currently supplying each
// editable server setting. An empty source indicates an environment or flag override.
func ServerSettingSources(configDir string, args []string) (map[string]string, error) {
	sources := make(map[string]string, len(serverSettingKeys))
	for _, key := range serverSettingKeys {
		sources[key] = filepath.Join(configDir, "server.yml")
	}
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		values, err := readSettingLayer(path)
		if err != nil {
			continue
		}
		for _, key := range serverSettingKeys {
			if settingIsUsable(key, settingValue(values, key)) {
				sources[key] = path
			}
		}
		for key := range flattenedBrandingSettings(values) {
			if settingIsUsable(key, settingValue(values, key)) {
				sources[key] = path
			}
		}
	}
	for key, override := range map[string]struct {
		env  string
		flag string
	}{
		"server.address": {"LISTEN", "address"}, "server.mode": {"MODE", "mode"}, "server.port": {"PORT", "port"},
		"server.daemonize": {"", "daemon"},
		"dns.port":         {"DNS_PORT", ""},
	} {
		if flagWasSetName(args, override.flag) {
			sources[key] = "command-line flag --" + override.flag
		} else if override.env != "" && os.Getenv(override.env) != "" {
			sources[key] = "environment variable " + override.env
		}
	}
	return sources, nil
}

// ReadNotificationSettings resolves global notification settings from the
// server configuration files, retaining safe defaults for invalid values.
func ReadNotificationSettings(configDir string, args []string) (map[string]any, error) {
	defaults := map[string]any{
		"notify.email.events_startup": false, "notify.email.events_shutdown": false,
		"notify.email.events_backup_complete": false, "notify.email.events_backup_failed": true,
		"notify.email.events_ssl_expiring": true, "notify.email.events_ssl_renewed": false,
		"notify.email.events_ssl_renewal_failed": true, "notify.email.events_login_alert": true,
		"notify.email.events_security_alert": true, "notify.email.events_scheduler_error": true,
		"notify.email.events_password_changed": true, "notify.email.events_token_regenerated": true,
		"notify.email.events_update_available": false, "notify.email.events_update_installed": true,
		"notify.email.events_update_failed": true, "notify.email.events_update_staged": true,
		"notify.email.events_welcome": true, "notify.email.ssl_expiring_days": 7,
		"notify.database_error.enabled": true, "notify.database_error.failures": 3,
		"notify.database_error.repeat": "24h", "notify.disk_low.enabled": true,
		"notify.disk_low.threshold_percent": 85, "notify.disk_low.repeat": "24h",
		"notify.retention_days": 30,
	}
	sources, err := ServerSettingSources(configDir, args)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaults, nil
		}
		return nil, err
	}
	read := make(map[string]map[string]any)
	settings := make(map[string]any, len(defaults))
	for key, fallback := range defaults {
		path := sources[key]
		if strings.HasPrefix(path, "environment variable ") || strings.HasPrefix(path, "command-line flag ") {
			settings[key] = fallback
			continue
		}
		layer, ok := read[path]
		if !ok {
			layer, err = readSettingLayer(path)
			if err != nil {
				return nil, err
			}
			read[path] = layer
		}
		value := settingValue(layer, key)
		if value == nil || !settingIsUsable(key, value) {
			value = fallback
		}
		settings[key] = value
	}
	return settings, nil
}

var defaultURLDetectionSettings = map[string]any{
	"url_detection.learning": true, "url_detection.min_samples": 3,
	"url_detection.sample_window": "5m", "url_detection.log_changes": true,
	"url_detection.live_reload": true, "server.public_origin": "",
}

func ReadURLDetectionSettings(configDir string, args []string, mode string) (map[string]any, error) {
	sources, err := ServerSettingSources(configDir, args)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	settings := make(map[string]any, len(defaultURLDetectionSettings))
	for key, value := range defaultURLDetectionSettings {
		settings[key] = value
	}
	if err != nil {
		return settings, nil
	}
	read := make(map[string]map[string]any)
	for key, fallback := range defaultURLDetectionSettings {
		path := sources[key]
		if strings.HasPrefix(path, "environment variable ") || strings.HasPrefix(path, "command-line flag ") {
			continue
		}
		layer, ok := read[path]
		if !ok {
			layer, err = readSettingLayer(path)
			if err != nil {
				return nil, err
			}
			read[path] = layer
		}
		value := settingValue(layer, key)
		if value == nil {
			continue
		}
		switch key {
		case "url_detection.learning", "url_detection.log_changes", "url_detection.live_reload":
			parsed, parseErr := ParseBool(scalarString(value), false)
			if parseErr != nil {
				slog.Warn("invalid configuration value ignored", "file", path, "key", key)
				continue
			}
			value = parsed
		case "url_detection.min_samples":
			number, parseErr := strconv.Atoi(scalarString(value))
			if parseErr != nil || number < 1 || number > 1000 {
				slog.Warn("invalid configuration value ignored", "file", path, "key", key)
				continue
			}
			value = number
		case "url_detection.sample_window":
			window, ok := value.(string)
			duration, parseErr := time.ParseDuration(window)
			if !ok || parseErr != nil || duration < time.Second || duration > 24*time.Hour {
				slog.Warn("invalid configuration value ignored", "file", path, "key", key)
				continue
			}
			value = duration.String()
		case "server.public_origin":
			origin, ok := value.(string)
			if !ok || !validURLPublicOrigin(origin, mode == "development" || mode == "debug") {
				slog.Warn("invalid configuration value ignored", "file", path, "key", key)
				continue
			}
		}
		if fallback != nil {
			settings[key] = value
		}
	}
	return settings, nil
}

func validURLPublicOrigin(value string, devMode bool) bool {
	if value == "" {
		return true
	}
	origin, err := url.Parse(value)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.Opaque != "" {
		return false
	}
	if origin.Scheme != "https" && origin.Scheme != "http" {
		return false
	}
	if port := origin.Port(); port != "" {
		value, parseErr := strconv.Atoi(port)
		if parseErr != nil || value < 1 || value > 65535 {
			return false
		}
	}
	host := strings.ToLower(strings.TrimSuffix(origin.Hostname(), "."))
	address := net.ParseIP(host)
	private := address != nil && (address.IsLoopback() || address.IsPrivate())
	if address != nil && !private {
		owned := false
		interfaces, interfaceErr := net.Interfaces()
		if interfaceErr == nil {
			for _, iface := range interfaces {
				entries, entriesErr := iface.Addrs()
				if entriesErr != nil {
					continue
				}
				for _, entry := range entries {
					if prefix, parseErr := netip.ParsePrefix(entry.String()); parseErr == nil && prefix.Addr().Unmap() == netip.MustParseAddr(address.String()).Unmap() {
						owned = true
						break
					}
				}
			}
		}
		if !owned {
			return false
		}
	}
	if address == nil && !validURLPublicHostname(host, devMode) {
		return false
	}
	overlay := strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
	privateName := host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".home.arpa")
	return origin.Scheme == "https" || origin.Scheme == "http" && (private || overlay || privateName)
}

func validURLPublicHostname(host string, devMode bool) bool {
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return true
	}
	if host == "localhost" {
		return devMode
	}
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") || strings.ContainsAny(host, "_:%") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			isLetter := char >= 'a' && char <= 'z'
			isDigit := char >= '0' && char <= '9'
			if !isLetter && !isDigit && char != '-' {
				return false
			}
		}
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	switch suffix {
	case "localhost", "test", "example", "invalid", "local", "lan", "internal", "home", "localdomain", "intranet", "corp", "private", "home.arpa":
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

// ReadBrandingSettings resolves branding, SEO, theme and operator page content
// from server.yml and server.d drop-ins in their normal precedence order.
func ReadBrandingSettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	settings := make(map[string]any)
	for _, file := range files {
		layer, readErr := readSettingLayer(file)
		if readErr != nil {
			if file == files[0] {
				return nil, readErr
			}
			continue
		}
		for key := range flattenedBrandingSettings(layer) {
			value := settingValue(layer, key)
			if settingIsUsable(key, value) {
				settings[key] = value
			} else if value != nil {
				slog.Warn("invalid branding setting ignored", "file", file, "key", key)
			}
		}
	}
	return settings, nil
}

func flattenedBrandingSettings(values map[string]any) map[string]struct{} {
	keys := make(map[string]struct{})
	var walk func(map[string]any, string)
	walk = func(mapping map[string]any, prefix string) {
		for key, value := range mapping {
			fullKey := key
			if prefix != "" {
				fullKey = prefix + "." + key
			}
			if child, ok := value.(map[string]any); ok && !isKnownServerConfigKey(fullKey) && (fullKey == "branding" || fullKey == "seo" || strings.HasPrefix(fullKey, "branding.") || strings.HasPrefix(fullKey, "seo.") || fullKey == "web.ui") {
				walk(child, fullKey)
				continue
			}
			if (strings.HasPrefix(fullKey, "branding.") || strings.HasPrefix(fullKey, "seo.") || fullKey == "web.ui.theme" || fullKey == "web.ui.accent") && isKnownServerConfigKey(fullKey) {
				keys[fullKey] = struct{}{}
			}
		}
	}
	walk(values, "")
	return keys
}

func LoadProxySettings(configDir string) ([]string, string, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return nil, "", err
	}
	merged := make(map[string]any)
	for _, path := range files {
		if err := mergeConfigFile(merged, path); err != nil {
			if path == files[0] {
				return nil, "", err
			}
			continue
		}
	}
	proxy, _ := merged["proxy"].(map[string]any)
	trustedValue := proxy["trusted"]
	if trustedValue == nil {
		trustedValue = []any{}
	}
	trusted, err := normalizeTrustedProxies(trustedValue)
	if err != nil {
		return nil, "", err
	}
	header := "auto"
	if value, ok := proxy["ip_header"].(string); ok && validProxyIPHeader(value) {
		header = strings.ToLower(strings.TrimSpace(value))
	}
	return trusted, header, nil
}

// ReadBackupSettings returns the effective backup controls from the merged
// server configuration, including the documented defaults.
func ReadBackupSettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]any)
	for _, path := range files {
		if err := mergeConfigFile(merged, path); err != nil {
			if path == files[0] {
				return nil, err
			}
		}
	}
	backup := map[string]any{
		"enabled":        true,
		"hourly_enabled": false,
		"schedule":       "0 2 * * *",
		"retention": map[string]any{
			"max_backups": 1, "keep_weekly": 0, "keep_monthly": 0,
			"keep_yearly": 0, "max_total_size": "10%",
		},
	}
	scheduler := nestedMap(merged, "scheduler")
	if daily := nestedMap(scheduler, "backup_daily"); len(daily) > 0 {
		if enabled, ok := parseConfigBool(daily["enabled"]); ok {
			backup["enabled"] = enabled
		}
		if schedule, ok := daily["schedule"].(string); ok && strings.TrimSpace(schedule) != "" {
			backup["schedule"] = schedule
		}
	}
	if hourly := nestedMap(scheduler, "backup_hourly"); len(hourly) > 0 {
		if enabled, ok := parseConfigBool(hourly["enabled"]); ok {
			backup["hourly_enabled"] = enabled
		}
	}
	retention := nestedMap(merged, "backup", "retention")
	retentionValues := backup["retention"].(map[string]any)
	for key, value := range retention {
		if settingIsUsable("backup.retention."+key, value) {
			retentionValues[key] = value
		}
	}
	return map[string]any{"backup": backup}, nil
}

// ComplianceEnabled reports whether any merged compliance standard is active.
func ComplianceEnabled(configDir string) (bool, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return false, err
	}
	merged := make(map[string]any)
	for _, path := range files {
		if err := mergeConfigFile(merged, path); err != nil && path == files[0] {
			return false, err
		}
	}
	return hasEnabledCompliance(nestedMap(merged, "compliance")), nil
}

func hasEnabledCompliance(values map[string]any) bool {
	for _, raw := range values {
		switch value := raw.(type) {
		case bool:
			if value {
				return true
			}
		case map[string]any:
			if hasEnabledCompliance(value) {
				return true
			}
		}
	}
	return false
}

// WriteBackupSettings persists only the backup controls accepted by the admin
// adapter, preserving the configuration layer currently supplying each key.
func WriteBackupSettings(configDir string, args []string, values map[string]any) error {
	for key := range values {
		if !containsSetting(key) || !strings.HasPrefix(key, "backup.retention.") && !strings.HasPrefix(key, "scheduler.backup_") {
			return fmt.Errorf("unsupported backup setting %q", key)
		}
		if !settingIsUsable(key, values[key]) {
			return fmt.Errorf("invalid backup setting %q", key)
		}
	}
	return WriteServerSettings(configDir, args, values)
}

func settingIsUsable(key string, value any) bool {
	if key == "web.security.policy" {
		text, ok := value.(string)
		return ok && len(text) <= 65536 && utf8.ValidString(text)
	}
	if strings.HasPrefix(key, "seo.verification.") {
		provider := strings.TrimPrefix(key, "seo.verification.")
		if provider == "custom" {
			return validSEOVerificationTags(value)
		}
		text, ok := value.(string)
		if !ok || text == "" {
			return ok
		}
		patterns := map[string]string{
			"google": `^[A-Za-z0-9_-]{1,43}$`, "bing": `^[A-F0-9]{1,32}$`,
			"yandex": `^[a-f0-9]{1,32}$`, "baidu": `^[A-Za-z0-9]{1,32}$`,
			"pinterest": `^[a-f0-9]{1,32}$`, "facebook": `^[a-z0-9]{1,64}$`,
		}
		pattern, known := patterns[provider]
		return known && regexp.MustCompile(pattern).MatchString(text)
	}
	if key == "contact.general.email" {
		text, ok := value.(string)
		return ok && (text == "" || validSMTPMailbox(text))
	}
	if key == "page.contact.enabled" {
		_, ok := parseConfigBool(value)
		return ok
	}
	if key == "page.contact.captcha" {
		text, ok := value.(string)
		return ok && (text == "simple" || text == "recaptcha" || text == "hcaptcha")
	}
	if key == "page.contact.success_message" {
		text, ok := value.(string)
		return ok && len(text) <= 2000 && !strings.ContainsRune(text, '\x00')
	}
	if strings.HasPrefix(key, "branding.content.") {
		parts := strings.Split(key, ".")
		if len(parts) != 4 || parts[2] != "header" && parts[2] != "footer" && parts[2] != "about" && parts[2] != "privacy" && parts[2] != "terms" {
			return false
		}
		if parts[3] == "format" {
			format, ok := value.(string)
			return ok && (format == "md" || format == "html" || format == "txt") && ((parts[2] != "header" && parts[2] != "footer") || format == "html")
		}
		if parts[3] == "body" {
			return validOperatorBodyValue(value)
		}
		return false
	}
	if strings.HasPrefix(key, "branding.") || strings.HasPrefix(key, "seo.") || key == "web.ui.theme" || key == "web.ui.accent" {
		if !isKnownServerConfigKey(key) {
			return false
		}
		switch key {
		case "web.ui.theme":
			text, ok := value.(string)
			return ok && (text == "dark" || text == "light" || text == "auto")
		case "web.ui.accent":
			text, ok := value.(string)
			return ok && (text == "" || validHexColor(text))
		case "branding.title":
			text, ok := value.(string)
			return ok && strings.TrimSpace(text) != "" && len(text) <= 120 && !strings.ContainsAny(text, "\x00\r\n")
		case "branding.tagline", "branding.description":
			return validLocalizedBrandingValue(value)
		case "branding.logo", "branding.favicon", "seo.og_image":
			text, ok := value.(string)
			return ok && len(text) <= 4096 && !strings.ContainsAny(text, "\x00\r\n")
		case "seo.author", "seo.opengraph.type", "seo.opengraph.site_name":
			text, ok := value.(string)
			return ok && len(text) <= 256 && !strings.ContainsAny(text, "\x00\r\n")
		case "seo.twitter_handle", "seo.twitter.creator":
			text, ok := value.(string)
			return ok && (text == "" || regexp.MustCompile(`^@[A-Za-z0-9_]{1,15}$`).MatchString(text))
		case "seo.title_separator":
			text, ok := value.(string)
			return ok && len([]rune(text)) <= 8 && !strings.ContainsAny(text, "\x00\r\n")
		case "seo.canonical":
			text, ok := value.(string)
			return ok && validHTTPSOrigin(text)
		case "seo.noindex", "seo.opengraph.enabled", "seo.twitter.enabled", "seo.sitemap.include_images":
			_, ok := value.(bool)
			return ok
		case "seo.opengraph.card":
			return false
		case "seo.twitter.card":
			text, ok := value.(string)
			return ok && (text == "summary" || text == "summary_large_image")
		case "seo.keywords":
			return validStringList(value, 100, 100)
		case "seo.meta_tags":
			return validSEOMetaTags(value)
		case "seo.sitemap.max_urls":
			number, ok := securityInteger(value)
			return ok && number >= 1 && number <= 50000
		case "seo.feed.max_items":
			number, ok := securityInteger(value)
			return ok && number >= 1 && number <= 200
		case "seo.feed.title":
			text, ok := value.(string)
			return ok && len(text) <= 256 && !strings.ContainsAny(text, "\x00\r\n")
		default:
			text, ok := value.(string)
			return ok && len(text) <= 4096 && !strings.ContainsAny(text, "\x00\r")
		}
	}
	if key == "web.announcements.enabled" {
		_, ok := parseConfigBool(value)
		return ok
	}
	if key == "web.announcements.messages" {
		return validAnnouncementSettings(value)
	}
	if _, known := defaultRateLimitSettings[key]; known {
		number, ok := securityInteger(value)
		maximum := 1_000_000
		if strings.HasSuffix(key, ".window") {
			maximum = 86_400
		}
		return ok && number >= 1 && number <= maximum
	}
	if _, known := defaultSecuritySettings[key]; known {
		_, valid := parseSecuritySetting(key, value)
		return valid
	}
	if strings.HasPrefix(key, "privacy.") {
		return ValidatePrivacySetting(key, value) == nil
	}
	switch key {
	case "geoip.deny_countries", "geoip.allow_countries":
		entries, ok := strictStringList(value)
		if !ok {
			return false
		}
		_, err := geoip.NormalizePolicy(geoip.Policy{DenyCountries: entries, UnknownBehavior: "allow", TorBehavior: "allow"})
		return err == nil
	case "geoip.unknown_behavior", "geoip.tor_behavior":
		text, ok := value.(string)
		if !ok {
			return false
		}
		policy := geoip.DefaultPolicy()
		if key == "geoip.unknown_behavior" {
			policy.UnknownBehavior = text
		} else {
			policy.TorBehavior = text
		}
		_, err := geoip.NormalizePolicy(policy)
		return err == nil
	case "geoip.content_restrictions", "geoip.presets":
		var mapping map[string][]string
		switch raw := value.(type) {
		case map[string]any:
			mapping = configStringMap(raw)
			if len(mapping) != len(raw) {
				return false
			}
		case map[string][]string:
			mapping = raw
		default:
			return false
		}
		policy := geoip.DefaultPolicy()
		if key == "geoip.content_restrictions" {
			policy.ContentRestrictions = mapping
		} else {
			policy.Presets = mapping
		}
		normalized, err := geoip.NormalizePolicy(policy)
		return err == nil && (key != "geoip.presets" || len(normalized.Presets) == len(mapping))
	case "proxy.ip_header":
		text, ok := value.(string)
		return ok && validProxyIPHeader(text)
	case "proxy.trusted":
		_, err := normalizeTrustedProxies(value)
		return err == nil
	case "server.address":
		text, ok := value.(string)
		return ok && net.ParseIP(strings.Trim(text, "[]")) != nil
	case "server.port":
		text := scalarString(value)
		return validServerPort(text)
	case "dns.enabled":
		_, ok := parseConfigBool(value)
		return ok
	case "dns.address":
		text, ok := value.(string)
		return ok && validListenAddress(text)
	case "dns.port":
		port, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && port > 0 && port <= 65535
	case "dns.allowed_sources":
		entries, valid := strictStringList(value)
		if !valid {
			return false
		}
		_, err := resolverdns.ParseSourceRanges(entries)
		return err == nil
	case "backup.retention.max_backups":
		value, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && value >= 1 && value <= 365
	case "backup.retention.keep_weekly":
		return validBackupRetentionCount(value, 52)
	case "backup.retention.keep_monthly":
		return validBackupRetentionCount(value, 12)
	case "backup.retention.keep_yearly":
		return validBackupRetentionCount(value, 10)
	case "backup.retention.max_total_size":
		return validBackupRetentionSize(value)
	case "notify.webui.duration", "notify.webui.warning_duration":
		duration, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && duration >= 0
	case "notify.email.events_startup", "notify.email.events_shutdown", "notify.email.events_backup_complete", "notify.email.events_backup_failed", "notify.email.events_ssl_expiring", "notify.email.events_ssl_renewed", "notify.email.events_ssl_renewal_failed", "notify.email.events_login_alert", "notify.email.events_security_alert", "notify.email.events_scheduler_error", "notify.email.events_password_changed", "notify.email.events_token_regenerated", "notify.email.events_update_available", "notify.email.events_update_installed", "notify.email.events_update_failed", "notify.email.events_update_staged", "notify.email.events_welcome", "notify.database_error.enabled", "notify.disk_low.enabled", "maintenance.notify.on_enter", "maintenance.notify.on_exit":
		_, ok := parseConfigBool(value)
		return ok
	case "notify.email.ssl_expiring_days":
		days, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && (days == 7 || days == 3 || days == 1)
	case "notify.retention_days":
		days, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && days >= 1 && days <= 3650
	case "notify.database_error.failures":
		failures, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && failures >= 1
	case "notify.disk_low.threshold_percent":
		percent, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && percent >= 1 && percent <= 100
	case "notify.database_error.repeat", "notify.disk_low.repeat":
		text, ok := value.(string)
		if !ok {
			return false
		}
		duration, err := time.ParseDuration(text)
		return err == nil && duration > 0
	case "notify.webui.position":
		position, ok := value.(string)
		return ok && (position == "top-right" || position == "top-left" || position == "bottom-right" || position == "bottom-left")
	case "web.ui.accent":
		text, ok := value.(string)
		return ok && (text == "" || validHexColor(text))
	case "scheduler.backup_daily.enabled", "scheduler.backup_hourly.enabled":
		_, ok := parseConfigBool(value)
		return ok
	case "scheduler.backup_daily.schedule":
		text, ok := value.(string)
		return ok && strings.TrimSpace(text) != ""
	case "ssl.enabled", "ssl.letsencrypt.enabled", "ssl.letsencrypt.staging":
		_, ok := parseConfigBool(value)
		return ok
	case "ssl.cert", "ssl.key":
		text, ok := value.(string)
		return ok && len(text) <= 4096 && !strings.ContainsAny(text, "\r\n\x00")
	case "ssl.letsencrypt.email":
		text, ok := value.(string)
		if !ok || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
			return false
		}
		if text == "" {
			return true
		}
		_, err := mail.ParseAddress(text)
		return err == nil
	case "ssl.letsencrypt.challenge":
		text, ok := value.(string)
		return ok && (text == "http-01" || text == "tls-alpn-01" || text == "dns-01")
	case "ssl.letsencrypt.dns_provider":
		text, ok := value.(string)
		return ok && (text == "" || regexpMatchDNSProvider(text))
	case "ssl.letsencrypt.domains":
		entries, valid := strictStringList(value)
		return valid && validSSLDomains(entries)
	case "notify.email.smtp_host":
		text, ok := value.(string)
		return ok && validSMTPHost(text)
	case "notify.email.smtp_port":
		port, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
		return err == nil && port >= 1 && port <= 65535
	case "notify.email.smtp_username":
		text, ok := value.(string)
		return ok && len(text) <= 320 && !strings.ContainsAny(text, "\r\n\x00")
	case "notify.email.smtp_tls":
		text, ok := value.(string)
		return ok && (text == "auto" || text == "starttls" || text == "tls" || text == "none")
	case "notify.email.from_name":
		text, ok := value.(string)
		return ok && len(text) <= 320 && !strings.ContainsAny(text, "\r\n\x00")
	case "notify.email.from_email":
		text, ok := value.(string)
		if !ok || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
			return false
		}
		if text == "" {
			return true
		}
		address, err := mail.ParseAddress(text)
		return err == nil && address.Address == text
	case "server.mode":
		mode, ok := value.(string)
		return ok && (mode == "production" || mode == "development" || mode == "debug")
	case "server.fqdn":
		text, ok := value.(string)
		return ok && strings.TrimSpace(text) != ""
	case "server.pid", "server.daemonize", "healthz.root.enabled", "metrics.allow_unauthenticated", "metrics.enabled", "metrics.include_runtime", "metrics.include_system", "metrics.root.enabled":
		_, ok := value.(bool)
		return ok
	case "metrics.duration_buckets", "metrics.size_buckets":
		values, ok := floatList(value)
		if !ok || len(values) == 0 {
			return false
		}
		previous := 0.0
		for _, bound := range values {
			if bound <= previous || math.IsInf(bound, 0) || math.IsNaN(bound) {
				return false
			}
			previous = bound
		}
		return true
	case "web.robots.allow", "web.robots.deny":
		return validPathList(value)
	case "web.cors":
		text, ok := value.(string)
		return ok && validCORSPolicy(text)
	case "i2p.enabled":
		_, ok := parseConfigBool(value)
		return ok
	case "i2p.binary":
		text, ok := value.(string)
		return ok && len(text) <= 4096 && !strings.ContainsAny(text, "\r\n\x00")
	case "i2p.sam_address":
		text, ok := value.(string)
		return ok && ValidI2PSAMAddress(text)
	case "page.help.content", "page.help.mcp":
		text, ok := value.(string)
		return ok && len(text) <= 65536
	default:
		return false
	}
}

func validSEOVerificationTags(value any) bool {
	var items []any
	switch values := value.(type) {
	case []any:
		items = values
	case []map[string]any:
		for _, item := range values {
			items = append(items, item)
		}
	default:
		return false
	}
	if len(items) > 20 {
		return false
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		name, hasName := item["name"].(string)
		property, hasProperty := item["property"].(string)
		content, hasContent := item["content"].(string)
		if hasName == hasProperty || !hasContent || strings.TrimSpace(content) == "" || len(content) > 256 || strings.ContainsAny(content, "\x00\r\n") || len(item) != 2 {
			return false
		}
		key := name
		if hasProperty {
			key = property
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(key) {
			return false
		}
	}
	return true
}

func validOperatorBodyValue(value any) bool {
	validText := func(text string) bool { return len(text) <= 256<<10 }
	switch body := value.(type) {
	case string:
		return validText(body)
	case map[string]any:
		if len(body) == 0 {
			return false
		}
		for language, text := range body {
			value, ok := text.(string)
			if strings.TrimSpace(language) == "" || !ok || !validText(value) {
				return false
			}
		}
		return true
	case map[string]string:
		if len(body) == 0 {
			return false
		}
		for language, text := range body {
			if strings.TrimSpace(language) == "" || !validText(text) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func validLocalizedBrandingValue(value any) bool {
	validText := func(text string) bool { return len(text) <= 500 && !strings.ContainsAny(text, "\x00\r") }
	switch raw := value.(type) {
	case string:
		return validText(raw)
	case map[string]any:
		if len(raw) == 0 {
			return false
		}
		for language, item := range raw {
			text, ok := item.(string)
			if !ok || !knownBrandingLanguage(language) || !validText(text) {
				return false
			}
		}
		return true
	case map[string]string:
		if len(raw) == 0 {
			return false
		}
		for language, text := range raw {
			if !knownBrandingLanguage(language) || !validText(text) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func knownBrandingLanguage(language string) bool {
	for _, candidate := range i18n.Languages() {
		if language == candidate {
			return true
		}
	}
	return false
}

func validStringList(value any, maxItems, maxLength int) bool {
	var values []any
	switch raw := value.(type) {
	case []any:
		values = raw
	case []string:
		for _, item := range raw {
			values = append(values, item)
		}
	default:
		return false
	}
	if len(values) > maxItems {
		return false
	}
	for _, item := range values {
		text, ok := item.(string)
		if !ok || len(text) > maxLength || strings.ContainsAny(text, "\x00\r\n") {
			return false
		}
	}
	return true
}

func validSEOMetaTags(value any) bool {
	var tags map[string]any
	switch raw := value.(type) {
	case map[string]any:
		tags = raw
	case map[string]string:
		tags = make(map[string]any, len(raw))
		for key, item := range raw {
			tags[key] = item
		}
	default:
		return false
	}
	if len(tags) > 20 {
		return false
	}
	for key, raw := range tags {
		text, ok := raw.(string)
		if !ok || !regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`).MatchString(key) || len(text) > 256 || strings.ContainsAny(text, "\x00\r\n") {
			return false
		}
	}
	return true
}

func validHTTPSOrigin(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

func validAnnouncementSettings(value any) bool {
	var entries []any
	switch typed := value.(type) {
	case []any:
		entries = typed
	case []map[string]any:
		for _, entry := range typed {
			entries = append(entries, entry)
		}
	default:
		return false
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok || len(fields) != 7 {
			return false
		}
		for key := range fields {
			if key != "id" && key != "type" && key != "title" && key != "message" && key != "start" && key != "end" && key != "dismissible" {
				return false
			}
		}
		id, idOK := fields["id"].(string)
		kind, kindOK := fields["type"].(string)
		title, titleOK := fields["title"].(string)
		message, messageOK := fields["message"].(string)
		start, startOK := fields["start"].(string)
		end, endOK := fields["end"].(string)
		_, dismissibleOK := fields["dismissible"].(bool)
		if !idOK || strings.TrimSpace(id) == "" || len(id) > 256 || !kindOK || !titleOK || !messageOK || len(title) > 256 || len(message) > 8192 || !startOK || !endOK || !dismissibleOK {
			return false
		}
		if kind != "warning" && kind != "info" && kind != "error" && kind != "success" {
			return false
		}
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
		startAt, err := parseISO8601AnnouncementDate(start)
		if err != nil {
			return false
		}
		endAt, err := parseISO8601AnnouncementDate(end)
		if err != nil || !startAt.IsZero() && !endAt.IsZero() && !endAt.After(startAt) {
			return false
		}
	}
	return true
}

func parseISO8601AnnouncementDate(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, value)
}

// SecuritySettingUsable validates a setting in the security settings page.
func SecuritySettingUsable(key string, value any) bool {
	_, known := defaultSecuritySettings[key]
	return known && settingIsUsable(key, value)
}

// RateLimitSettingUsable validates a setting accepted by the security page's
// rate-limit section.
func RateLimitSettingUsable(key string, value any) bool {
	_, known := defaultRateLimitSettings[key]
	return known && settingIsUsable(key, value)
}

func validBackupRetentionCount(value any, max int) bool {
	number, err := strconv.Atoi(strings.TrimSpace(scalarString(value)))
	return err == nil && number >= 0 && number <= max
}

func validHexColor(value string) bool {
	if len(value) != 7 || value[0] != '#' {
		return false
	}
	for _, character := range value[1:] {
		if character < '0' || character > '9' && character < 'A' || character > 'F' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

func validBackupRetentionSize(value any) bool {
	text := strings.TrimSpace(strings.ToLower(scalarString(value)))
	if text == "0" || text == "off" || text == "none" || text == "disabled" {
		return true
	}
	for _, suffix := range []string{"tb", "gb", "mb", "kb", "t", "g", "m", "k", "b", "%"} {
		if strings.HasSuffix(text, suffix) {
			text = strings.TrimSpace(strings.TrimSuffix(text, suffix))
			break
		}
	}
	number, err := strconv.ParseFloat(text, 64)
	return err == nil && number >= 0
}

func validI2PSAMAddress(value string) bool {
	host, portText, err := net.SplitHostPort(value)
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n\x00/\\") {
		return false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	return validSSLDomains([]string{host})
}

func validSMTPHost(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 253 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n\x00/\\") {
		return false
	}
	if net.ParseIP(strings.Trim(value, "[]")) != nil {
		return true
	}
	return validSSLDomains([]string{value})
}

func regexpMatchDNSProvider(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validSSLDomains(values []string) bool {
	if len(values) > 100 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		name := strings.TrimSuffix(strings.TrimSpace(value), ".")
		name = strings.TrimPrefix(name, "*.")
		if name == "" || len(name) > 253 || strings.Contains(name, "..") {
			return false
		}
		if strings.Contains(name, "*") {
			return false
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}
			for _, character := range label {
				if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
					return false
				}
			}
		}
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func validCORSPolicy(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return true
	}
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "fqdn" || item == "remote" {
			continue
		}
		origin, err := url.Parse(item)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
			return false
		}
	}
	return true
}

func validPathList(value any) bool {
	var entries []string
	switch list := value.(type) {
	case []string:
		entries = list
	case []any:
		for _, item := range list {
			entry, ok := item.(string)
			if !ok {
				return false
			}
			entries = append(entries, entry)
		}
	default:
		return false
	}
	for _, entry := range entries {
		if len(entry) == 0 || len(entry) > 2048 || !strings.HasPrefix(entry, "/") {
			return false
		}
		for _, character := range entry {
			if character < 0x20 || character == 0x7f {
				return false
			}
		}
	}
	return true
}

// WriteServerSettings atomically updates supported process settings in the file
// that currently supplies each value. Environment and command-line values are readonly.
func WriteServerSettings(configDir string, args []string, values map[string]any) error {
	for key, value := range values {
		if strings.HasPrefix(key, "notify.") && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid notification setting %q", key)
		}
		if key == "web.security.policy" && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid disclosure policy setting %q", key)
		}
		if _, known := defaultUpdateSettings[key]; known {
			if _, valid := parseUpdateSetting(key, value); !valid {
				return fmt.Errorf("invalid update setting %q", key)
			}
		}
		if _, known := defaultRateLimitSettings[key]; known && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid rate-limit setting %q", key)
		}
		if _, known := defaultSecuritySettings[key]; known && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid security setting %q", key)
		}
		if _, known := defaultAnnouncementSettings[key]; known && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid announcement setting %q", key)
		}
		if _, known := defaultAnnouncementSettings[key]; known && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid announcement setting %q", key)
		}
		if strings.HasPrefix(key, "privacy.") {
			if err := ValidatePrivacySetting(key, value); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		if (key == "contact.general.email" || strings.HasPrefix(key, "page.contact.")) && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid contact setting %q", key)
		}
		if strings.HasPrefix(key, "seo.verification.") && !settingIsUsable(key, value) {
			return fmt.Errorf("invalid SEO verification setting %q", key)
		}
	}
	if branch, ok := values["update.branch"].(string); ok && normalizeConfiguredBranch(branch) == "devel" {
		if minimum, ok := values["update.agent_min_version"].(string); ok && minimum != "" {
			return fmt.Errorf("update.agent_min_version must be empty when update.branch is devel")
		}
	}
	sources, err := ServerSettingSources(configDir, args)
	if err != nil {
		return err
	}
	for key, value := range values {
		if !containsSetting(key) {
			return fmt.Errorf("unsupported server setting %q", key)
		}
		path := sources[key]
		if path == "" {
			path = filepath.Join(configDir, "server.yml")
		}
		if strings.HasPrefix(path, "environment variable ") || strings.HasPrefix(path, "command-line flag ") {
			return fmt.Errorf("%s is overridden by an environment variable or command-line flag", key)
		}
		if err := writeSetting(path, key, value); err != nil {
			return fmt.Errorf("write %s in %s: %w", key, path, err)
		}
		sources[key] = path
	}
	return nil
}

// RemoveServerSettings removes supported settings from the files that supply
// them while preserving the remaining YAML document and its permissions.
func RemoveServerSettings(configDir string, args []string, keys []string) error {
	sources, err := ServerSettingSources(configDir, args)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if !containsSetting(key) {
			return fmt.Errorf("unsupported server setting %q", key)
		}
		path := sources[key]
		if path == "" {
			continue
		}
		if strings.HasPrefix(path, "environment variable ") || strings.HasPrefix(path, "command-line flag ") {
			return fmt.Errorf("%s is overridden by an environment variable or command-line flag", key)
		}
		values, readErr := readSettingLayer(path)
		if readErr != nil {
			return readErr
		}
		if settingValue(values, key) == nil {
			continue
		}
		if err := removeSetting(path, key); err != nil {
			return fmt.Errorf("remove %s from %s: %w", key, path, err)
		}
	}
	return nil
}

func normalizeConfiguredBranch(branch string) string {
	canonical, err := normalizeUpdateBranch(branch)
	if err != nil {
		return ""
	}
	return canonical
}

func containsSetting(key string) bool {
	if (strings.HasPrefix(key, "branding.") || strings.HasPrefix(key, "seo.") || key == "web.ui.theme" || key == "web.ui.accent") && isKnownServerConfigKey(key) {
		return true
	}
	for _, candidate := range serverSettingKeys {
		if key == candidate {
			return true
		}
	}
	return false
}

// ValidI2PSAMAddress reports whether an address is empty or a valid host:port.
func ValidI2PSAMAddress(value string) bool {
	return value == "" || validI2PSAMAddress(value)
}

func serverConfigFiles(configDir string) ([]string, error) {
	base := filepath.Join(configDir, "server.yml")
	if _, err := os.Stat(base); err != nil {
		return nil, err
	}
	dir := filepath.Join(configDir, "server.d")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	files := []string{base}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			files = append(files, filepath.Join(dir, name))
		}
	}
	sort.Strings(files[1:])
	return files, nil
}

func readSettingLayer(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func settingValue(values map[string]any, key string) any {
	var current any = values
	for _, part := range strings.Split(key, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = mapping[part]
	}
	return current
}

func writeSetting(path, key string, value any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("configuration source is a symlink and cannot be replaced safely")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration root must be a mapping")
	}
	parts := strings.Split(key, ".")
	parent := document.Content[0]
	for _, part := range parts[:len(parts)-1] {
		child := mappingValue(parent, part)
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, child)
		}
		if child.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a mapping", part)
		}
		parent = child
	}
	last := parts[len(parts)-1]
	node := mappingValue(parent, last)
	if node == nil {
		node = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: last}
		parent.Content = append(parent.Content, node, &yaml.Node{})
	}
	encoded := &yaml.Node{}
	if err := encoded.Encode(value); err != nil {
		return err
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == last {
			parent.Content[index+1] = encoded
			break
		}
	}
	return writeYAMLNode(path, &document)
}

func removeSetting(path, key string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("configuration source is a symlink and cannot be replaced safely")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration root must be a mapping")
	}
	parts := strings.Split(key, ".")
	parent := document.Content[0]
	for _, part := range parts[:len(parts)-1] {
		parent = mappingValue(parent, part)
		if parent == nil || parent.Kind != yaml.MappingNode {
			return nil
		}
	}
	last := parts[len(parts)-1]
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == last {
			parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
			break
		}
	}
	return writeYAMLNode(path, &document)
}
