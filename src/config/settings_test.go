package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadUpdateSettingsWarnsAndRetainsLowerLayerValue(t *testing.T) {
	root := t.TempDir()
	dropIns := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("update:\n  defer_days: 5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropIns, "90-invalid.yml")
	if err := os.WriteFile(dropIn, []byte("update:\n  defer_days: 999\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previousLogger)

	settings, err := ReadUpdateSettings(root)
	if err != nil {
		t.Fatalf("ReadUpdateSettings(): %v", err)
	}
	if settings["update.defer_days"] != 5 {
		t.Fatalf("update.defer_days = %#v, want lower-layer value 5", settings["update.defer_days"])
	}
	output := logs.String()
	if strings.Count(output, "invalid configuration value ignored") != 1 {
		t.Fatalf("invalid-value warning count = %d, want 1; logs: %s", strings.Count(output, "invalid configuration value ignored"), output)
	}
	for _, want := range []string{dropIn, "line=2", "key=update.defer_days"} {
		if !strings.Contains(output, want) {
			t.Errorf("warning does not contain %q: %s", want, output)
		}
	}
}

func TestWriteNotificationSettingsPersistsAndValidates(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("notify:\n  email:\n    events_startup: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"notify.email.events_backup_failed": true,
		"notify.database_error.failures":    5,
		"notify.database_error.repeat":      "12h",
		"notify.disk_low.threshold_percent": 90,
		"notify.disk_low.repeat":            "6h",
		"notify.retention_days":             45,
	}
	if err := WriteServerSettings(root, nil, values); err != nil {
		t.Fatalf("WriteServerSettings(): %v", err)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"events_backup_failed: true", "failures: 5", "repeat: 12h", "threshold_percent: 90", "retention_days: 45"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("saved notification settings missing %q: %s", expected, contents)
		}
	}
	for key, invalid := range map[string]any{
		"notify.email.events_backup_failed": "maybe",
		"notify.database_error.failures":    0,
		"notify.database_error.repeat":      "0s",
		"notify.disk_low.threshold_percent": 101,
		"notify.retention_days":             0,
	} {
		if err := WriteServerSettings(root, nil, map[string]any{key: invalid}); err == nil {
			t.Errorf("WriteServerSettings() accepted invalid %s = %#v", key, invalid)
		}
	}
}

func TestReadNotificationSettingsUsesValidFileValuesAndDefaults(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("notify:\n  email:\n    events_backup_failed: false\n  database_error:\n    failures: 7\n    repeat: 12h\n  disk_low:\n    threshold_percent: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadNotificationSettings(root, nil)
	if err != nil {
		t.Fatalf("ReadNotificationSettings(): %v", err)
	}
	if settings["notify.email.events_backup_failed"] != false || settings["notify.database_error.failures"] != 7 || settings["notify.database_error.repeat"] != "12h" || settings["notify.disk_low.threshold_percent"] != 85 || settings["notify.retention_days"] != 30 {
		t.Fatalf("notification settings = %#v", settings)
	}
}

func TestReadURLDetectionSettingsValidatesOriginUsingResolvedMode(t *testing.T) {
	for _, test := range []struct {
		name string
		mode string
		want string
	}{
		{name: "development mode from file", mode: "development", want: "http://localhost:8080"},
		{name: "production rejects development origin", mode: "production", want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			contents := fmt.Sprintf("server:\n  mode: %s\n  public_origin: http://localhost:8080\n", test.mode)
			if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			settings, err := ReadURLDetectionSettings(root, nil, test.mode)
			if err != nil {
				t.Fatalf("ReadURLDetectionSettings(): %v", err)
			}
			if got := settings["server.public_origin"]; got != test.want {
				t.Fatalf("server.public_origin = %#v, want %q", got, test.want)
			}
		})
	}
}

func TestBrandingSettingsReadAndWriteDropIn(t *testing.T) {
	root := t.TempDir()
	dropIns := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(root, "server.yml")
	dropIn := filepath.Join(dropIns, "branding.yml")
	if err := os.WriteFile(base, []byte("branding:\n  title: Base\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("branding:\n  title: Drop-in\n  content:\n    about:\n      body:\n        default: About text\n      format: md\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadBrandingSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	rawLayer, _ := readSettingLayer(dropIn)
	if settings["branding.title"] != "Drop-in" || settings["branding.content.about.body"] == nil {
		t.Fatalf("effective branding settings = %#v flattened=%#v", settings, flattenedBrandingSettings(rawLayer))
	}
	if err := WriteServerSettings(root, nil, map[string]any{"branding.content.about.body": map[string]any{"default": "Updated"}}); err != nil {
		t.Fatalf("WriteServerSettings() content body: %v", err)
	}
	updated, err := ReadBrandingSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := updated["branding.content.about.body"].(map[string]any)
	if body["default"] != "Updated" {
		t.Fatalf("saved operator body = %#v", body)
	}
	if err := RemoveServerSettings(root, nil, []string{"branding.content.about.body", "branding.content.about.format"}); err != nil {
		t.Fatalf("RemoveServerSettings(): %v", err)
	}
	reset, err := ReadBrandingSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := reset["branding.content.about.body"]; exists {
		t.Fatalf("reset retained operator body: %#v", reset)
	}
}

func TestWriteServerSettingsUpdatesSupplyingDropIn(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "server.yml")
	dropInDir := filepath.Join(root, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, []byte("# base comment\nserver:\n  mode: production\n  port: 64001\nproxy:\n  trusted:\n    - 203.0.113.10\n  ip_header: auto\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropInDir, "20-process.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  mode: development\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sources, err := ServerSettingSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sources["server.mode"] != dropIn || sources["server.port"] != base || sources["proxy.trusted"] != base || sources["proxy.ip_header"] != base {
		t.Fatalf("setting sources = %#v", sources)
	}
	if err := WriteServerSettings(root, nil, map[string]any{"dns.enabled": true, "dns.address": "127.0.0.1", "dns.port": "5353", "dns.allowed_sources": []string{"192.0.2.0/24"}, "healthz.root.enabled": true, "page.help.content": "# Gateway help", "page.help.mcp": "# MCP tools", "server.mode": "debug", "server.port": "64002", "proxy.ip_header": "x-client-address", "proxy.trusted": []string{"198.51.100.0/24", "lb.internal.example"}, "web.cors": "https://app.example.test", "web.robots.allow": []string{"/", "/public"}, "web.robots.deny": []string{"/server/{admin_path}"}}); err != nil {
		t.Fatal(err)
	}
	sources, err = ServerSettingSources(root, nil)
	if err != nil || sources["proxy.ip_header"] != base {
		t.Fatalf("custom proxy header source = %q, %v", sources["proxy.ip_header"], err)
	}
	baseBytes, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	dropInBytes, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatal(err)
	}
	if string(baseBytes) == "" || !strings.Contains(string(baseBytes), "# base comment") || !strings.Contains(string(baseBytes), "port: \"64002\"") {
		t.Fatalf("base config lost comment or port update: %s", baseBytes)
	}
	if !strings.Contains(string(dropInBytes), "mode: debug") {
		t.Fatalf("drop-in did not receive mode update: %s", dropInBytes)
	}
	if !strings.Contains(string(baseBytes), "ip_header: x-client-address") || !strings.Contains(string(baseBytes), "lb.internal.example") {
		t.Fatalf("proxy settings were not persisted: %s", baseBytes)
	}
	if !strings.Contains(string(baseBytes), "dns:") || !strings.Contains(string(baseBytes), "address: 127.0.0.1") || !strings.Contains(string(baseBytes), "port: \"5353\"") || !strings.Contains(string(baseBytes), "enabled: true") || !strings.Contains(string(baseBytes), "allowed_sources:") || !strings.Contains(string(baseBytes), "192.0.2.0/24") || !strings.Contains(string(baseBytes), "cors: https://app.example.test") || !strings.Contains(string(baseBytes), "robots:") || !strings.Contains(string(baseBytes), "/public") || !strings.Contains(string(baseBytes), "/server/{admin_path}") || !strings.Contains(string(baseBytes), "# Gateway help") || !strings.Contains(string(baseBytes), "# MCP tools") {
		t.Fatalf("page and robots settings were not persisted: %s", baseBytes)
	}
}

func TestAnnouncementSettingsMergeValidateAndPersist(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "server.yml")
	dropins := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropins, 0700); err != nil {
		t.Fatal(err)
	}
	valid := "web:\n  announcements:\n    enabled: false\n    messages:\n      - id: maintenance\n        type: warning\n        title: Maintenance\n        message: Scheduled work\n        start: '2026-12-16T12:00:00Z'\n        end: '2026-12-16T13:00:00Z'\n        dismissible: true\n"
	if err := os.WriteFile(base, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropins, "20-invalid.yml"), []byte("web:\n  announcements:\n    enabled: maybe\n    messages:\n      - id: duplicate\n        type: invalid\n        title: Bad\n        message: Bad\n        start: ''\n        end: ''\n        dismissible: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadAnnouncementSettings(root)
	if err != nil {
		t.Fatalf("ReadAnnouncementSettings(): %v", err)
	}
	if settings["web.announcements.enabled"] != false {
		t.Fatalf("enabled = %#v, want lower-layer false", settings["web.announcements.enabled"])
	}
	messages, ok := settings["web.announcements.messages"].([]any)
	if !ok || len(messages) != 1 {
		t.Fatalf("messages = %#v, want the lower-layer message", settings["web.announcements.messages"])
	}
	updated := []any{map[string]any{"id": "upgrade", "type": "info", "title": "Update", "message": "New release", "start": "2020-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z", "dismissible": false}}
	if err := WriteServerSettings(root, nil, map[string]any{"web.announcements.enabled": true, "web.announcements.messages": updated}); err != nil {
		t.Fatalf("WriteServerSettings(): %v", err)
	}
	settings, err = ReadAnnouncementSettings(root)
	if err != nil {
		t.Fatalf("ReadAnnouncementSettings() after write: %v", err)
	}
	if settings["web.announcements.enabled"] != true {
		t.Fatalf("enabled after write = %#v", settings["web.announcements.enabled"])
	}
	messages, ok = settings["web.announcements.messages"].([]any)
	if !ok || len(messages) != 1 || messages[0].(map[string]any)["id"] != "upgrade" {
		t.Fatalf("messages after write = %#v", settings["web.announcements.messages"])
	}
	if err := WriteServerSettings(root, nil, map[string]any{"web.announcements.messages": []any{map[string]any{"id": "duplicate", "type": "bad"}}}); err == nil {
		t.Fatal("WriteServerSettings() accepted an invalid announcement")
	}
}

func TestDisclosurePolicySettingIsRecognizedAndBounded(t *testing.T) {
	if !isKnownServerConfigKey("web.security.policy") || !containsSetting("web.security.policy") {
		t.Fatal("disclosure policy is missing from the server configuration and write catalogues")
	}
	if !settingIsUsable("web.security.policy", "# Safe harbor") {
		t.Fatal("valid disclosure policy was rejected")
	}
	if settingIsUsable("web.security.policy", strings.Repeat("a", 65537)) {
		t.Fatal("oversized disclosure policy was accepted")
	}
	if settingIsUsable("web.security.policy", []string{"invalid type"}) {
		t.Fatal("non-string disclosure policy was accepted")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteServerSettings(root, nil, map[string]any{"web.security.policy": "# Saved policy"}); err != nil {
		t.Fatalf("WriteServerSettings() disclosure policy: %v", err)
	}
	values, err := readSettingLayer(filepath.Join(root, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := settingValue(values, "web.security.policy"); got != "# Saved policy" {
		t.Fatalf("stored disclosure policy = %#v", got)
	}
	cfg := ServerConfig{}
	applyFileConfig(&cfg, values, nil)
	if cfg.SecurityPolicy != "# Saved policy" {
		t.Fatalf("loaded disclosure policy = %q", cfg.SecurityPolicy)
	}
	dropins := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropins, 0700); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(dropins, "20-invalid.yml")
	if err := os.WriteFile(invalid, []byte("web:\n  security:\n    policy: [invalid type]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := ReadDisclosurePolicy(root)
	if err != nil || policy != "# Saved policy" {
		t.Fatalf("ReadDisclosurePolicy() = %q, err = %v; want lower-layer value", policy, err)
	}
	if err := os.WriteFile(invalid, []byte("web:\n  security:\n    policy: '# Drop-in policy'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err = ReadDisclosurePolicy(root)
	if err != nil || policy != "# Drop-in policy" {
		t.Fatalf("ReadDisclosurePolicy() after valid override = %q, err = %v", policy, err)
	}
}

func TestServerSettingSourcesNamesDNSPortOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("dns:\n  enabled: true\n  address: '[::]'\n  port: 53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNS_PORT", "5353")
	sources, err := ServerSettingSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sources["dns.port"] != "environment variable DNS_PORT" {
		t.Fatalf("DNS port source = %q", sources["dns.port"])
	}
	if err := WriteServerSettings(root, nil, map[string]any{"dns.port": "5354"}); err == nil || !strings.Contains(err.Error(), "overridden") {
		t.Fatalf("write over DNS_PORT error = %v", err)
	}
}

func TestReadRateLimitSettingsMergesValidLayersAndKeepsLowerValueOnInvalidOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "limit:\n  read:\n    requests: 180\n    window: 90\n  write:\n    requests: 12\n"
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := "limit:\n  read:\n    requests: 0\n  write:\n    requests: 24\n"
	if err := os.WriteFile(filepath.Join(root, "server.d", "20-limits.yml"), []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadRateLimitSettings(root)
	if err != nil {
		t.Fatalf("ReadRateLimitSettings(): %v", err)
	}
	if settings["limit.read.requests"] != 180 || settings["limit.read.window"] != 90 || settings["limit.write.requests"] != 24 {
		t.Fatalf("merged rate-limit settings = %#v", settings)
	}
	if settings["limit.global_burst"] != 240 {
		t.Fatalf("default global burst = %#v, want 240", settings["limit.global_burst"])
	}
}

func TestReadRateLimitSettingsUsesDefaultsWithoutConfigurationFile(t *testing.T) {
	settings, err := ReadRateLimitSettings(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("ReadRateLimitSettings() without server.yml: %v", err)
	}
	for key, expected := range defaultRateLimitSettings {
		if settings[key] != expected {
			t.Errorf("default %s = %#v, want %#v", key, settings[key], expected)
		}
	}
}

func TestReadMaintenanceSettingsMergesValidLayersAndKeepsLowerValueOnInvalidOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("maintenance:\n  self_healing:\n    retry_interval: 45s\n    max_attempts: 4\n  cleanup:\n    disk_threshold: 85\n    log_retention_days: 14\n  notify:\n    on_enter: false\n    on_exit: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "10-override.yml"), []byte("maintenance:\n  self_healing:\n    retry_interval: invalid\n    max_attempts: -1\n  cleanup:\n    disk_threshold: 101\n    log_retention_days: -1\n  notify:\n    on_enter: maybe\n    on_exit: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadMaintenanceSettings(root)
	if err != nil {
		t.Fatalf("ReadMaintenanceSettings(): %v", err)
	}
	if settings["maintenance.self_healing.retry_interval"] != 45*time.Second || settings["maintenance.self_healing.max_attempts"] != 4 || settings["maintenance.cleanup.disk_threshold"] != 85 || settings["maintenance.cleanup.log_retention_days"] != 14 || settings["maintenance.notify.on_enter"] != false || settings["maintenance.notify.on_exit"] != false {
		t.Fatalf("settings = %#v", settings)
	}
}

func TestReadMaintenanceSettingsUsesDefaultsWithoutConfiguration(t *testing.T) {
	settings, err := ReadMaintenanceSettings(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("ReadMaintenanceSettings(): %v", err)
	}
	if settings["maintenance.self_healing.retry_interval"] != 30*time.Second || settings["maintenance.self_healing.max_attempts"] != 0 || settings["maintenance.cleanup.disk_threshold"] != 90 || settings["maintenance.cleanup.log_retention_days"] != 7 || settings["maintenance.notify.on_enter"] != true || settings["maintenance.notify.on_exit"] != true {
		t.Fatalf("settings = %#v", settings)
	}
}

func TestWriteServerSettingsPersistsRateLimitValuesToSupplyingLayer(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(root, "server.yml")
	dropInPath := filepath.Join(root, "server.d", "20-limits.yml")
	if err := os.WriteFile(basePath, []byte("server:\n  port: 64001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("limit:\n  read:\n    requests: 180\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{"limit.read.requests": 240, "limit.write.window": 120}
	if err := WriteServerSettings(root, nil, values); err != nil {
		t.Fatalf("WriteServerSettings(): %v", err)
	}
	base, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropIn), "requests: 240") || !strings.Contains(string(base), "write:") || !strings.Contains(string(base), "window: 120") {
		t.Fatalf("rate-limit values were not written to supplying layers: base=%s drop-in=%s", base, dropIn)
	}
}

func TestParseUpdateSettingUsesProjectBooleanVocabulary(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "enabled", want: true},
		{value: "aye", want: true},
		{value: "off", want: false},
	} {
		got, ok := parseUpdateSetting("update.auto_install", test.value)
		if !ok || got != test.want {
			t.Errorf("parseUpdateSetting(%q) = %v, %v; want %v, true", test.value, got, ok, test.want)
		}
	}
	if got, ok := parseUpdateSetting("update.auto_install", "perhaps"); ok || got != false {
		t.Errorf("parseUpdateSetting(invalid) = %v, %v; want false, false", got, ok)
	}
}

func TestReadSecuritySettingsMergesDefaultsAndDropsInvalidOverrides(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "security:\n  ip_block:\n    enabled: false\n    first_duration: 2h\n    max_duration: 3d\n    history_retention_days: 45\n  account_lockout:\n    soft_lock_attempts: 6\n    soft_lock_window: 20m\nserver:\n  admin_path: secure-admin\nweb:\n  csp:\n    enabled: false\n"
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "20-invalid.yml"), []byte("security:\n  ip_block:\n    history_retention_days: 0\n    first_duration: 8d\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadSecuritySettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if settings["security.ip_block.enabled"] != false || settings["security.ip_block.first_duration"] != "2h" || settings["security.ip_block.max_duration"] != "3d" || settings["security.ip_block.history_retention_days"] != 45 {
		t.Fatalf("merged IP block settings = %#v", settings)
	}
	if settings["security.account_lockout.soft_lock_attempts"] != 6 || settings["security.account_lockout.soft_lock_window"] != "20m" || settings["security.ip_block.escalation"] != true {
		t.Fatalf("merged account/security defaults = %#v", settings)
	}
	if settings["server.admin_path"] != "secure-admin" || settings["web.csp.enabled"] != false || settings["web.hsts.enabled"] != true || settings["web.hsts.max_age_seconds"] != 63072000 {
		t.Fatalf("merged web/admin settings = %#v", settings)
	}
}

func TestSecuritySettingsValidateAndPersist(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  admin_path: administration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"security.ip_block.enabled": false, "security.ip_block.escalation": false,
		"security.ip_block.first_duration": "90m", "security.ip_block.max_duration": "7d",
		"security.ip_block.history_retention_days":    float64(30),
		"security.account_lockout.soft_lock_attempts": float64(7),
		"security.account_lockout.soft_lock_window":   "30m", "security.account_lockout.soft_lock_duration": "10m",
		"server.admin_path": "secure-admin", "web.cors": "https://admin.example.test",
		"web.csp.enabled": false, "web.hsts.enabled": true, "web.hsts.max_age_seconds": float64(31536000),
	}
	for key, value := range values {
		if !SecuritySettingUsable(key, value) {
			t.Errorf("SecuritySettingUsable(%q, %#v) = false", key, value)
		}
	}
	if err := WriteServerSettings(root, nil, values); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadSecuritySettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if settings["security.ip_block.enabled"] != false || settings["security.ip_block.history_retention_days"] != 30 || settings["web.hsts.max_age_seconds"] != 31536000 || settings["server.admin_path"] != "secure-admin" {
		t.Fatalf("persisted security settings = %#v", settings)
	}
	if SecuritySettingUsable("security.ip_block.history_retention_days", float64(0)) || SecuritySettingUsable("server.admin_path", "../admin") {
		t.Fatal("invalid security setting was accepted")
	}
}

func TestWriteServerSettingsRejectsUnknownKey(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WriteServerSettings(root, nil, map[string]any{"server.token": "secret"})
	if err == nil || !strings.Contains(err.Error(), "unsupported server setting") {
		t.Fatalf("unknown or secret setting error = %v", err)
	}
}

func TestMetricBucketSettingsRequireIncreasingPositiveBounds(t *testing.T) {
	for _, test := range []struct {
		name  string
		value []float64
		valid bool
	}{
		{name: "valid", value: []float64{0.01, 0.1, 1}, valid: true},
		{name: "duplicate", value: []float64{0.1, 0.1}},
		{name: "descending", value: []float64{1, 0.1}},
		{name: "zero", value: []float64{0, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := settingIsUsable("metrics.duration_buckets", test.value); got != test.valid {
				t.Fatalf("duration bucket validity = %t, want %t", got, test.valid)
			}
		})
	}
}

func TestWriteMetricsSettingsPersistsNonsecretOptions(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("metrics:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WriteServerSettings(root, nil, map[string]any{
		"metrics.enabled":               false,
		"metrics.root.enabled":          false,
		"metrics.include_system":        false,
		"metrics.include_runtime":       true,
		"metrics.duration_buckets":      []float64{0.01, 0.1, 1},
		"metrics.size_buckets":          []float64{100, 1000},
		"metrics.allow_unauthenticated": false,
	})
	if err != nil {
		t.Fatalf("write metrics settings: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: false", "root:", "include_system: false", "duration_buckets:", "size_buckets:"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved metrics config missing %q", expected)
		}
	}
}

func TestWriteRuntimeStyleSettingsAndReload(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"web.ui.accent":                 "#1255aa",
		"notify.webui.position":         "bottom-left",
		"notify.webui.duration":         0,
		"notify.webui.warning_duration": 13,
	}
	if err := WriteServerSettings(root, nil, values); err != nil {
		t.Fatalf("write runtime style settings: %v", err)
	}
	loaded, err := Load([]string{"--config", root}, BuildInfo{})
	if err != nil {
		t.Fatalf("reload runtime style settings: %v", err)
	}
	if loaded.WebUIAccent != "#1255aa" || loaded.ToastPosition != "bottom-left" || loaded.ToastDuration != 0 || loaded.ToastWarningDuration != 13 {
		t.Fatalf("reloaded runtime style settings = accent:%q position:%q duration:%d warning:%d", loaded.WebUIAccent, loaded.ToastPosition, loaded.ToastDuration, loaded.ToastWarningDuration)
	}
}

func TestEmailSettingsAcceptOnlySupportedValues(t *testing.T) {
	for _, test := range []struct {
		key   string
		value any
		valid bool
	}{
		{key: "notify.email.smtp_host", value: "mail.example.test", valid: true},
		{key: "notify.email.smtp_host", value: "", valid: true},
		{key: "notify.email.smtp_host", value: "mail.example.test:587"},
		{key: "notify.email.smtp_port", value: 465, valid: true},
		{key: "notify.email.smtp_port", value: 65536},
		{key: "notify.email.smtp_username", value: "operator@example.test", valid: true},
		{key: "notify.email.smtp_tls", value: "auto", valid: true},
		{key: "notify.email.smtp_tls", value: "opportunistic"},
		{key: "notify.email.from_name", value: "Casanon", valid: true},
		{key: "notify.email.from_email", value: "no-reply@example.test", valid: true},
		{key: "notify.email.from_email", value: "Display Name <no-reply@example.test>"},
	} {
		t.Run(test.key+"/"+fmt.Sprint(test.value), func(t *testing.T) {
			if got := settingIsUsable(test.key, test.value); got != test.valid {
				t.Fatalf("settingIsUsable(%q, %#v) = %t, want %t", test.key, test.value, got, test.valid)
			}
		})
	}
}

func TestSEOFeedSettingsAcceptOnlyDocumentedValues(t *testing.T) {
	for _, test := range []struct {
		key   string
		value any
		valid bool
	}{
		{key: "seo.feed.max_items", value: 1, valid: true},
		{key: "seo.feed.max_items", value: 200, valid: true},
		{key: "seo.feed.max_items", value: 0},
		{key: "seo.feed.max_items", value: 201},
		{key: "seo.feed.title", value: "Public updates", valid: true},
		{key: "seo.feed.title", value: "invalid\ntitle"},
	} {
		if got := settingIsUsable(test.key, test.value); got != test.valid {
			t.Errorf("settingIsUsable(%q, %#v) = %t, want %t", test.key, test.value, got, test.valid)
		}
	}
}

func TestWriteSSLSettingsPersistsOnlyExplicitlySupportedKeys(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("ssl:\n  enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"ssl.enabled": true, "ssl.letsencrypt.enabled": true,
		"ssl.letsencrypt.email": "admin@example.test", "ssl.letsencrypt.staging": true,
		"ssl.letsencrypt.challenge": "dns-01", "ssl.letsencrypt.dns_provider": "cloudflare",
		"ssl.letsencrypt.domains": []string{"example.test", "www.example.test"},
	}
	if err := WriteServerSettings(root, nil, values); err != nil {
		t.Fatalf("write SSL settings: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: true", "dns-01", "cloudflare", "example.test", "admin@example.test"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved SSL config missing %q: %s", expected, data)
		}
	}
	if err := WriteServerSettings(root, nil, map[string]any{"ssl.letsencrypt.dns_credentials": map[string]string{"CF_DNS_API_TOKEN": "secret"}}); err == nil {
		t.Fatal("DNS credentials must not be writable through the general settings file writer")
	}
}

func TestSSLChallengeSettingAcceptsTLSALPN01(t *testing.T) {
	if !settingIsUsable("ssl.letsencrypt.challenge", "tls-alpn-01") {
		t.Fatal("TLS-ALPN-01 must be accepted as a supported challenge")
	}
}

func TestServerSettingSourcesNamesHigherPriorityOverrides(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MODE", "development")
	sources, err := ServerSettingSources(root, []string{"--mode", "debug"})
	if err != nil {
		t.Fatal(err)
	}
	if got := sources["server.mode"]; got != "command-line flag --mode" {
		t.Fatalf("mode source = %q", got)
	}
	err = WriteServerSettings(root, []string{"--mode", "debug"}, map[string]any{"server.mode": "production"})
	if err == nil || !strings.Contains(err.Error(), "overridden") {
		t.Fatalf("write over an override error = %v", err)
	}
}

func TestLoadProxySettingsFallsBackAcrossInvalidAndEmptyLayers(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := "proxy:\n  trusted:\n    - 203.0.113.10\n  ip_header: forwarded\n"
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := "proxy:\n  trusted: []\n  ip_header: 'invalid header'\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "20-proxy.yml"), []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	trusted, header, err := LoadProxySettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(trusted, ",") != "203.0.113.10" || header != "forwarded" {
		t.Fatalf("effective proxy settings = %v, %q", trusted, header)
	}
}
func TestServerPortAcceptsSingleAndDualListenerForms(t *testing.T) {
	for _, value := range []string{"80", "80,443", "64000,64001"} {
		if !settingIsUsable("server.port", value) {
			t.Errorf("server.port %q was rejected", value)
		}
	}
	for _, value := range []string{"0", "65536", "80,80", "80,", ",443", "80,443,8443", " 80,443"} {
		if settingIsUsable("server.port", value) {
			t.Errorf("server.port %q was accepted", value)
		}
	}
}
