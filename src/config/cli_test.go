package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMergeConfigInvalidUpdateDropInWarnsAndKeepsBaseValue(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "server.yml")
	dropInDir := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropInDir, "90-invalid.yml")
	if err := os.WriteFile(base, []byte("update:\n  defer_days: 5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("update:\n  defer_days: 999\n  unsupported: true\n"), 0600); err != nil {
		t.Fatal(err)
	}

	merged := make(map[string]any)
	if err := mergeConfigFile(merged, base); err != nil {
		t.Fatalf("merge base configuration: %v", err)
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previousLogger)
	if err := mergeConfigFile(merged, dropIn); err != nil {
		t.Fatalf("merge update drop-in: %v", err)
	}
	if got := settingValue(merged, "update.defer_days"); got != 5 {
		t.Fatalf("update.defer_days = %#v, want base value 5", got)
	}
	if got := settingValue(merged, "update.unsupported"); got != nil {
		t.Fatalf("unknown update key survived merge: %#v", got)
	}
	output := logs.String()
	if strings.Count(output, "invalid configuration value ignored") != 1 || strings.Count(output, "unknown configuration key ignored") != 1 {
		t.Fatalf("expected one invalid-value and one unknown-key warning; logs: %s", output)
	}
	for _, want := range []string{dropIn, "line=2", "key=update.defer_days", "line=3", "key=update.unsupported"} {
		if !strings.Contains(output, want) {
			t.Errorf("warning does not contain %q: %s", want, output)
		}
	}
}

func TestMergeConfigUnknownGeoIPKeyWarnsAndKeepsDynamicMaps(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "server.yml")
	dropInDir := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropInDir, "90-geoip.yml")
	baseConfig := "geoip:\n  deny_countries: [CA]\n  content_restrictions:\n    UNKNOWN: [article:one]\n  presets:\n    operator: [US]\n"
	dropInConfig := "geoip:\n  deny_countries: [US]\n  unexpected: true\n  content_restrictions:\n    TOR: [article:two]\n  presets:\n    regional: [CA]\n"
	if err := os.WriteFile(base, []byte(baseConfig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte(dropInConfig), 0600); err != nil {
		t.Fatal(err)
	}

	merged := make(map[string]any)
	if err := mergeConfigFile(merged, base); err != nil {
		t.Fatalf("merge base configuration: %v", err)
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previousLogger)
	if err := mergeConfigFile(merged, dropIn); err != nil {
		t.Fatalf("merge GeoIP drop-in: %v", err)
	}
	if got := settingValue(merged, "geoip.unexpected"); got != nil {
		t.Fatalf("unknown GeoIP key survived merge: %#v", got)
	}
	if got := settingValue(merged, "geoip.deny_countries"); fmt.Sprint(got) != "[US]" {
		t.Fatalf("geoip.deny_countries = %#v, want [US]", got)
	}
	for _, key := range []string{"geoip.content_restrictions.UNKNOWN", "geoip.content_restrictions.TOR", "geoip.presets.operator", "geoip.presets.regional"} {
		if got := settingValue(merged, key); got == nil {
			t.Errorf("dynamic GeoIP map entry %q was not retained", key)
		}
	}
	output := logs.String()
	if strings.Count(output, "unknown configuration key ignored") != 1 {
		t.Fatalf("unknown-key warning count = %d, want 1; logs: %s", strings.Count(output, "unknown configuration key ignored"), output)
	}
	for _, want := range []string{dropIn, "line=3", "key=geoip.unexpected"} {
		if !strings.Contains(output, want) {
			t.Errorf("warning does not contain %q: %s", want, output)
		}
	}
}

func TestLoadHelp(t *testing.T) {
	old := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	cfg, loadErr := Load([]string{"--help"}, BuildInfo{Version: "1.2.3"})
	if closeErr := write.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	os.Stdout = old
	if loadErr != nil {
		t.Fatalf("Load returned an error: %v", loadErr)
	}
	if !cfg.Exit || !cfg.ShowHelp {
		t.Fatalf("expected help to exit, got %+v", cfg)
	}
	var got bytes.Buffer
	if _, err := got.ReadFrom(read); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.String(), "Server configuration") {
		t.Fatalf("help output is incomplete: %q", got.String())
	}
}

func TestLoadBareHelpMatchesHelpFlag(t *testing.T) {
	capture := func(args []string) (ServerConfig, string) {
		t.Helper()
		old := os.Stdout
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = write
		cfg, loadErr := Load(args, BuildInfo{})
		if closeErr := write.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		os.Stdout = old
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		var output bytes.Buffer
		if _, err := output.ReadFrom(read); err != nil {
			t.Fatal(err)
		}
		if err := read.Close(); err != nil {
			t.Fatal(err)
		}
		return cfg, output.String()
	}
	flagConfig, flagOutput := capture([]string{"--help"})
	bareConfig, bareOutput := capture([]string{"help"})
	if !flagConfig.Exit || !bareConfig.Exit || !bareConfig.ShowHelp || flagOutput != bareOutput {
		t.Fatalf("bare help differs from --help: flag=%+v bare=%+v", flagConfig, bareConfig)
	}
}

func TestLoadCommandHelp(t *testing.T) {
	cfg, err := Load([]string{"--service", "--help"}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load returned an error: %v", err)
	}
	if !cfg.Exit {
		t.Fatal("command help did not exit")
	}
	if cfg.CommandHelp != "service" {
		t.Fatalf("command help = %q, want service", cfg.CommandHelp)
	}
}

func TestLoadModeAndEnvironmentPrecedence(t *testing.T) {
	t.Setenv("MODE", "development")
	cfg, err := Load([]string{"--config", t.TempDir(), "--mode", "debug"}, BuildInfo{Version: "1.2.3", CommitID: "abc1234"})
	if err != nil {
		t.Fatalf("Load returned an error: %v", err)
	}
	if cfg.Mode != "debug" {
		t.Fatalf("mode = %q, want debug", cfg.Mode)
	}
	if cfg.Version != "1.2.3" || cfg.CommitID != "abc1234" {
		t.Fatalf("build metadata was not retained: %+v", cfg)
	}
}

func TestLoadRootHealthzAliasConfiguration(t *testing.T) {
	dir := t.TempDir()
	defaultConfig, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if defaultConfig.RootHealthzEnabled {
		t.Fatal("root health alias should be disabled by default")
	}
	path := filepath.Join(dir, "server.yml")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = append(contents, []byte("\nhealthz:\n  root:\n    enabled: true\n")...)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	configured, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !configured.RootHealthzEnabled {
		t.Fatal("configured root health alias remained disabled")
	}
}

func TestLoadCORSPolicy(t *testing.T) {
	dir := t.TempDir()
	if cfg, err := Load([]string{"--config", dir}, BuildInfo{}); err != nil || cfg.CORSPolicy != "*" {
		t.Fatalf("default CORS policy = %q, err %v", cfg.CORSPolicy, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("web:\n  cors: 'https://app.example.test,fqdn,remote'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CORSPolicy != "https://app.example.test,fqdn,remote" {
		t.Fatalf("configured CORS policy = %q", cfg.CORSPolicy)
	}
}

func TestLoadInvalidModeSourcesFallThrough(t *testing.T) {
	tests := []struct {
		name string
		file string
		env  string
		args []string
		want string
	}{
		{name: "invalid environment uses file", file: "server:\n  mode: development\n", env: "testing", want: "development"},
		{name: "invalid environment uses default", env: "testing", want: "production"},
		{name: "invalid flag uses file", file: "server:\n  mode: development\n", args: []string{"--mode", "testing"}, want: "development"},
		{name: "invalid flag uses environment", env: "debug", args: []string{"--mode", "testing"}, want: "debug"},
		{name: "invalid drop-in preserves base", file: "server:\n  mode: development\n", want: "development"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.file != "" {
				if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(test.file), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.name == "invalid drop-in preserves base" {
				if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "server.d", "90-invalid.yml"), []byte("server:\n  mode: testing\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("MODE", test.env)
			args := append([]string{"--config", dir}, test.args...)
			cfg, err := Load(args, BuildInfo{})
			if err != nil {
				t.Fatalf("Load returned an error: %v", err)
			}
			if cfg.Mode != test.want {
				t.Fatalf("mode = %q, want %q", cfg.Mode, test.want)
			}
		})
	}
}

func TestLoadCreatesPrivateConfigurationAndPersistsPort(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port == "" {
		t.Fatal("initial port was empty")
	}
	if cfg.FQDN == "" || !cfg.PIDEnabled || cfg.Daemon {
		t.Fatalf("initial server identity/process settings = fqdn %q, pid %t, daemonize %t", cfg.FQDN, cfg.PIDEnabled, cfg.Daemon)
	}
	if cfg.MCPProjectHelp == "" {
		t.Fatal("initial MCP project help was empty")
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s permissions = %04o, want 0600", name, info.Mode().Perm())
		}
	}
	second, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Port != cfg.Port {
		t.Fatalf("port changed between starts: %q != %q", second.Port, cfg.Port)
	}
}

func TestLoadServerIdentityAndProcessSettings(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\n  address: '[::]'\n  mode: development\n  fqdn: node.example.test\n  pid: false\n  daemonize: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != "64001" || cfg.Address != "[::]" || cfg.Mode != "development" || cfg.FQDN != "node.example.test" || cfg.PIDEnabled || !cfg.Daemon {
		t.Fatalf("loaded server settings = %+v", cfg)
	}
	cliOverride, err := Load([]string{"--config", dir, "--daemon=false"}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cliOverride.Daemon {
		t.Fatal("CLI daemon flag did not override server.daemonize")
	}
}

func TestLoadSSLSettings(t *testing.T) {
	dir := t.TempDir()
	contents := "ssl:\n  enabled: true\n  cert: local/example.test/cert.pem\n  key: local/example.test/key.pem\n  min_version: TLS1.3\n  letsencrypt:\n    enabled: true\n    email: admin@example.test\n    staging: true\n    challenge: dns-01\n    dns_provider: cloudflare\n    domains:\n      - example.test\n      - www.example.test\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SSLEnabled || cfg.SSLCert != "local/example.test/cert.pem" || cfg.SSLKey != "local/example.test/key.pem" || cfg.SSLMinVersion != "TLS1.3" || !cfg.SSLLetsEncryptEnabled || !cfg.SSLLetsEncryptStaging || cfg.SSLLetsEncryptEmail != "admin@example.test" || cfg.SSLLetsEncryptChallenge != "dns-01" || cfg.SSLLetsEncryptDNSProvider != "cloudflare" || strings.Join(cfg.SSLLetsEncryptDomains, ",") != "example.test,www.example.test" {
		t.Fatalf("loaded SSL settings = %+v", cfg)
	}
}

func TestLoadSMTPConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("notify:\n  email:\n    smtp_host: mail.example.test\n    smtp_port: 465\n    smtp_username: relay-user\n    smtp_tls: tls\n    from_name: Casanon\n    from_email: no-reply@example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("notify:\n  email:\n    smtp_password: secret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPHost != "mail.example.test" || cfg.SMTPPort != 465 || cfg.SMTPUsername != "relay-user" || cfg.SMTPPassword != "secret-value" || cfg.SMTPTLS != "tls" || cfg.SMTPFromName != "Casanon" || cfg.SMTPFromEmail != "no-reply@example.test" {
		t.Fatalf("loaded SMTP settings did not match expected values (password loaded: %t)", cfg.SMTPPassword == "secret-value")
	}
}

func TestLoadInvalidSMTPSettingsFallsBackToSafeDefaults(t *testing.T) {
	dir := t.TempDir()
	contents := `notify:
  email:
    smtp_host: 'bad host'
    smtp_port: 70000
    smtp_tls: invalid
    smtp_username: "user\nInjected: yes"
    from_name: "Relay\rName"
    from_email: 'bad address'
`
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPHost != "" || cfg.SMTPPort != 587 || cfg.SMTPTLS != "auto" || cfg.SMTPUsername != "" || cfg.SMTPFromName != "" || cfg.SMTPFromEmail != "" {
		t.Fatalf("invalid SMTP settings did not fall back: %+v", cfg)
	}
}

func TestLoadSeedsSMTPEnvironmentOnlyOnFirstRun(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SMTP_HOST", "relay.example.test")
	t.Setenv("SMTP_PORT", "465")
	t.Setenv("SMTP_USERNAME", "relay-user")
	t.Setenv("SMTP_PASSWORD", "seeded-secret")
	t.Setenv("SMTP_TLS", "tls")
	t.Setenv("SMTP_FROM_NAME", "Casanon")
	t.Setenv("SMTP_FROM_EMAIL", "no-reply@example.test")
	first, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if first.SMTPHost != "relay.example.test" || first.SMTPPort != 465 || first.SMTPUsername != "relay-user" || first.SMTPPassword != "seeded-secret" || first.SMTPTLS != "tls" || first.SMTPFromEmail != "no-reply@example.test" {
		t.Fatalf("initial SMTP environment was not applied (password loaded: %t)", first.SMTPPassword == "seeded-secret")
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretConfig, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), "seeded-secret") || !strings.Contains(string(secretConfig), "seeded-secret") {
		t.Fatal("SMTP password was not restricted to secrets.yml")
	}
	t.Setenv("SMTP_HOST", "changed.example.test")
	t.Setenv("SMTP_PASSWORD", "changed-secret")
	second, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if second.SMTPHost != "relay.example.test" || second.SMTPPassword != "seeded-secret" {
		t.Fatalf("SMTP environment overrode persisted first-run values: host=%q password persisted=%t", second.SMTPHost, second.SMTPPassword == "seeded-secret")
	}
}

func TestSaveSMTPPasswordStoresOnlyInPrivateSecretsFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load([]string{"--config", dir}, BuildInfo{}); err != nil {
		t.Fatal(err)
	}
	password := "smtp-test-secret"
	if err := SaveSMTPPassword(dir, &password); err != nil {
		t.Fatal(err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	secretConfig, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	secretInfo, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), password) || !strings.Contains(string(secretConfig), password) || secretInfo.Mode().Perm() != 0600 {
		t.Fatal("SMTP password was not stored only in a mode 0600 secrets file")
	}
	if err := SaveSMTPPassword(dir, nil); err != nil {
		t.Fatal(err)
	}
	secretConfig, err = os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretConfig), password) {
		t.Fatal("cleared SMTP password remains in secrets.yml")
	}
}

func TestLoadInvalidSSLMinVersionKeepsTLS12Default(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("ssl:\n  min_version: TLS1.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSLMinVersion != "TLS1.2" {
		t.Fatalf("minimum TLS version = %q, want TLS1.2", cfg.SSLMinVersion)
	}
}

func TestLoadRobotsRules(t *testing.T) {
	dir := t.TempDir()
	contents := "web:\n  robots:\n    allow:\n      - /public\n      - /api\n    deny:\n      - /server/{admin_path}\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.RobotsAllow, ",") != "/public,/api" || strings.Join(cfg.RobotsDeny, ",") != "/server/{admin_path}" {
		t.Fatalf("loaded robots rules = allow:%v deny:%v", cfg.RobotsAllow, cfg.RobotsDeny)
	}
}

func TestLoadInvalidRobotsDropInFallsBackToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("web:\n  robots:\n    allow: [/base]\n    deny: [/admin]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-robots.yml"), []byte("web:\n  robots:\n    allow: not-a-list\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.RobotsAllow, ",") != "/base" || strings.Join(cfg.RobotsDeny, ",") != "/admin" {
		t.Fatalf("robots settings did not fall back to the lower layer: allow=%v deny=%v", cfg.RobotsAllow, cfg.RobotsDeny)
	}
}

func TestLoadRuntimeStyleConfigurationAndDefaults(t *testing.T) {
	defaultConfig, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if defaultConfig.WebUIAccent != "" || defaultConfig.ToastPosition != "top-right" || defaultConfig.ToastDuration != 3 || defaultConfig.ToastWarningDuration != 5 {
		t.Fatalf("runtime style defaults = accent:%q position:%q duration:%d warning:%d", defaultConfig.WebUIAccent, defaultConfig.ToastPosition, defaultConfig.ToastDuration, defaultConfig.ToastWarningDuration)
	}
	dir := t.TempDir()
	contents := "web:\n  ui:\n    accent: '#12aBcD'\nnotify:\n  webui:\n    position: bottom-left\n    duration: 0\n    warning_duration: 9\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.WebUIAccent != "#12aBcD" || loaded.ToastPosition != "bottom-left" || loaded.ToastDuration != 0 || loaded.ToastWarningDuration != 9 {
		t.Fatalf("loaded runtime styles = accent:%q position:%q duration:%d warning:%d", loaded.WebUIAccent, loaded.ToastPosition, loaded.ToastDuration, loaded.ToastWarningDuration)
	}
}

func TestLoadTorConfigurationAndDefaults(t *testing.T) {
	defaultCfg, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !defaultCfg.TorEnabled || defaultCfg.TorExpose || defaultCfg.TorUseNetwork || !defaultCfg.TorAllowUserPreference {
		t.Fatalf("Tor defaults = enabled:%t expose:%t use_network:%t user_preference:%t", defaultCfg.TorEnabled, defaultCfg.TorExpose, defaultCfg.TorUseNetwork, defaultCfg.TorAllowUserPreference)
	}
	dir := t.TempDir()
	contents := "tor:\n  enabled: off\n  binary: /usr/local/bin/tor\n  contact_email: operator@example.test\n  expose: yes\n  use_network: on\n  allow_user_preference: 0\nupdate:\n  cli_min_version: 1.2.3\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TorEnabled || cfg.TorBinary != "/usr/local/bin/tor" || cfg.TorContactEmail != "operator@example.test" || !cfg.TorExpose || !cfg.TorUseNetwork || cfg.TorAllowUserPreference || cfg.CLIMinVersion != "1.2.3" {
		t.Fatalf("loaded Tor settings = enabled:%t binary:%q email:%q expose:%t use_network:%t user_preference:%t", cfg.TorEnabled, cfg.TorBinary, cfg.TorContactEmail, cfg.TorExpose, cfg.TorUseNetwork, cfg.TorAllowUserPreference)
	}
}

func TestLoadI2PConfigurationAndFirstRunEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("I2P_ENABLED", "false")
	first, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if first.I2PEnabled {
		t.Fatal("first-run I2P_ENABLED=false was not applied")
	}
	configFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configFile), "enabled: false") {
		t.Fatalf("first-run I2P setting was not persisted: %s", configFile)
	}
	t.Setenv("I2P_ENABLED", "true")
	second, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if second.I2PEnabled {
		t.Fatal("I2P_ENABLED overrode persisted configuration after first run")
	}

	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("i2p:\n  enabled: yes\n  expose: true\n  binary: /usr/bin/i2pd\n  sam_address: 127.0.0.1:7656\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configured, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !configured.I2PEnabled || !configured.I2PExpose || configured.I2PBinary != "/usr/bin/i2pd" || configured.I2PSAMAddress != "127.0.0.1:7656" {
		t.Fatalf("loaded I2P config = enabled:%t expose:%t binary:%q SAM:%q", configured.I2PEnabled, configured.I2PExpose, configured.I2PBinary, configured.I2PSAMAddress)
	}
}

func TestPIDFileFlagOverridesEnvironment(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("PID_FILE", "/tmp/casanon-env.pid")
	flagPath := filepath.Join(t.TempDir(), "casanon-flag.pid")
	cfg, err := Load([]string{"--config", configDir, "--pid", flagPath}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PIDFile != flagPath {
		t.Fatalf("PID file = %q, want CLI path %q", cfg.PIDFile, flagPath)
	}

	envCfg, err := Load([]string{"--config", configDir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if envCfg.PIDFile != "/tmp/casanon-env.pid" {
		t.Fatalf("PID file = %q, want PID_FILE value", envCfg.PIDFile)
	}
}

func TestLoadGeneratesAndPersistsOperatorToken(t *testing.T) {
	dir := t.TempDir()
	first, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.OperatorToken, "adm_") || len(first.OperatorToken) != 36 {
		t.Error("generated operator token does not have the required prefix and length")
	}
	if !first.OperatorTokenGenerated {
		t.Error("first load did not report newly generated operator token")
	}
	second, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if second.OperatorToken != first.OperatorToken {
		t.Error("operator token changed between starts")
	}
	if second.OperatorTokenGenerated {
		t.Error("existing operator token was reported as newly generated")
	}
	contents, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), first.OperatorToken) {
		t.Error("operator token was not persisted in secrets.yml")
	}
}

func TestRegenerateOperatorTokenPersistsPrivateSecret(t *testing.T) {
	dir := t.TempDir()
	initial, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	regenerated, err := RegenerateOperatorToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if regenerated == initial.OperatorToken || !validOperatorToken(regenerated) {
		t.Fatal("regenerated operator token was unchanged or invalid")
	}
	reloaded, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil || reloaded.OperatorToken != regenerated {
		t.Fatalf("reloaded operator token differs from regenerated value: err=%v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file mode = %v", info.Mode().Perm())
	}
}

func TestSaveMetricsTokenGeneratesAndPersistsPrivateSecret(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := writePrivateFile(secretsPath, []byte("# Credentials\n")); err != nil {
		t.Fatal(err)
	}
	token, err := SaveMetricsToken(dir, "prometheus", "")
	if err != nil {
		t.Fatal(err)
	}
	if !validMetricsToken(token) {
		t.Fatalf("generated metrics token has invalid format: %q", token)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), token) {
		t.Fatal("generated metrics token was not persisted")
	}
	info, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", info.Mode().Perm())
	}
	if _, err := SaveMetricsToken(dir, "unknown", ""); err == nil {
		t.Fatal("unsupported metrics service was accepted")
	}
	if _, err := SaveMetricsToken(dir, "grafana", "invalid"); err == nil {
		t.Fatal("invalid metrics token was accepted")
	}
}

func TestSaveLokiStatusTokenPreservesPushCredential(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yml")
	if err := writePrivateFile(path, []byte("metrics:\n  loki:\n    token:\n      push: push-credential\n")); err != nil {
		t.Fatal(err)
	}
	statusToken := "mtr_0123456789abcdefghijklmnopqrstuv"
	got, err := SaveMetricsToken(dir, "loki", statusToken)
	if err != nil || got != statusToken {
		t.Fatalf("save Loki status token = %q, %v", got, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"push: push-credential", "pull: " + statusToken} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("secrets.yml does not preserve %q: %s", expected, contents)
		}
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetricsLokiToken != statusToken {
		t.Fatalf("loaded Loki status token = %q, want saved token", cfg.MetricsLokiToken)
	}
}

func TestLoadLokiDeliverySettingsAndSecretValues(t *testing.T) {
	dir := t.TempDir()
	if err := writePrivateFile(filepath.Join(dir, "server.yml"), []byte("metrics:\n  loki:\n    enabled: true\n    debug: true\n    url: https://logs.example.test/loki/api/v1/push\n    tenant: tenant-a\n    environment: production\n")); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(filepath.Join(dir, "secrets.yml"), []byte("metrics:\n  loki:\n    token:\n      push: push-secret\n    username: loki-user\n    password: loki-password\n")); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MetricsLokiEnabled || !cfg.MetricsLokiDebug || cfg.MetricsLokiURL != "https://logs.example.test/loki/api/v1/push" || cfg.MetricsLokiTenant != "tenant-a" || cfg.MetricsLokiEnvironment != "production" || cfg.MetricsLokiPushToken != "push-secret" || cfg.MetricsLokiUsername != "loki-user" || cfg.MetricsLokiPassword != "loki-password" {
		t.Fatalf("loaded Loki settings = %+v", cfg)
	}
	secrets, err := ReadSecretValues(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"push-secret", "loki-user", "loki-password"} {
		if !strings.Contains(strings.Join(secrets, "\n"), secret) {
			t.Errorf("secret list does not contain %q", secret)
		}
	}
}

func TestLoadRemoteSyslogSettings(t *testing.T) {
	dir := t.TempDir()
	contents := "log:\n  syslog:\n    enabled: true\n    forward_debug: true\n    address: logs.example.test:6515\n    transport: tls\n    app_name: casanon-edge\n    facility: local2\n    tls_verify_peer: true\n    tls_ca_file: collector-ca.pem\n    tls_client_cert_file: client.pem\n    tls_client_key_file: client-key.pem\n"
	if err := writePrivateFile(filepath.Join(dir, "server.yml"), []byte(contents)); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{ProjectName: "casanon"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SyslogEnabled || !cfg.SyslogForwardDebug || cfg.SyslogAddress != "logs.example.test:6515" || cfg.SyslogTransport != "tls" || cfg.SyslogAppName != "casanon-edge" || cfg.SyslogFacility != "local2" || !cfg.SyslogTLSVerifyPeer || cfg.SyslogTLSCAFile != "collector-ca.pem" || cfg.SyslogTLSClientCertFile != "client.pem" || cfg.SyslogTLSClientKeyFile != "client-key.pem" {
		t.Fatalf("loaded remote syslog settings = %+v", cfg)
	}
}

func TestLoadDisablesMalformedOperatorToken(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  token: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OperatorToken != "" || !cfg.OperatorTokenInvalid {
		t.Error("malformed operator token was not disabled and reported invalid")
	}
	contents, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "token: invalid") {
		t.Error("malformed operator token was unexpectedly replaced")
	}
}

func TestLoadDoesNotReplaceUnreadableSecretsFile(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	contents := []byte("server: [malformed\n")
	if err := os.WriteFile(secretsPath, contents, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SecretsUnreadable || cfg.OperatorToken != "" || cfg.OperatorTokenGenerated {
		t.Error("unreadable secrets did not fail closed without token generation")
	}
	after, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(contents) {
		t.Error("unreadable secrets file was modified")
	}
}

func TestLoadIgnoresOperatorTokenOutsideSecretsFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OperatorToken == "adm_0123456789abcdefghijklmnopqrstuv" || !cfg.OperatorTokenGenerated {
		t.Error("operator token was accepted from server.yml instead of secrets.yml")
	}
}

func TestLoadRequestLimitsAndInvalidDropInFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\nlimit:\n  max_active_requests: 24\n  max_body_size: 30MB\n  read_timeout: 15s\n  write_timeout: 20s\n  idle_timeout: 2m\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropin := "limit:\n  max_active_requests: 0\n  max_body_size: invalid\n  read_timeout: 0s\n  write_timeout: 35s\n  idle_timeout: -1s\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "20-limits.yml"), []byte(dropin), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxActiveRequests != 24 || cfg.MaxBodySize != 30_000_000 {
		t.Fatalf("request limits = (%d, %d), want (24, 30000000)", cfg.MaxActiveRequests, cfg.MaxBodySize)
	}
	if cfg.ReadTimeout != 15*time.Second || cfg.WriteTimeout != 35*time.Second || cfg.IdleTimeout != 2*time.Minute {
		t.Fatalf("timeouts = (%s, %s, %s), want (15s, 35s, 2m)", cfg.ReadTimeout, cfg.WriteTimeout, cfg.IdleTimeout)
	}
}

func TestLoadSchedulerSettings(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nscheduler:\n  timezone: Europe/London\n  catch_up_window: 2h\n  database_check:\n    schedule: '@every 2m'\n    enabled: false\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SchedulerTimezone != "Europe/London" || cfg.SchedulerCatchUpWindow != 2*time.Hour {
		t.Fatalf("scheduler settings = (%q, %s)", cfg.SchedulerTimezone, cfg.SchedulerCatchUpWindow)
	}
	if cfg.SchedulerSchedules["database_check"] != "@every 2m" {
		t.Fatalf("database_check schedule = %q", cfg.SchedulerSchedules["database_check"])
	}
	if enabled, exists := cfg.SchedulerEnabled["database_check"]; !exists || enabled {
		t.Fatalf("database_check enabled setting = %t, exists = %t", enabled, exists)
	}
	if !cfg.SchedulerRetryOnFail["geoip_update"] || cfg.SchedulerRetryDelay["geoip_update"] != time.Hour || !cfg.SchedulerRetryOnFail["cve_update"] || cfg.SchedulerRetryDelay["cve_update"] != 5*time.Minute {
		t.Fatalf("built-in retry defaults = (%t, %s; %t, %s)", cfg.SchedulerRetryOnFail["geoip_update"], cfg.SchedulerRetryDelay["geoip_update"], cfg.SchedulerRetryOnFail["cve_update"], cfg.SchedulerRetryDelay["cve_update"])
	}
}

func TestLoadTrustedProxyLayerValidationAndFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\nproxy:\n  trusted:\n    - 203.0.113.10\n    - LB.Internal.Example.\n  ip_header: X-Client-Address\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropin := "proxy:\n  trusted:\n    - 198.51.100.0/24\n    - invalid proxy host\n  ip_header: 'bad header'\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "20-proxy.yml"), []byte(dropin), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.TrustedProxies, ",") != "203.0.113.10,lb.internal.example" {
		t.Fatalf("invalid trusted-proxy drop-in did not preserve lower layer: %#v", cfg.TrustedProxies)
	}
	if cfg.ProxyIPHeader != "x-client-address" {
		t.Fatalf("proxy.ip_header = %q, want x-client-address", cfg.ProxyIPHeader)
	}
	if !validTrustedProxyDNSName("lb.internal.example") || validTrustedProxyDNSName("bad_name.example") || validTrustedProxyDNSName("proxy..example") {
		t.Fatal("trusted-proxy DNS name validation accepted or rejected the wrong names")
	}
}

func TestProxyIPHeaderAcceptsHTTPTokenNames(t *testing.T) {
	if !validProxyIPHeader("X-Client-Address") || !validProxyIPHeader("auto") {
		t.Fatal("valid custom HTTP header name was rejected")
	}
	for _, value := range []string{"", "bad header", "bad/name", strings.Repeat("a", 65)} {
		if validProxyIPHeader(value) {
			t.Errorf("invalid client IP header %q was accepted", value)
		}
	}
}

func TestLoadAccessLogSettingsAndInvalidDropInFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\nlog:\n  access:\n    type: json\n    file: requests.log\n  custom: '{remote_ip} {method} {path}'\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropin := "log:\n  access:\n    type: invalid\n    file: ../outside.log\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "20-log.yml"), []byte(dropin), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessLogType != "json" || cfg.AccessLogFile != "requests.log" || cfg.AccessLogFormat != "{remote_ip} {method} {path}" {
		t.Fatalf("access log config = %q %q %q", cfg.AccessLogType, cfg.AccessLogFile, cfg.AccessLogFormat)
	}
	if validLogFileName("bad\nname.log") || validLogFileName("bad\\name.log") {
		t.Fatal("access log filename validation accepted a control or path separator")
	}
}

func TestLoadDNSSettingsFallsBackAcrossInvalidDropIn(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\ndns:\n  enabled: true\n  address: 127.0.0.1\n  port: 5353\n  allowed_sources: [192.0.2.0/24]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := "dns:\n  enabled: invalid\n  address: not-an-ip\n  port: invalid\n"
	if err := os.WriteFile(filepath.Join(dropIns, "20-dns.yml"), []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DNSEnabled || cfg.DNSAddress != "127.0.0.1" || cfg.DNSPort != "5353" || len(cfg.DNSAllowedSources) != 1 || cfg.DNSAllowedSources[0] != "192.0.2.0/24" {
		t.Fatalf("DNS settings = enabled %t, address %q, port %q, sources %v", cfg.DNSEnabled, cfg.DNSAddress, cfg.DNSPort, cfg.DNSAllowedSources)
	}
}

func TestLoadIgnoresInvalidDNSSourceRanges(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\ndns:\n  allowed_sources: [not-an-ip]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load with invalid DNS source ranges: %v", err)
	}
	if len(cfg.DNSAllowedSources) != 0 {
		t.Fatalf("DNS source ranges = %v, want invalid value ignored", cfg.DNSAllowedSources)
	}
}

func TestLoadSOCKSListenerAndSourceRanges(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nsocks:\n  enabled: false\n  address: 127.0.0.1\n  port: 9051\n  allowed_sources: [192.0.2.0/24]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SOCKSEnabled || cfg.SOCKSAddress != "127.0.0.1" || cfg.SOCKSPort != "9051" || len(cfg.SOCKSAllowedSources) != 1 || cfg.SOCKSAllowedSources[0] != "192.0.2.0/24" {
		t.Fatalf("SOCKS config = enabled %t, address %q, port %q, sources %v", cfg.SOCKSEnabled, cfg.SOCKSAddress, cfg.SOCKSPort, cfg.SOCKSAllowedSources)
	}
}

func TestLoadSOCKSPortEnvironmentOverride(t *testing.T) {
	t.Setenv("SOCKS_PORT", "9052")
	cfg, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SOCKSPort != "9052" {
		t.Fatalf("SOCKS port = %q, want environment override 9052", cfg.SOCKSPort)
	}
}

func TestLoadIgnoresInvalidSOCKSSourceRanges(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nsocks:\n  allowed_sources: [not-an-ip]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load with invalid SOCKS source ranges: %v", err)
	}
	if len(cfg.SOCKSAllowedSources) != 0 {
		t.Fatalf("SOCKS source ranges = %v, want invalid value ignored", cfg.SOCKSAllowedSources)
	}
}

func TestLoadHTTPProxyListenerAndSourceRanges(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nhttp_proxy:\n  enabled: false\n  address: 127.0.0.1\n  port: 3130\n  allowed_sources: [198.51.100.0/24]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPProxyEnabled || cfg.HTTPProxyAddress != "127.0.0.1" || cfg.HTTPProxyPort != "3130" || len(cfg.HTTPProxyAllowedSources) != 1 || cfg.HTTPProxyAllowedSources[0] != "198.51.100.0/24" {
		t.Fatalf("HTTP proxy config = enabled %t, address %q, port %q, sources %v", cfg.HTTPProxyEnabled, cfg.HTTPProxyAddress, cfg.HTTPProxyPort, cfg.HTTPProxyAllowedSources)
	}
}

func TestLoadIgnoresInvalidHTTPProxySourceRanges(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\nhttp_proxy:\n  allowed_sources: [not-an-ip]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load with invalid HTTP proxy source ranges: %v", err)
	}
	if len(cfg.HTTPProxyAllowedSources) != 0 {
		t.Fatalf("HTTP proxy source ranges = %v, want invalid value ignored", cfg.HTTPProxyAllowedSources)
	}
}

func TestInvalidHigherSourceRangeLayerPreservesLowerValue(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\ndns:\n  allowed_sources: [192.0.2.0/24]\nsocks:\n  allowed_sources: [198.51.100.0/24]\nhttp_proxy:\n  allowed_sources: [203.0.113.0/24]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	higher := "dns:\n  allowed_sources: [not-an-ip]\nsocks:\n  allowed_sources: [not-an-ip]\nhttp_proxy:\n  allowed_sources: [not-an-ip]\n"
	if err := os.WriteFile(filepath.Join(dropIns, "20-invalid.yml"), []byte(higher), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load with invalid higher-layer source ranges: %v", err)
	}
	if strings.Join(cfg.DNSAllowedSources, ",") != "192.0.2.0/24" || strings.Join(cfg.SOCKSAllowedSources, ",") != "198.51.100.0/24" || strings.Join(cfg.HTTPProxyAllowedSources, ",") != "203.0.113.0/24" {
		t.Fatalf("source ranges did not fall back to lower layer: DNS=%v SOCKS=%v HTTP=%v", cfg.DNSAllowedSources, cfg.SOCKSAllowedSources, cfg.HTTPProxyAllowedSources)
	}
}

func TestDuplicateConfigurationKeysPreserveLowerLayerValues(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  port: 64001\ndns:\n  port: 5353\n  allowed_sources: [192.0.2.0/24]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	higher := "server:\n  port: 64002\n  port: 64003\ndns:\n  allowed_sources: [198.51.100.0/24]\n  allowed_sources: [203.0.113.0/24]\n"
	if err := os.WriteFile(filepath.Join(dropIns, "20-duplicate.yml"), []byte(higher), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatalf("Load with duplicate configuration keys: %v", err)
	}
	if cfg.Port != "64001" || cfg.DNSPort != "5353" || strings.Join(cfg.DNSAllowedSources, ",") != "192.0.2.0/24" {
		t.Fatalf("effective config did not preserve lower values: server.port=%q dns.port=%q dns.allowed_sources=%v", cfg.Port, cfg.DNSPort, cfg.DNSAllowedSources)
	}
}

func TestLoadHTTPProxyPortEnvironmentOverride(t *testing.T) {
	t.Setenv("HTTP_PROXY_PORT", "3132")
	cfg, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPProxyPort != "3132" {
		t.Fatalf("HTTP proxy port = %q, want environment override 3132", cfg.HTTPProxyPort)
	}
}

func TestLoadDNSPortEnvironmentOverrideAndFlexibleBoolean(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  port: 64001\ndns:\n  enabled: totally\n  address: 127.0.0.1\n  port: 5353\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNS_PORT", "5354")
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DNSEnabled || cfg.DNSPort != "5354" {
		t.Fatalf("DNS config = enabled %t, port %q; want enabled true, port 5354", cfg.DNSEnabled, cfg.DNSPort)
	}
}

func TestMergeConfigIgnoresUnknownDNSKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("dns:\n  enabled: true\n  unknown: unexpected\n"), 0600); err != nil {
		t.Fatal(err)
	}
	merged := make(map[string]any)
	if err := mergeConfigFile(merged, path); err != nil {
		t.Fatal(err)
	}
	dnsConfig, ok := merged["dns"].(map[string]any)
	if !ok || len(dnsConfig) != 1 || dnsConfig["enabled"] != true {
		t.Fatalf("DNS settings after unknown key: %#v", merged["dns"])
	}
}

func TestMergeConfigUsesClosedKeyCatalogueAndPreservesDynamicKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "mystery:\n  enabled: true\nserver:\n  port: 64001\n  listen: 127.0.0.1\ndns:\n  enabled: true\n  typo: true\ncontact:\n  general:\n    webhooks_custom: https://hooks.example.test/incoming\nbranding:\n  content:\n    legal:\n      body: Legal notice\n      format: markdown\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previousLogger)

	merged := make(map[string]any)
	if err := mergeConfigFile(merged, path); err != nil {
		t.Fatalf("merge configuration: %v", err)
	}
	if got := settingValue(merged, "server.port"); scalarString(got) != "64001" {
		t.Fatalf("server.port = %#v, want 64001", got)
	}
	for _, key := range []string{"mystery.enabled", "server.listen", "dns.typo"} {
		if got := settingValue(merged, key); got != nil {
			t.Errorf("unknown key %q survived merge: %#v", key, got)
		}
	}
	for _, key := range []string{"contact.general.webhooks_custom", "branding.content.legal.body", "branding.content.legal.format"} {
		if got := settingValue(merged, key); got == nil {
			t.Errorf("documented dynamic key %q was not retained", key)
		}
	}
	output := logs.String()
	if strings.Count(output, "unknown configuration key ignored") != 3 {
		t.Fatalf("unknown-key warning count = %d, want 3; logs: %s", strings.Count(output, "unknown configuration key ignored"), output)
	}
	for _, want := range []string{path, "key=mystery", "key=server.listen", "key=dns.typo"} {
		if !strings.Contains(output, want) {
			t.Errorf("unknown-key warning does not contain %q: %s", want, output)
		}
	}
}

func TestParseSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{value: "10MB", want: 10_000_000},
		{value: "1GiB", want: 1 << 30},
		{value: "2kb", want: 2000},
	} {
		got, err := parseSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	for _, value := range []string{"", "0MB", "10", "10XB", "999999999999999999999TB"} {
		if _, err := parseSize(value); err == nil {
			t.Errorf("parseSize(%q) succeeded, want an error", value)
		}
	}
}

func TestLoadDefaultRequestLimits(t *testing.T) {
	cfg, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxActiveRequests < 32 || cfg.MaxActiveRequests > 4096 {
		t.Errorf("default max_active_requests = %d, outside [32, 4096]", cfg.MaxActiveRequests)
	}
	if cfg.MaxBodySize != 10<<20 || cfg.ReadTimeout != 30*time.Second || cfg.WriteTimeout != 30*time.Second || cfg.IdleTimeout != 120*time.Second {
		t.Errorf("request defaults = (%d, %s, %s, %s)", cfg.MaxBodySize, cfg.ReadTimeout, cfg.WriteTimeout, cfg.IdleTimeout)
	}
}

func TestHostnameOrEmptyNeverUsesLocalhost(t *testing.T) {
	if got := hostnameOrEmpty("", errors.New("hostname unavailable")); got != "" {
		t.Fatalf("hostnameOrEmpty with error = %q, want empty", got)
	}
	if got := hostnameOrEmpty("  ", nil); got != "" {
		t.Fatalf("hostnameOrEmpty with blank hostname = %q, want empty", got)
	}
	if got := hostnameOrEmpty(" node.example.test ", nil); got != "node.example.test" {
		t.Fatalf("hostnameOrEmpty = %q, want trimmed hostname", got)
	}
}

func TestLoadPreservesDefaultPaths(t *testing.T) {
	cfg, err := Load([]string{"--config", t.TempDir()}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"config": cfg.ConfigDir,
		"data":   cfg.DataDir,
		"cache":  cfg.CacheDir,
		"log":    cfg.LogDir,
		"backup": cfg.BackupDir,
	} {
		if path == "" {
			t.Errorf("default %s path is empty", name)
		}
	}
}

func TestDropInOverridesBaseAndFlagOverridesDropIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  mode: production\n  port: 64001\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropin := "server:\n  mode: development\n  port: 64002\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "10-mode.yml"), []byte(dropin), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", dir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "development" || cfg.Port != "64002" {
		t.Fatalf("drop-in config = mode %q, port %q", cfg.Mode, cfg.Port)
	}
	flagged, err := Load([]string{"--config", dir, "--mode", "debug"}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if flagged.Mode != "debug" {
		t.Fatalf("flag mode = %q, want debug", flagged.Mode)
	}
}

func TestParseBool(t *testing.T) {
	truthy := []string{"1", "y", "t", "yes", "true", "on", "ok", "enable", "enabled", "yep", "yup", "yeah", "aye", "si", "oui", "da", "hai", "affirmative", "accept", "allow", "grant", "sure", "totally"}
	for _, value := range truthy {
		parsed, err := ParseBool(value, false)
		if err != nil || !parsed || !IsTruthy(value) {
			t.Errorf("ParseBool(%q) = %v, %v; want true, nil", value, parsed, err)
		}
	}
	falsy := []string{"0", "n", "f", "no", "false", "off", "disable", "disabled", "nope", "nah", "nay", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway"}
	for _, value := range falsy {
		parsed, err := ParseBool(value, true)
		if err != nil || parsed || !IsFalsy(value) {
			t.Errorf("ParseBool(%q) = %v, %v; want false, nil", value, parsed, err)
		}
	}
	if parsed, err := ParseBool("  ", true); err != nil || !parsed {
		t.Errorf("ParseBool(empty, true) = %v, %v; want true, nil", parsed, err)
	}
	if parsed, err := ParseBool(" YeS ", false); err != nil || !parsed {
		t.Errorf("ParseBool(case-insensitive) = %v, %v; want true, nil", parsed, err)
	}
	if parsed, err := ParseBool("perhaps", false); err == nil || parsed {
		t.Errorf("ParseBool(invalid) = %v, %v; want false and an error", parsed, err)
	}
	if ParseBoolOrDefault("test.invalid", "perhaps", true) != true {
		t.Fatal("ParseBoolOrDefault did not preserve the lower-layer value")
	}
}

func TestBuildDate(t *testing.T) {
	if got := buildDate("1767225600"); got != "2026-01-01T00:00:00Z" {
		t.Fatalf("buildDate() = %q", got)
	}
	if got := buildDate("invalid"); got != "N/A" {
		t.Fatalf("invalid buildDate() = %q", got)
	}
}

func TestConfigHelpersAndLayerMerge(t *testing.T) {
	destination := map[string]any{"server": map[string]any{"port": "64001", "mode": "production"}, "items": []any{"old"}}
	mergeMaps(destination, map[string]any{"server": map[string]any{"mode": "development"}, "items": []any{"new"}})
	server, _ := destination["server"].(map[string]any)
	if server["port"] != "64001" || server["mode"] != "development" {
		t.Fatalf("merged server values = %#v", server)
	}
	if got := destination["items"].([]any)[0]; got != "new" {
		t.Fatalf("merged list value = %v, want replacement", got)
	}
	if !validPort("65535") || validPort("0") || validPort("65536") || validPort("not-a-port") {
		t.Fatal("port validation did not enforce the valid range")
	}
	if !validListenAddress("[::]") || validListenAddress("localhost") || !validAdminPath("private-admin") || validAdminPath("api") || validAdminPath("preferences") || validAdminPath("help") || validAdminPath("metrics") || !validBaseURL("/gateway/v2") || validBaseURL("/../admin") {
		t.Fatal("listen address or path validation accepted an invalid value")
	}
	if !flagWasSetName([]string{"--mode=debug"}, "mode") || flagWasSetName([]string{"--debug"}, "mode") {
		t.Fatal("flag detection returned an incorrect result")
	}
	if command, ok := commandHelp([]string{"--shell", "--help"}, "shell"); !ok || command != "shell" {
		t.Fatalf("commandHelp() = %q, %t", command, ok)
	}
	if command, ok := commandHelp([]string{"--maintenance", "config", "help"}, "maintenance"); !ok || command != "maintenance" {
		t.Fatalf("nested commandHelp() = %q, %t", command, ok)
	}
	if scalarString(64000) != "64000" || stringValue(64000) != "" {
		t.Fatal("YAML scalar conversions are incorrect")
	}
}

func TestPrivateFileHelpersAndPortPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("# preserve this comment\nserver:\n  mode: production\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivateFile(path); err != nil {
		t.Fatal(err)
	}
	if err := setDefaultPort(path, "64042"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "preserve this comment") || !strings.Contains(string(data), "port: \"64042\"") {
		t.Fatalf("port update lost comments or value: %s", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("updated config permissions = %v, err=%v", info, err)
	}
	if err := writePrivateFile(filepath.Join(dir, "secrets.yml"), []byte("secret: value\n")); err != nil {
		t.Fatal(err)
	}
}

func TestApplyFileConfigAndDefaultPaths(t *testing.T) {
	cfg := ServerConfig{Address: "[::]", Mode: "production", BaseURL: "/", AdminPath: "administration"}
	values := map[string]any{
		"server": map[string]any{"address": "127.0.0.1", "port": 64080, "mode": "development", "baseurl": "/gateway", "admin_path": "private-admin"},
		"data":   map[string]any{"dir": "/srv/casanon"},
	}
	applyFileConfig(&cfg, values, nil)
	if cfg.Address != "127.0.0.1" || cfg.Port != "64080" || cfg.Mode != "development" || cfg.BaseURL != "/gateway" || cfg.AdminPath != "private-admin" || cfg.DataDir != "/srv/casanon" {
		t.Fatalf("file config was not applied: %+v", cfg)
	}
	paths, err := defaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if paths.Config == "" || paths.Data == "" || paths.Cache == "" || paths.Log == "" || paths.Backup == "" {
		t.Fatalf("default paths are incomplete: %+v", paths)
	}
}

func TestDefaultPathsDistinguishApplicationAndSystemContainers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("container path distinction applies to Linux")
	}
	applicationPaths, err := defaultPathsFor(true)
	if err != nil {
		t.Fatal(err)
	}
	if applicationPaths.Config != "/config/casanon" || applicationPaths.Data != "/data/casanon" {
		t.Fatalf("application container paths = %+v", applicationPaths)
	}
	systemPaths, err := defaultPathsFor(false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(systemPaths.Config, "/config/") || strings.HasPrefix(systemPaths.Data, "/data/") {
		t.Fatalf("system container received application container paths: %+v", systemPaths)
	}
}

func TestMaintenanceRestoreAcceptsOptionalArchiveAndConfirmation(t *testing.T) {
	configDir := t.TempDir()
	for _, test := range []struct {
		name        string
		args        []string
		wantFile    string
		wantConfirm string
		wantError   bool
	}{
		{
			name:        "newest full backup",
			args:        []string{"--config", configDir, "--maintenance", "restore", "--confirm", "RESTORE"},
			wantConfirm: "RESTORE",
		},
		{
			name:        "named archive",
			args:        []string{"--config", configDir, "--maintenance", "restore", "--confirm", "RESTORE", "backup.tar.gz"},
			wantFile:    "backup.tar.gz",
			wantConfirm: "RESTORE",
		},
		{
			name:      "multiple archive arguments",
			args:      []string{"--config", configDir, "--maintenance", "restore", "one.tar.gz", "two.tar.gz"},
			wantError: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Load(test.args, BuildInfo{})
			if (err != nil) != test.wantError {
				t.Fatalf("Load() error = %v, wantError %t", err, test.wantError)
			}
			if err != nil {
				return
			}
			if cfg.Maintenance != "restore" || cfg.MaintenanceFile != test.wantFile || cfg.Confirm != test.wantConfirm {
				t.Fatalf("restore command fields = (%q, %q, %q), want (restore, %q, %q)", cfg.Maintenance, cfg.MaintenanceFile, cfg.Confirm, test.wantFile, test.wantConfirm)
			}
		})
	}
}
