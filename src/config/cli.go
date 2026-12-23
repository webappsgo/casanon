package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/common/clihelp"
	"github.com/webappsgo/casanon/src/geoip"
)

var ErrUsage = errors.New("usage error")

type BuildInfo struct {
	Version      string
	CommitID     string
	BuildEpoch   string
	BuildDate    string
	OfficialSite string
	ProjectName  string
	ProjectOrg   string
	InternalName string
}

type ServerConfig struct {
	BinaryName                   string
	ProjectName                  string
	ProjectOrg                   string
	InternalName                 string
	Version                      string
	CommitID                     string
	BuildEpoch                   string
	BuildDate                    string
	OfficialSite                 string
	ConfigDir                    string
	DataDir                      string
	DatabaseDir                  string
	CacheDir                     string
	LogDir                       string
	TorInstalled                 bool
	TorEnabled                   bool
	TorBinary                    string
	TorContactEmail              string
	TorExpose                    bool
	TorUseNetwork                bool
	TorAllowUserPreference       bool
	I2PEnabled                   bool
	I2PExpose                    bool
	I2PBinary                    string
	I2PSAMAddress                string
	CLIMinVersion                string
	BackupDir                    string
	TrustedProxies               []string
	SecurityAllowlist            []allowlist.Entry
	Blocklists                   BlocklistSettings
	ProxyIPHeader                string
	AccessLogType                string
	AccessLogFile                string
	AccessLogFormat              string
	PIDFile                      string
	PIDEnabled                   bool
	SettingsArgs                 []string
	Address                      string
	Port                         string
	DNSEnabled                   bool
	DNSAddress                   string
	DNSPort                      string
	DNSAllowedSources            []string
	SOCKSAddress                 string
	SOCKSEnabled                 bool
	SOCKSPort                    string
	SOCKSAllowedSources          []string
	HTTPProxyAddress             string
	HTTPProxyEnabled             bool
	HTTPProxyPort                string
	HTTPProxyAllowedSources      []string
	FQDN                         string
	SecurityPolicy               string
	BaseURL                      string
	AdminPath                    string
	OperatorToken                string
	OperatorTokenGenerated       bool
	OperatorTokenInvalid         bool
	SecretsUnreadable            bool
	Mode                         string
	Color                        string
	Language                     string
	ShellCommand                 string
	Service                      string
	CommandHelp                  string
	Maintenance                  string
	MaintenanceFile              string
	Confirm                      string
	Update                       string
	UpdateBranch                 string
	UpdateAutoInstall            bool
	UpdateDeferDays              int
	UpdateCLIMinVersion          string
	UpdateAgentMinVersion        string
	MaxActiveRequests            int
	MaxBodySize                  int64
	ReadTimeout                  time.Duration
	WriteTimeout                 time.Duration
	IdleTimeout                  time.Duration
	SchedulerTimezone            string
	SchedulerCatchUpWindow       time.Duration
	SchedulerSchedules           map[string]string
	SchedulerEnabled             map[string]bool
	SchedulerRetryOnFail         map[string]bool
	SchedulerRetryDelay          map[string]time.Duration
	SchedulerTimeout             map[string]time.Duration
	GeoIPPolicy                  geoip.Policy
	TokenDefaultExpiry           time.Duration
	TokenMaxExpiry               time.Duration
	RobotsAllow                  []string
	RobotsDeny                   []string
	MCPProjectHelp               string
	HelpContent                  string
	WebUIAccent                  string
	ToastPosition                string
	ToastDuration                int
	ToastWarningDuration         int
	RootHealthzEnabled           bool
	MetricsEnabled               bool
	MetricsRootEnabled           bool
	MetricsAllowUnauthenticated  bool
	MetricsIncludeSystem         bool
	MetricsIncludeRuntime        bool
	MetricsPrometheusToken       string
	MetricsGrafanaToken          string
	MetricsLokiToken             string
	MetricsLokiPushToken         string
	MetricsLokiEnabled           bool
	MetricsLokiDebug             bool
	MetricsLokiURL               string
	MetricsLokiTenant            string
	MetricsLokiUsername          string
	MetricsLokiPassword          string
	MetricsLokiEnvironment       string
	SyslogEnabled                bool
	SyslogForwardDebug           bool
	SyslogAddress                string
	SyslogTransport              string
	SyslogAppName                string
	SyslogFacility               string
	SyslogTLSVerifyPeer          bool
	SyslogTLSCAFile              string
	SyslogTLSClientCertFile      string
	SyslogTLSClientKeyFile       string
	SSLEnabled                   bool
	SSLCert                      string
	SSLKey                       string
	SSLMinVersion                string
	SSLLetsEncryptEnabled        bool
	SSLLetsEncryptEmail          string
	SSLLetsEncryptStaging        bool
	SSLLetsEncryptChallenge      string
	SSLLetsEncryptDNSProvider    string
	SSLLetsEncryptDomains        []string
	SMTPHost                     string
	SMTPPort                     int
	SMTPUsername                 string
	SMTPPassword                 string
	SMTPTLS                      string
	SMTPFromName                 string
	SMTPFromEmail                string
	ContactSettings              map[string]any
	ContactEnabled               bool
	ContactCaptcha               string
	ContactCaptchaSiteKey        string
	ContactCaptchaSecretKey      string
	ContactSuccessMessage        string
	SecurityEncryptionKey        []byte
	SecurityEncryptionKeyVersion uint64
	ExternalAuthProviders        map[string]auth.ProviderFamily
	MetricsDurationBuckets       []float64
	MetricsSizeBuckets           []float64
	CORSPolicy                   string
	Daemon                       bool
	Debug                        bool
	Status                       bool
	ShowHelp                     bool
	ShowVersion                  bool
	Exit                         bool
	ExitCode                     int
}

type BlocklistSettings struct {
	Enabled       bool
	AutoUpdate    bool
	Action        string
	RejectMessage string
	LogBlocked    bool
	ExtraSources  []blocklist.Source
}

func Load(args []string, info BuildInfo) (ServerConfig, error) {
	settingsArgs := append([]string(nil), args...)
	name := filepath.Base(os.Args[0])
	fqdn, err := os.Hostname()
	fqdn = hostnameOrEmpty(fqdn, err)
	if fqdn == "" {
		slog.Warn("FQDN could not be resolved; URL generation will wait for a request host")
	}
	cfg := ServerConfig{
		BinaryName: name, ProjectName: info.ProjectName, ProjectOrg: info.ProjectOrg, InternalName: info.InternalName, Version: info.Version, CommitID: info.CommitID,
		BuildEpoch: info.BuildEpoch, BuildDate: buildDate(info.BuildEpoch), OfficialSite: info.OfficialSite,
		Address: "[::]", BaseURL: "/", AdminPath: "administration", Mode: "production", Color: "auto", PIDEnabled: true, FQDN: fqdn, CORSPolicy: "*",
		Blocklists: BlocklistSettings{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true, ExtraSources: []blocklist.Source{}},
		DNSEnabled: true, DNSAddress: "[::]", DNSPort: "53",
		SOCKSAddress: "[::]", SOCKSEnabled: true, SOCKSPort: "9050",
		HTTPProxyAddress: "[::]", HTTPProxyEnabled: true, HTTPProxyPort: "3128",
		TorEnabled: true, TorAllowUserPreference: true, I2PEnabled: IsApplicationContainer(),
		MaxActiveRequests: defaultMaxActiveRequests(), MaxBodySize: 10 << 20,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
		SchedulerTimezone: "America/New_York", SchedulerCatchUpWindow: time.Hour,
		TokenMaxExpiry: 365 * 24 * time.Hour,
		MetricsEnabled: true, MetricsRootEnabled: true, MetricsIncludeSystem: true,
		MetricsIncludeRuntime: true,
		SSLMinVersion:         "TLS1.2", SSLLetsEncryptChallenge: "http-01", SSLLetsEncryptDomains: []string{},
		SMTPPort: 587, SMTPTLS: "auto",
		ContactSettings: map[string]any{}, ContactEnabled: true, ContactCaptcha: "simple",
		ContactSuccessMessage: "Thank you for your message. We'll respond soon.",
		ToastPosition:         "top-right", ToastDuration: 3, ToastWarningDuration: 5,
		MetricsDurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		MetricsSizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
		AccessLogType:          "apache", AccessLogFile: "access.log",
		SyslogTransport: "udp", SyslogAppName: info.ProjectName, SyslogFacility: "user", SyslogTLSVerifyPeer: true,
		SchedulerSchedules: map[string]string{}, SchedulerEnabled: map[string]bool{},
		SchedulerRetryOnFail: map[string]bool{"geoip_update": true, "blocklist_update": true, "cve_update": true},
		SchedulerRetryDelay:  map[string]time.Duration{"geoip_update": time.Hour, "blocklist_update": time.Hour, "cve_update": 5 * time.Minute},
		SchedulerTimeout:     map[string]time.Duration{},
		GeoIPPolicy:          geoip.DefaultPolicy(),
	}
	if cfg.ProjectName == "" {
		cfg.ProjectName = "casanon"
	}
	if cfg.SyslogAppName == "" {
		cfg.SyslogAppName = cfg.ProjectName
	}
	if cfg.ProjectOrg == "" {
		cfg.ProjectOrg = "webappsgo"
	}
	if cfg.InternalName == "" {
		cfg.InternalName = "casanon"
	}
	cfg.SettingsArgs = settingsArgs
	if len(args) == 1 && args[0] == "help" {
		printHelp(os.Stdout, name)
		cfg.ShowHelp = true
		cfg.Exit = true
		return cfg, nil
	}
	paths, pathErr := defaultPaths()
	if pathErr != nil {
		return cfg, fmt.Errorf("resolve default paths: %w", pathErr)
	}
	cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir = paths.Config, paths.Data, paths.Cache, paths.Log, paths.Backup
	if command, found := commandHelp(args, "shell", "service", "maintenance", "update"); found {
		if command == "service" {
			cfg.CommandHelp = command
		} else {
			printCommandHelp(os.Stdout, name, command)
		}
		cfg.Exit = true
		return cfg, nil
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&cfg.ShowHelp, "help", false, "Show help")
	fs.BoolVar(&cfg.ShowHelp, "h", false, "Show help")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Show version")
	fs.BoolVar(&cfg.ShowVersion, "v", false, "Show version")
	fs.BoolVar(&cfg.Status, "status", false, "Show server status and health")
	fs.StringVar(&cfg.ConfigDir, "config", cfg.ConfigDir, "Configuration directory")
	fs.StringVar(&cfg.DataDir, "data", cfg.DataDir, "Data directory")
	fs.StringVar(&cfg.CacheDir, "cache", cfg.CacheDir, "Cache directory")
	fs.StringVar(&cfg.LogDir, "log", cfg.LogDir, "Log directory")
	fs.StringVar(&cfg.BackupDir, "backup", cfg.BackupDir, "Backup directory")
	fs.StringVar(&cfg.PIDFile, "pid", "", "PID file path")
	fs.StringVar(&cfg.Address, "address", "[::]", "Listen address")
	fs.StringVar(&cfg.Port, "port", "", "Listen port")
	fs.StringVar(&cfg.BaseURL, "baseurl", "/", "URL path prefix")
	fs.StringVar(&cfg.Mode, "mode", "production", "Application mode")
	fs.StringVar(&cfg.Color, "color", "auto", "Color output: auto, on, off")
	fs.StringVar(&cfg.Language, "lang", "", "Language for output")
	fs.StringVar(&cfg.ShellCommand, "shell", "", "Shell integration command")
	fs.StringVar(&cfg.Service, "service", "", "Service management command")
	fs.StringVar(&cfg.Maintenance, "maintenance", "", "Maintenance command")
	fs.StringVar(&cfg.Confirm, "confirm", "", "Typed confirmation for a sensitive command")
	args = normalizeUpdateArgs(args)
	fs.StringVar(&cfg.Update, "update", "", "Update command")
	fs.BoolVar(&cfg.Daemon, "daemon", false, "Run as a background daemon")
	fs.BoolVar(&cfg.Debug, "debug", false, "Enable debug features")
	fs.Usage = func() { printHelp(os.Stdout, name) }
	if err := fs.Parse(args); err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if cfg.Maintenance == "restore" && fs.NArg() <= 1 {
		if fs.NArg() == 1 {
			cfg.MaintenanceFile = fs.Arg(0)
		}
	} else if fs.NArg() != 0 {
		return cfg, fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}
	if cfg.ShowHelp {
		printHelp(os.Stdout, name)
		cfg.Exit = true
		return cfg, nil
	}
	if cfg.ShowVersion {
		_, _ = fmt.Fprintf(os.Stdout, "%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n", name, cfg.Version, cfg.CommitID, buildDate(cfg.BuildEpoch), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		cfg.Exit = true
		return cfg, nil
	}
	if cfg.Mode == "" {
		cfg.Mode = "production"
	}
	modeFlagSet := flagWasSet(fs, "mode")
	if modeFlagSet && !validMode(cfg.Mode) {
		slog.Warn("invalid --mode value ignored", "key", "server.mode", "default", "production")
		cfg.Mode = ""
		modeFlagSet = false
	}
	if !modeFlagSet {
		if value := os.Getenv("MODE"); value != "" {
			if validMode(value) {
				cfg.Mode = normalizeMode(value)
			} else {
				slog.Warn("invalid MODE environment variable ignored", "key", "MODE", "default", "production")
				cfg.Mode = ""
			}
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = "production"
	}
	if value := os.Getenv("LISTEN"); value != "" && !flagWasSet(fs, "address") {
		cfg.Address = value
	}
	if value := os.Getenv("PORT"); value != "" && !flagWasSet(fs, "port") {
		cfg.Port = value
	}
	if value := os.Getenv("DEBUG"); value != "" && !flagWasSet(fs, "debug") {
		cfg.Debug = ParseBoolOrDefault("DEBUG", value, false)
	}
	if value := os.Getenv("CONFIG_DIR"); value != "" && !flagWasSet(fs, "config") {
		cfg.ConfigDir = value
	}
	if value := os.Getenv("DATA_DIR"); value != "" && !flagWasSet(fs, "data") {
		cfg.DataDir = value
	}
	if value := os.Getenv("CACHE_DIR"); value != "" && !flagWasSet(fs, "cache") {
		cfg.CacheDir = value
	}
	if value := os.Getenv("LOG_DIR"); value != "" && !flagWasSet(fs, "log") {
		cfg.LogDir = value
	}
	if value := os.Getenv("BACKUP_DIR"); value != "" && !flagWasSet(fs, "backup") {
		cfg.BackupDir = value
	}
	if !flagWasSet(fs, "pid") {
		cfg.PIDFile = os.Getenv("PID_FILE")
	}
	if err := normalizeDirectoryPaths(&cfg); err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if cfg.PIDFile == "" && runtime.GOOS != "windows" && !IsContainer() {
		if isPrivileged() {
			cfg.PIDFile = filepath.Join("/var/run", "webappsgo", "casanon", "casanon.pid")
		} else {
			cfg.PIDFile = filepath.Join(cfg.DataDir, "casanon.pid")
		}
	}
	if err := loadFiles(&cfg, args); err != nil {
		return cfg, err
	}
	cfg.DatabaseDir = filepath.Join(cfg.DataDir, "db")
	if value := os.Getenv("DATABASE_DIR"); value != "" {
		cfg.DatabaseDir = value
	}
	databaseDir, err := SafeDirPath(cfg.DatabaseDir)
	if err != nil {
		return cfg, fmt.Errorf("invalid DATABASE_DIR path: %w", err)
	}
	cfg.DatabaseDir = databaseDir
	if value := os.Getenv("DNS_PORT"); value != "" {
		if validPort(value) {
			cfg.DNSPort = value
		} else {
			slog.Warn("invalid DNS port environment variable ignored", "key", "DNS_PORT", "default", cfg.DNSPort)
		}
	}
	if value := os.Getenv("SOCKS_PORT"); value != "" {
		if validPort(value) {
			cfg.SOCKSPort = value
		} else {
			slog.Warn("invalid SOCKS port environment variable ignored", "key", "SOCKS_PORT", "default", cfg.SOCKSPort)
		}
	}
	if value := os.Getenv("HTTP_PROXY_PORT"); value != "" {
		if validPort(value) {
			cfg.HTTPProxyPort = value
		} else {
			slog.Warn("invalid HTTP proxy port environment variable ignored", "key", "HTTP_PROXY_PORT", "default", cfg.HTTPProxyPort)
		}
	}
	if !validMode(cfg.Mode) {
		slog.Warn("invalid configured server.mode; using production", "key", "server.mode", "default", "production")
		cfg.Mode = "production"
	} else {
		cfg.Mode = normalizeMode(cfg.Mode)
	}
	if err := validateColor(cfg.Color); err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	return cfg, nil
}

func normalizeUpdateArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg != "--update" && arg != "--maintenance" {
			result = append(result, arg)
			continue
		}
		if arg == "--maintenance" {
			if i+1 >= len(args) || args[i+1] != "update" {
				result = append(result, arg)
				continue
			}
			i++
		}
		command := "yes"
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			command = args[i+1]
			i++
			if command == "branch" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				command += " " + args[i+1]
				i++
			}
		}
		result = append(result, "--update="+command)
	}
	return result
}

func normalizeDirectoryPaths(cfg *ServerConfig) error {
	for _, setting := range []struct {
		name  string
		value *string
	}{
		{name: "config", value: &cfg.ConfigDir},
		{name: "data", value: &cfg.DataDir},
		{name: "cache", value: &cfg.CacheDir},
		{name: "log", value: &cfg.LogDir},
		{name: "backup", value: &cfg.BackupDir},
	} {
		safe, err := SafeDirPath(*setting.value)
		if err != nil {
			return fmt.Errorf("invalid --%s path: %w", setting.name, err)
		}
		*setting.value = safe
	}
	return nil
}

type Paths struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
}

func defaultPaths() (Paths, error) {
	return defaultPathsFor(IsApplicationContainer())
}

func defaultPathsFor(applicationContainer bool) (Paths, error) {
	if runtime.GOOS == "windows" {
		if isPrivileged() {
			root := os.Getenv("ProgramData")
			if root == "" {
				return Paths{}, errors.New("ProgramData is not set")
			}
			base := filepath.Join(root, "webappsgo", "casanon")
			return Paths{Config: base, Data: filepath.Join(base, "data"), Cache: filepath.Join(base, "cache"), Log: filepath.Join(base, "logs"), Backup: filepath.Join(root, "Backups", "webappsgo", "casanon")}, nil
		}
		configRoot := os.Getenv("APPDATA")
		dataRoot := os.Getenv("LOCALAPPDATA")
		if configRoot == "" || dataRoot == "" {
			return Paths{}, errors.New("APPDATA and LOCALAPPDATA must be set")
		}
		return Paths{Config: filepath.Join(configRoot, "webappsgo", "casanon"), Data: filepath.Join(dataRoot, "webappsgo", "casanon"), Cache: filepath.Join(dataRoot, "webappsgo", "casanon", "cache"), Log: filepath.Join(dataRoot, "webappsgo", "casanon", "logs"), Backup: filepath.Join(dataRoot, "Backups", "webappsgo", "casanon")}, nil
	}
	if applicationContainer {
		return Paths{Config: "/config/casanon", Data: "/data/casanon", Cache: "/data/casanon/cache", Log: "/data/log/casanon", Backup: "/data/backups/casanon"}, nil
	}
	if isPrivileged() {
		switch runtime.GOOS {
		case "darwin":
			base := filepath.Join("/Library", "Application Support", "webappsgo", "casanon")
			return Paths{Config: base, Data: filepath.Join(base, "data"), Cache: filepath.Join("/Library", "Caches", "webappsgo", "casanon"), Log: filepath.Join("/Library", "Logs", "webappsgo", "casanon"), Backup: filepath.Join("/Library", "Backups", "webappsgo", "casanon")}, nil
		case "freebsd", "openbsd", "netbsd":
			return Paths{Config: "/usr/local/etc/webappsgo/casanon", Data: "/var/db/webappsgo/casanon", Cache: "/var/cache/webappsgo/casanon", Log: "/var/log/webappsgo/casanon", Backup: "/var/backups/webappsgo/casanon"}, nil
		default:
			return Paths{Config: "/etc/webappsgo/casanon", Data: "/var/lib/webappsgo/casanon", Cache: "/var/cache/webappsgo/casanon", Log: "/var/log/webappsgo/casanon", Backup: "/mnt/Backups/webappsgo/casanon"}, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	if runtime.GOOS == "darwin" {
		base := filepath.Join(home, "Library", "Application Support", "webappsgo", "casanon")
		return Paths{Config: base, Data: base, Cache: filepath.Join(home, "Library", "Caches", "webappsgo", "casanon"), Log: filepath.Join(home, "Library", "Logs", "webappsgo", "casanon"), Backup: filepath.Join(home, "Library", "Backups", "webappsgo", "casanon")}, nil
	}
	base := filepath.Join(home, ".local", "share", "webappsgo", "casanon")
	return Paths{Config: filepath.Join(home, ".config", "webappsgo", "casanon"), Data: base, Cache: filepath.Join(home, ".cache", "webappsgo", "casanon"), Log: filepath.Join(home, ".local", "log", "webappsgo", "casanon"), Backup: filepath.Join(home, ".local", "share", "Backups", "webappsgo", "casanon")}, nil
}

func defaultMaxActiveRequests() int {
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

func IsContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	if _, err := os.Stat("/run/openrc"); err == nil {
		if initName, err := os.ReadFile("/proc/1/comm"); err == nil && strings.EqualFold(strings.TrimSpace(string(initName)), "openrc") {
			return false
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/dev/lxc"); err == nil {
		return true
	}
	return os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

// IsApplicationContainer reports whether the process is running in an app
// container rather than under a host service manager.
func IsApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	if pid1, err := os.ReadFile("/proc/1/comm"); err == nil {
		name := strings.TrimSpace(string(pid1))
		if name == "systemd" || name == "openrc-init" || (name == "init" && pathExists("/run/openrc")) {
			return false
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(item *flag.Flag) {
		if item.Name == name {
			found = true
		}
	})
	return found
}

func commandHelp(args []string, commands ...string) (string, bool) {
	if len(args) > 1 && args[len(args)-1] == "help" {
		for _, argument := range args[:len(args)-1] {
			for _, command := range commands {
				if argument == "--"+command {
					return command, true
				}
			}
		}
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i+1] != "--help" && args[i+1] != "-h" && args[i+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[i] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

func printHelp(w io.Writer, name string) {
	_ = clihelp.Print(w, name+" - Casanon anonymity gateway", name+" [flags]",
		clihelp.Section{Title: "Information", Items: []clihelp.Item{
			{Name: "-h, --help", Description: "Show help"},
			{Name: "-v, --version", Description: "Show version"},
			{Name: "--status", Description: "Show server status and health"},
		}},
		clihelp.Section{Title: "Server configuration", Items: []clihelp.Item{
			{Name: "--mode MODE", Description: "production, development, or debug"},
			{Name: "--config DIR", Description: "Configuration directory"},
			{Name: "--data DIR", Description: "Data directory"},
			{Name: "--cache DIR", Description: "Cache directory"},
			{Name: "--log DIR", Description: "Log directory"},
			{Name: "--backup DIR", Description: "Backup directory"},
			{Name: "--pid FILE", Description: "PID file path"},
			{Name: "--address ADDR", Description: "Listen address"},
			{Name: "--port PORT", Description: "Listen port"},
			{Name: "--baseurl PATH", Description: "URL path prefix"},
			{Name: "--daemon", Description: "Run as a background daemon"},
			{Name: "--debug", Description: "Enable debug features"},
			{Name: "--color MODE", Description: "auto, on, or off"},
			{Name: "--lang CODE", Description: "Language for output"},
		}},
		clihelp.Section{Title: "Commands", Items: []clihelp.Item{
			{Name: "--shell COMMAND", Description: "Shell integration"},
			{Name: "--service COMMAND", Description: "Service management"},
			{Name: "--maintenance COMMAND", Description: "Maintenance operations"},
			{Name: "--update [COMMAND]", Description: "Check or perform updates"},
		}},
	)
}

func printCommandHelp(w io.Writer, name, command string) {
	section := clihelp.Section{Title: strings.ToUpper(command[:1]) + command[1:] + " commands"}
	switch command {
	case "shell":
		section.Items = []clihelp.Item{{Name: "--shell completions [SHELL]", Description: "Print shell completion definitions"}, {Name: "--shell init [SHELL]", Description: "Print shell initialization"}}
	case "service":
		section.Items = []clihelp.Item{{Name: "--service start", Description: "Start the service"}, {Name: "--service restart", Description: "Restart the service"}, {Name: "--service stop", Description: "Stop the service"}, {Name: "--service reload", Description: "Reload service manager configuration"}, {Name: "--service --install", Description: "Install and start the service"}, {Name: "--service --disable", Description: "Stop and disable the service"}, {Name: "--service --uninstall", Description: "Remove the service"}}
	case "maintenance":
		section.Items = []clihelp.Item{{Name: "--maintenance backup", Description: "Manage backups"}, {Name: "--maintenance restore", Description: "Restore a backup"}, {Name: "--maintenance update", Description: "Manage application updates"}, {Name: "--maintenance mode", Description: "Change maintenance mode"}, {Name: "--maintenance setup", Description: "Manage initial setup"}, {Name: "--maintenance config", Description: "Manage configuration"}}
	case "update":
		section.Items = []clihelp.Item{{Name: "--update check", Description: "Check for an available update"}, {Name: "--update yes", Description: "Install the available update"}, {Name: "--update branch CHANNEL", Description: "Select the release channel"}}
	}
	_ = clihelp.Print(w, name, name+" --"+command+" [command]", section)
}

func validMode(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "production", "prod", "development", "dev", "devel", "debug":
		return true
	default:
		return false
	}
}

func normalizeMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "prod":
		return "production"
	case "dev", "devel":
		return "development"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func validateColor(value string) error {
	switch strings.ToLower(value) {
	case "auto", "on", "off", "true", "false", "yes", "no", "1", "0":
		return nil
	default:
		return fmt.Errorf("unknown color mode %q", value)
	}
}

func buildDate(epoch string) string {
	value, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || value <= 0 {
		return "N/A"
	}
	return time.Unix(value, 0).UTC().Format("2006-01-02T15:04:05Z")
}
