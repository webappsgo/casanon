package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/backup"
	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/common/logging"
	"github.com/webappsgo/casanon/src/config"
	resolverdns "github.com/webappsgo/casanon/src/dns"
	"github.com/webappsgo/casanon/src/email"
	"github.com/webappsgo/casanon/src/geoip"
	"github.com/webappsgo/casanon/src/i2p"
	gatewayproxy "github.com/webappsgo/casanon/src/proxy"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/server"
	serverbanner "github.com/webappsgo/casanon/src/server/banner"
	"github.com/webappsgo/casanon/src/service"
	appssl "github.com/webappsgo/casanon/src/ssl"
	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/tor"
	updatepkg "github.com/webappsgo/casanon/src/update"
)

type startupListenerKey struct{}
type startupUpdateAttemptKey struct{}
type startupSetupTokenKey struct{}
type startupDatabaseUnavailableKey struct{}

var consoleLoggerOnce sync.Once

type startupListeners struct {
	main              net.Listener
	https             net.Listener
	dnsPacket         net.PacketConn
	dnsStream         net.Listener
	dnsTLS            net.Listener
	httpProxy         net.Listener
	socks             net.Listener
	certificate       tls.Certificate
	certificateSource string
	certificateLoaded bool
	tlsConfig         *tls.Config
}

func (listeners *startupListeners) close() {
	if listeners.main != nil {
		_ = listeners.main.Close()
	}
	if listeners.https != nil {
		_ = listeners.https.Close()
	}
	if listeners.dnsPacket != nil {
		_ = listeners.dnsPacket.Close()
	}
	if listeners.dnsStream != nil {
		_ = listeners.dnsStream.Close()
	}
	if listeners.dnsTLS != nil {
		_ = listeners.dnsTLS.Close()
	}
	if listeners.httpProxy != nil {
		_ = listeners.httpProxy.Close()
	}
	if listeners.socks != nil {
		_ = listeners.socks.Close()
	}
}

func bindStartupListeners(cfg *config.ServerConfig) (*startupListeners, error) {
	listeners := &startupListeners{certificateSource: "none"}
	failed := func(err error) (*startupListeners, error) { listeners.close(); return nil, err }
	if cfg.Port == "" {
		port, err := randomPort(cfg.Address)
		if err != nil {
			return failed(fmt.Errorf("select listen port: %w", err))
		}
		cfg.Port = port
	}
	httpPort, httpsPort, dualPorts, err := listenerPorts(cfg.Port, cfg.SSLEnabled)
	if err != nil {
		return failed(err)
	}
	listenPort := httpPort
	if listenPort == "" {
		listenPort = httpsPort
	}
	address := net.JoinHostPort(strings.Trim(cfg.Address, "[]"), listenPort)
	listeners.main, err = net.Listen("tcp", address)
	if err != nil {
		return failed(fmt.Errorf("listen on %s: %w", address, err))
	}
	httpsEnabled := httpsPort != ""
	if dualPorts {
		httpsAddress := net.JoinHostPort(strings.Trim(cfg.Address, "[]"), httpsPort)
		listeners.https, err = net.Listen("tcp", httpsAddress)
		if err != nil {
			return failed(fmt.Errorf("listen on %s: %w", httpsAddress, err))
		}
	}
	if httpsEnabled || cfg.DNSEnabled {
		listeners.certificate, listeners.certificateSource, err = appssl.LoadConfiguredCertificate(cfg.ConfigDir, cfg.SSLCert, cfg.SSLKey, certificateHostname(*cfg), "", time.Now())
		if err == nil {
			listeners.certificateLoaded = true
			if cfg.SSLCert != "" && listeners.certificateSource != "user" {
				slog.Warn("configured TLS certificate could not be loaded; using a discovered certificate", "key", "ssl.cert")
			}
			minVersion := uint16(tls.VersionTLS12)
			if cfg.SSLMinVersion == "TLS1.3" {
				minVersion = tls.VersionTLS13
			}
			listeners.tlsConfig = &tls.Config{MinVersion: minVersion, Certificates: []tls.Certificate{listeners.certificate}}
		} else if httpsEnabled && !cfg.SSLLetsEncryptEnabled {
			return failed(fmt.Errorf("HTTPS certificate unavailable: %w", err))
		} else if cfg.DNSEnabled {
			slog.Warn("DNS-over-TLS is unavailable because no valid certificate was found", "error", err)
		}
	}
	if listeners.tlsConfig == nil && httpsEnabled && cfg.SSLLetsEncryptEnabled {
		listeners.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.DNSEnabled && cfg.DNSPort != "" {
		dnsAddress := net.JoinHostPort(strings.Trim(cfg.DNSAddress, "[]"), cfg.DNSPort)
		listeners.dnsPacket, err = net.ListenPacket("udp", dnsAddress)
		if err != nil {
			return failed(fmt.Errorf("listen for DNS datagrams on %s: %w", dnsAddress, err))
		}
		listeners.dnsStream, err = net.Listen("tcp", dnsAddress)
		if err != nil {
			return failed(fmt.Errorf("listen for DNS streams on %s: %w", dnsAddress, err))
		}
		if listeners.tlsConfig != nil {
			dnsTLSAddress := net.JoinHostPort(strings.Trim(cfg.DNSAddress, "[]"), "853")
			listeners.dnsTLS, err = net.Listen("tcp", dnsTLSAddress)
			if err != nil {
				return failed(fmt.Errorf("listen for DNS-over-TLS on %s: %w", dnsTLSAddress, err))
			}
		}
	}
	if cfg.HTTPProxyEnabled {
		port := cfg.HTTPProxyPort
		if port == "" {
			port = "3128"
		}
		proxyAddress := net.JoinHostPort(strings.Trim(cfg.HTTPProxyAddress, "[]"), port)
		listeners.httpProxy, err = net.Listen("tcp", proxyAddress)
		if err != nil {
			return failed(fmt.Errorf("listen for HTTP proxy clients on %s: %w", proxyAddress, err))
		}
	}
	if cfg.SOCKSEnabled {
		addr, port := cfg.SOCKSAddress, cfg.SOCKSPort
		if port == "" {
			addr, port = "127.0.0.1", "0"
		}
		socksAddress := net.JoinHostPort(strings.Trim(addr, "[]"), port)
		listeners.socks, err = net.Listen("tcp", socksAddress)
		if err != nil {
			return failed(fmt.Errorf("listen for SOCKS clients on %s: %w", socksAddress, err))
		}
	}
	return listeners, nil
}

func listenerPorts(value string, sslEnabled bool) (httpPort, httpsPort string, dual bool, err error) {
	ports := strings.Split(value, ",")
	if len(ports) == 0 || len(ports) > 2 {
		return "", "", false, fmt.Errorf("invalid listen port %q", value)
	}
	for _, port := range ports {
		number, parseErr := strconv.Atoi(port)
		if parseErr != nil || number < 0 || number > 65535 || strings.TrimSpace(port) != port {
			return "", "", false, fmt.Errorf("invalid listen port %q", value)
		}
	}
	if len(ports) == 2 {
		if ports[0] == ports[1] {
			return "", "", false, fmt.Errorf("HTTP and HTTPS ports must differ")
		}
		return ports[0], ports[1], true, nil
	}
	if sslEnabled || ports[0] == "443" {
		return "", ports[0], false, nil
	}
	return ports[0], "", false, nil
}

func Run(ctx context.Context, cfg *config.ServerConfig) error {
	consoleLoggerOnce.Do(func() {
		slog.SetDefault(slog.New(logging.SynchronizedHandler{Handler: slog.NewTextHandler(os.Stderr, nil)}))
	})
	copy := *cfg
	previous := slog.Default()
	var err error
	secrets := []string{}
	if copy.MetricsLokiEnabled || copy.SyslogEnabled {
		secrets, err = config.ReadSecretValues(copy.ConfigDir)
		if err != nil {
			return fmt.Errorf("read configured secrets for remote log redaction: %w", err)
		}
	}
	loki, err := logging.NewLokiSink(logging.LokiConfig{
		Enabled: copy.MetricsLokiEnabled, ForwardDebug: copy.MetricsLokiDebug, DebugActive: copy.Debug,
		URL: copy.MetricsLokiURL, Tenant: copy.MetricsLokiTenant, Token: copy.MetricsLokiPushToken,
		Username: copy.MetricsLokiUsername, Password: copy.MetricsLokiPassword,
		Environment: copy.MetricsLokiEnvironment, Service: copy.ProjectName,
		Secrets: secrets,
	})
	if err != nil {
		return err
	}
	syslog, err := logging.NewSyslogSink(logging.SyslogConfig{
		Enabled: copy.SyslogEnabled, ForwardDebug: copy.SyslogForwardDebug, DebugActive: copy.Debug, TLSVerifyPeer: copy.SyslogTLSVerifyPeer,
		Address: copy.SyslogAddress, Transport: copy.SyslogTransport, AppName: copy.SyslogAppName,
		TLSCAFile: copy.SyslogTLSCAFile, TLSClientCertFile: copy.SyslogTLSClientCertFile, TLSClientKeyFile: copy.SyslogTLSClientKeyFile,
		Facility: copy.SyslogFacility, ConfigDir: copy.ConfigDir, Secrets: secrets,
	})
	if err != nil {
		closeContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = loki.Close(closeContext)
		return err
	}
	if copy.MetricsLokiEnabled || copy.SyslogEnabled {
		handler := previous.Handler()
		if copy.MetricsLokiEnabled {
			handler = loki.Handler(handler)
		}
		if copy.SyslogEnabled {
			handler = syslog.Handler(handler)
		}
		slog.SetDefault(slog.New(logging.SynchronizedHandler{Handler: handler}))
		defer func() {
			slog.SetDefault(previous)
			closeSink := func(name string, close func(context.Context) error) {
				closeContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if closeErr := close(closeContext); closeErr != nil {
					previous.Warn(name+" delivery worker did not stop cleanly", "error", closeErr)
				}
			}
			closeSink("remote syslog", syslog.Close)
			closeSink("Loki", loki.Close)
		}()
	}
	return runApplication(ctx, &copy, true, loki, syslog)
}

func runForTest(ctx context.Context, cfg *config.ServerConfig) error {
	copy := *cfg
	return runApplication(ctx, &copy, false, nil, nil)
}

func prepareStartupUpdate(cfg *config.ServerConfig, startedElevated bool) (string, error) {
	currentPath := executablePath()
	if currentPath == "" {
		return "", errors.New("installed executable path is unavailable")
	}
	updateDir := filepath.Join(cfg.DataDir, "update")
	attempt := os.Getenv(strings.ToUpper(cfg.ProjectName) + "_UPDATE_ATTEMPT")
	if runtime.GOOS == "windows" && windowsServiceProcess() {
		record, err := updatepkg.ReadPendingRecord(executablePath())
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if record.AttemptedVersion != cfg.Version || record.Attempt != cfg.Version {
			return "", errors.New("windows service found an update attempt for a different version")
		}
		consumed, err := updatepkg.ConsumeAttemptMarker(updateDir, cfg.Version)
		if err != nil {
			return "", err
		}
		if !consumed {
			return "", errors.New("windows service update attempt marker is missing or already consumed")
		}
		return cfg.Version, nil
	}
	canRecover := startedElevated || userInstallPathAllowed()
	attemptVersion := ""
	if canRecover {
		recovery, err := updatepkg.PrepareStartup(updateDir, currentPath, cfg.Version, attempt)
		if err != nil {
			return "", err
		}
		if recovery.RolledBack && cfg.Version != recovery.Record.PreviousVersion {
			return "", reexecUpdatedBinary(currentPath, "", *cfg)
		}
		if recovery.Candidate {
			attemptVersion = recovery.Record.AttemptedVersion
		}
		if recovery.Pending {
			return attemptVersion, nil
		}
	}
	if !canRecover || runtime.GOOS == "windows" {
		return attemptVersion, nil
	}
	stagedPath := filepath.Join(updateDir, cfg.ProjectName+".new")
	if _, err := os.Lstat(stagedPath); errors.Is(err, os.ErrNotExist) {
		return attemptVersion, nil
	} else if err != nil {
		return "", err
	}
	versionPath := filepath.Join(updateDir, cfg.ProjectName+".version")
	defer func() { _ = os.Remove(stagedPath) }()
	defer func() { _ = os.Remove(versionPath) }()
	version, err := updatepkg.ReadStagedVersion(versionPath)
	if err != nil {
		return "", err
	}
	client := updatepkg.Client{HTTP: &http.Client{Timeout: 20 * time.Second}, Owner: cfg.ProjectOrg, Repository: cfg.ProjectName, UserAgent: cfg.ProjectName + "/" + cfg.Version}
	requestContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	release, err := client.FindRelease(requestContext, version)
	if err != nil {
		return "", err
	}
	runningRelease, err := client.FindRunningRelease(requestContext, cfg.Version)
	if err != nil {
		return "", err
	}
	assetName := cfg.ProjectName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	digest, err := client.ReleaseDigest(requestContext, release, assetName)
	if err != nil {
		return "", err
	}
	owner := currentUpdateOwner()
	if startedElevated {
		owner, err = expectedUpdateOwner(*cfg)
		if err != nil {
			return "", fmt.Errorf("resolve service update owner: %w", err)
		}
	}
	protectedPath, err := updatepkg.ProtectStagedBinary(stagedPath, currentPath, digest, owner)
	if err != nil {
		return "", err
	}
	newer, err := updatepkg.IsReleaseNewerCompared(release, cfg.Version, runningRelease, cfg.BuildEpoch)
	if err != nil {
		_ = os.Remove(protectedPath)
		return "", fmt.Errorf("compare staged release version: %w", err)
	}
	if !newer {
		_ = os.Remove(protectedPath)
		return "", fmt.Errorf("staged release %q is not newer than installed version %q", version, cfg.Version)
	}
	if err := updatepkg.ClearReadyMarker(updateDir, version); err != nil {
		_ = os.Remove(protectedPath)
		return "", fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	record := updatepkg.PendingRecord{PreviousVersion: cfg.Version, AttemptedVersion: version, InstallPath: currentPath}
	if err := updatepkg.ReplaceBinary(currentPath, protectedPath, record); err != nil {
		return "", err
	}
	_ = os.Remove(stagedPath)
	_ = os.Remove(versionPath)
	return "", reexecUpdatedBinary(currentPath, version, *cfg)
}

func runApplication(ctx context.Context, cfg *config.ServerConfig, dropPrivileges bool, loki *logging.LokiSink, syslog *logging.SyslogSink) error {
	startedElevated := processStartedElevated()
	attemptVersion, err := prepareStartupUpdate(cfg, startedElevated)
	if err != nil {
		return fmt.Errorf("prepare startup update: %w", err)
	}
	if err := service.PrepareStartup(*cfg); err != nil {
		return fmt.Errorf("prepare service identity: %w", err)
	}
	if err := config.SeedDatabaseSettings(cfg.ConfigDir); err != nil {
		return fmt.Errorf("seed database settings: %w", err)
	}
	if err := config.NormalizeLibSQLURLToken(cfg.ConfigDir); err != nil {
		return fmt.Errorf("normalize libSQL database credentials: %w", err)
	}
	if cfg.TorEnabled {
		if _, err := tor.DetectBinary(cfg.TorBinary); err == nil {
			cfg.TorInstalled = true
		} else {
			slog.Info("Tor binary not found; hidden service disabled")
		}
	} else {
		slog.Info("Tor hidden service is disabled by configuration")
	}
	releasePID, err := acquirePIDFile(cfg.PIDFile, cfg.PIDEnabled, config.IsContainer())
	if err != nil {
		return err
	}
	defer func() {
		if err := releasePID(); err != nil {
			slog.Error("remove server PID file", "path", cfg.PIDFile, "error", err)
		}
	}()
	listeners, err := bindStartupListeners(cfg)
	if err != nil {
		return err
	}
	defer listeners.close()
	if dropPrivileges {
		if err := service.FinalizeStartup(*cfg); err != nil {
			return fmt.Errorf("finalize service ownership: %w", err)
		}
	}
	dnsUpdateKeyImport := readStartupDNSUpdateKey(cfg.ConfigDir)
	if dropPrivileges {
		if err := service.DropStartupPrivileges(*cfg); err != nil {
			return fmt.Errorf("drop service privileges: %w", err)
		}
	}
	ctx = context.WithValue(ctx, startupListenerKey{}, listeners)
	if attemptVersion != "" {
		ctx = context.WithValue(ctx, startupUpdateAttemptKey{}, attemptVersion)
	}
	if cfg.LogDir == "" && cfg.DataDir != "" {
		cfg.LogDir = filepath.Join(cfg.DataDir, "logs")
	}
	databaseSettings, err := config.ReadDatabaseSettings(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("read database settings: %w", err)
	}
	databaseOptions, err := databaseOptionsFromSettings(databaseSettings, cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("configure database connection: %w", err)
	}
	databaseOptions.BackupDir = cfg.BackupDir
	databaseOptions.EncryptionKey = append([]byte(nil), cfg.SecurityEncryptionKey...)
	store, err := storage.OpenWithOptions(ctx, cfg.DataDir, cfg.DatabaseDir, databaseOptions)
	databaseUnavailable := errors.Is(err, storage.ErrDatabaseUnavailable)
	if err != nil && !databaseUnavailable {
		return fmt.Errorf("initialize application database: %w", err)
	}
	if databaseUnavailable {
		slog.Error("database unavailable at startup; starting in maintenance until self-healing reconnects", "error", err)
	}
	if !databaseUnavailable {
		if err := applyStartupDNSUpdateKey(ctx, cfg.ConfigDir, store, dnsUpdateKeyImport); err != nil {
			return fmt.Errorf("apply RFC 2136 DNS key file import: %w", err)
		}
	}
	defer func() {
		if err := store.Close(); err != nil {
			slog.Error("close application database", "error", err)
		}
	}()
	complete := databaseUnavailable
	if !databaseUnavailable {
		complete, err = store.SetupComplete(ctx)
		if err != nil {
			return fmt.Errorf("read setup state: %w", err)
		}
	}
	setupTokenPath := filepath.Join(cfg.ConfigDir, "setup_token.txt")
	setupTokenBanner := ""
	if databaseUnavailable {
		token, tokenErr := store.EnsureSetupToken(setupTokenPath)
		if tokenErr != nil {
			slog.Error("initialize setup token while database is unavailable", "error", tokenErr)
		} else if token != "" && stdoutIsTerminal() {
			setupTokenBanner = token
		}
	} else if complete {
		if err := store.RevokeSetupToken(setupTokenPath); err != nil {
			return fmt.Errorf("remove stale setup token after completed setup: %w", err)
		}
	} else {
		token, err := store.EnsureSetupToken(setupTokenPath)
		if err != nil {
			return fmt.Errorf("initialize setup token: %w", err)
		}
		if token != "" && stdoutIsTerminal() {
			setupTokenBanner = token
		}
	}
	operatorToken := cfg.OperatorToken
	cfg.OperatorToken = ""
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx = context.WithValue(ctx, startupSetupTokenKey{}, setupTokenBanner)
	ctx = context.WithValue(ctx, startupDatabaseUnavailableKey{}, databaseUnavailable)
	return runWithStore(ctx, *cfg, nil, store, &operatorToken, startedElevated, loki, syslog)
}

func databaseOptionsFromSettings(settings map[string]any, configDir string) (storage.DatabaseOptions, error) {
	options := storage.DatabaseOptions{
		Driver: stringSetting(settings["db.driver"]),
		URL:    stringSetting(settings["db.url"]), Host: stringSetting(settings["db.host"]),
		Name: stringSetting(settings["db.name"]), Username: stringSetting(settings["db.username"]),
		Password: stringSetting(settings["db.password"]), Token: stringSetting(settings["db.token"]),
		SSLMode: stringSetting(settings["db.sslmode"]), SSLCA: stringSetting(settings["db.ssl_ca"]),
		SSLCert: stringSetting(settings["db.ssl_cert"]), SSLKey: stringSetting(settings["db.ssl_key"]),
		CachePath: stringSetting(settings["db.cache.path"]),
	}
	if options.CachePath != "" && !filepath.IsAbs(options.CachePath) {
		return storage.DatabaseOptions{}, errors.New("db.cache.path must be an absolute path")
	}
	var cacheErr error
	options.CacheSyncInterval, cacheErr = databaseDurationSetting(settings["db.cache.sync_interval"], 30*time.Second)
	if cacheErr != nil {
		return storage.DatabaseOptions{}, fmt.Errorf("db.cache.sync_interval: %w", cacheErr)
	}
	options.CacheMaxAge, cacheErr = databaseDurationSetting(settings["db.cache.max_age"], time.Hour)
	if cacheErr != nil {
		return storage.DatabaseOptions{}, fmt.Errorf("db.cache.max_age: %w", cacheErr)
	}
	switch strings.ToLower(strings.TrimSpace(options.Driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		options.Driver = "sqlite"
	case "postgres", "pgsql", "postgresql":
		options.Driver = "postgres"
	case "mysql", "mariadb":
		options.Driver = "mysql"
	case "mssql", "sqlserver":
		options.Driver = "mssql"
	case "libsql", "turso":
		options.Driver = "libsql"
	case "":
	default:
		return storage.DatabaseOptions{}, errors.New("db.driver must select a supported database driver")
	}
	if port := settings["db.port"]; port != nil {
		if _, err := fmt.Sscan(fmt.Sprint(port), &options.Port); err != nil {
			return storage.DatabaseOptions{}, fmt.Errorf("db.port must be an integer")
		}
	}
	if options.Port < 0 || options.Port > 65535 {
		return storage.DatabaseOptions{}, errors.New("db.port must be between 1 and 65535")
	}
	if options.SSLMode != "" {
		validMode := false
		for _, mode := range []string{"disable", "prefer", "require", "verify-ca", "verify-full"} {
			validMode = validMode || strings.EqualFold(options.SSLMode, mode)
		}
		if !validMode {
			return storage.DatabaseOptions{}, errors.New("db.sslmode is not a supported TLS mode")
		}
	}
	if options.Driver != "libsql" {
		if (options.SSLCert == "") != (options.SSLKey == "") {
			return storage.DatabaseOptions{}, errors.New("db.ssl_cert and db.ssl_key must be configured together")
		}
		if strings.EqualFold(strings.TrimSpace(options.SSLMode), "disable") && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
			return storage.DatabaseOptions{}, errors.New("db.sslmode disable cannot be combined with database TLS files")
		}
		for setting, path := range map[string]*string{
			"db.ssl_ca": &options.SSLCA, "db.ssl_cert": &options.SSLCert, "db.ssl_key": &options.SSLKey,
		} {
			if *path == "" {
				continue
			}
			resolved, err := appssl.ResolveConfiguredPath(configDir, *path)
			if err != nil {
				return storage.DatabaseOptions{}, fmt.Errorf("%s: %w", setting, err)
			}
			*path = resolved
		}
	}
	if options.Driver == "" && options.URL != "" {
		lowerURL := strings.ToLower(options.URL)
		switch {
		case strings.HasPrefix(lowerURL, "postgres://"), strings.HasPrefix(lowerURL, "postgresql://"), strings.HasPrefix(lowerURL, "host="), strings.HasPrefix(lowerURL, "dbname="), strings.HasPrefix(lowerURL, "user="):
			options.Driver = "postgres"
		case strings.HasPrefix(lowerURL, "file:") || filepath.IsAbs(options.URL):
			options.Driver = "sqlite"
		}
	}
	return options, nil
}

func databaseDurationSetting(value any, fallback time.Duration) (time.Duration, error) {
	if value == nil || strings.TrimSpace(fmt.Sprint(value)) == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(strings.TrimSpace(fmt.Sprint(value)))
	if err != nil || duration <= 0 {
		return 0, errors.New("must be a positive Go duration")
	}
	return duration, nil
}

func stringSetting(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func run(ctx context.Context, cfg config.ServerConfig, listener net.Listener) error {
	operatorToken := cfg.OperatorToken
	cfg.OperatorToken = ""
	return runWithStore(ctx, cfg, listener, nil, &operatorToken, processStartedElevated(), nil, nil)
}

func runWithStore(ctx context.Context, cfg config.ServerConfig, listener net.Listener, store *storage.Store, operatorTokenSecret *string, startedElevated bool, loki *logging.LokiSink, syslog *logging.SyslogSink) error {
	updateAttempt, _ := ctx.Value(startupUpdateAttemptKey{}).(string)
	setupTokenBanner, _ := ctx.Value(startupSetupTokenKey{}).(string)
	databaseUnavailable, _ := ctx.Value(startupDatabaseUnavailableKey{}).(bool)
	maintenanceSettings, err := config.ReadMaintenanceSettings(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("load maintenance settings: %w", err)
	}
	securitySettings, err := config.ReadSecuritySettings(cfg.ConfigDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load security settings: %w", err)
	}
	if securitySettings == nil {
		securitySettings = map[string]any{}
	}
	securitySettingsMu := &sync.RWMutex{}
	currentSecuritySettings := cloneRateLimitSettings(securitySettings)
	readSecuritySetting := func(key string) any {
		securitySettingsMu.RLock()
		defer securitySettingsMu.RUnlock()
		return currentSecuritySettings[key]
	}
	serviceContext, cancelServices := context.WithCancel(ctx)
	var updateRestartRequested atomic.Bool
	var startupWorkers sync.WaitGroup
	defer func() {
		cancelServices()
		startupWorkers.Wait()
	}()
	startup, _ := ctx.Value(startupListenerKey{}).(*startupListeners)
	i2pServeErr := make(chan error, 1)
	var srv *http.Server
	var torService *torRuntime
	var i2pConfigMu sync.Mutex
	i2pService, err := i2p.New(i2p.Config{
		Enabled: cfg.I2PEnabled, Binary: cfg.I2PBinary, SAMAddress: cfg.I2PSAMAddress,
		ConfigDir: cfg.ConfigDir, DataDir: cfg.DataDir, LogDir: cfg.LogDir,
		OnBackendReady: func(backend net.Listener) {
			if srv == nil {
				_ = backend.Close()
				return
			}
			accepting := &acceptingListener{Listener: backend, accepting: make(chan struct{})}
			go func() {
				if serveErr := srv.Serve(accepting); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) && serviceContext.Err() == nil {
					i2pServeErr <- fmt.Errorf("serve I2P backend: %w", serveErr)
				}
			}()
			select {
			case <-accepting.accepting:
			case <-serviceContext.Done():
				_ = backend.Close()
			}
		},
	})
	if err != nil {
		return fmt.Errorf("configure I2P service: %w", err)
	}
	defer func() {
		cancelServices()
		if err := i2pService.Close(); err != nil {
			slog.Warn("stop I2P service", "error", err)
		}
	}()
	operatorToken := ""
	if operatorTokenSecret != nil {
		operatorToken = *operatorTokenSecret
		*operatorTokenSecret = ""
	}
	var databaseHealthy atomic.Bool
	var diskHealthy atomic.Bool
	var healthServer *server.Server
	var backupAdmin server.BackupAdminOperations
	storeRef := &backupRestoreStore{store: store}
	var stopScheduler func()
	var restoreActive atomic.Bool
	restoreRestart := make(chan struct{}, 1)
	var restoreFilesTouched atomic.Bool
	setRestoreOperation := func(state, failure string) error {
		return writeBackupRestoreOperation(cfg.DataDir, state, failure, time.Now().UTC())
	}
	activeAccessLog := cfg.AccessLogFile
	if activeAccessLog == "" {
		activeAccessLog = "access.log"
	}
	if store != nil {
		adapter, adapterErr := newBackupAdminAdapter(cfg, storeRef, onlineRestoreHooks{
			Start: func(_ context.Context, restore func(context.Context) error) error {
				if healthServer == nil {
					return errors.New("restore maintenance controller is not ready")
				}
				if err := setRestoreOperation("quiescing", ""); err != nil {
					return fmt.Errorf("record restore operation: %w", err)
				}
				healthServer.SetBackupRestoreMaintenance(true)
				restoreActive.Store(true)
				restoreFilesTouched.Store(false)
				quiesceContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if stopScheduler != nil {
					schedulerStopped := make(chan struct{})
					go func() { stopScheduler(); close(schedulerStopped) }()
					select {
					case <-schedulerStopped:
					case <-quiesceContext.Done():
						_ = setRestoreOperation("failed", "scheduler did not stop before shutdown timeout")
						updateRestartRequested.Store(true)
						go func() {
							<-schedulerStopped
							waitContext, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer waitCancel()
							if err := healthServer.WaitForRestoreWriters(waitContext, 0); err != nil {
								return
							}
							healthServer.SetBackupRestoreMaintenance(false)
							restoreActive.Store(false)
							updateRestartRequested.Store(true)
							select {
							case restoreRestart <- struct{}{}:
							default:
							}
						}()
						return fmt.Errorf("%w: scheduler", server.ErrBackupRestoreBusy)
					}
				}
				cancelServices()
				workersStopped := make(chan struct{})
				go func() { startupWorkers.Wait(); close(workersStopped) }()
				select {
				case <-workersStopped:
				case <-quiesceContext.Done():
					_ = setRestoreOperation("failed", "background worker did not stop before shutdown timeout")
					updateRestartRequested.Store(true)
					go func() {
						<-workersStopped
						waitContext, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer waitCancel()
						if err := healthServer.WaitForRestoreWriters(waitContext, 0); err != nil {
							return
						}
						healthServer.SetBackupRestoreMaintenance(false)
						restoreActive.Store(false)
						updateRestartRequested.Store(true)
						select {
						case restoreRestart <- struct{}{}:
						default:
						}
					}()
					return fmt.Errorf("%w: background worker", server.ErrBackupRestoreBusy)
				}
				if err := healthServer.WaitForRestoreWriters(quiesceContext, 1); err != nil {
					_ = setRestoreOperation("failed", "writer did not stop before shutdown timeout")
					updateRestartRequested.Store(true)
					go func() {
						waitContext, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer waitCancel()
						if err := healthServer.WaitForRestoreWriters(waitContext, 0); err != nil {
							return
						}
						healthServer.SetBackupRestoreMaintenance(false)
						restoreActive.Store(false)
						updateRestartRequested.Store(true)
						select {
						case restoreRestart <- struct{}{}:
						default:
						}
					}()
					return fmt.Errorf("%w: in-flight mutating request", server.ErrBackupRestoreBusy)
				}
				if err := setRestoreOperation("restoring", ""); err != nil {
					healthServer.SetBackupRestoreMaintenance(false)
					restoreActive.Store(false)
					updateRestartRequested.Store(true)
					select {
					case restoreRestart <- struct{}{}:
					default:
					}
					return err
				}
				go func() {
					restoreContext, restoreCancel := context.WithTimeout(context.Background(), 30*time.Minute)
					defer restoreCancel()
					err := restore(restoreContext)
					if err != nil {
						step := "restore operation"
						var stepErr *backupRestoreStepError
						if errors.As(err, &stepErr) {
							step = stepErr.Step
						}
						if restoreFilesTouched.Load() {
							_ = setRestoreOperation("failed", "restore failed after live files were touched at step: "+step)
							slog.Error("online backup restore failed", "step", step)
							if reopened := storeRef.current(); reopened != nil && reopened != store {
								_ = reopened.Close()
								storeRef.replace(nil)
							}
							return
						}
						_ = setRestoreOperation("failed", "restore failed before live files were touched at step: "+step)
						updateRestartRequested.Store(true)
						go func() {
							waitContext, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer waitCancel()
							if err := healthServer.WaitForRestoreWriters(waitContext, 0); err != nil {
								return
							}
							healthServer.SetBackupRestoreMaintenance(false)
							restoreActive.Store(false)
							updateRestartRequested.Store(true)
							select {
							case restoreRestart <- struct{}{}:
							default:
							}
						}()
						return
					}
					_ = setRestoreOperation("complete", "")
					if reopened := storeRef.current(); reopened != nil && reopened != store {
						if closeErr := reopened.Close(); closeErr != nil {
							slog.Error("close reopened database before restart", "error", closeErr)
						}
					}
					updateRestartRequested.Store(true)
					select {
					case restoreRestart <- struct{}{}:
					default:
					}
				}()
				return nil
			},
			BeforeFiles: func(context.Context) error {
				current := storeRef.current()
				if current != nil {
					if err := current.Close(); err != nil {
						return fmt.Errorf("close database before restore: %w", err)
					}
					storeRef.replace(nil)
				}
				return nil
			},
			AfterFiles: func(ctx context.Context, _ backup.Manifest) error {
				if storeRef.current() != nil {
					return nil
				}
				reopened, err := openBackupRestoreStore(ctx, cfg)
				if err != nil {
					return fmt.Errorf("reopen restored database: %w", err)
				}
				storeRef.replace(reopened)
				return nil
			},
			FilesStarted: func() { restoreFilesTouched.Store(true) },
		})
		if adapterErr != nil {
			slog.Error("backup administrator operations are unavailable", "error", adapterErr)
		} else {
			backupAdmin = adapter
		}
	}
	checkDatabase := func(taskContext context.Context) error {
		if store == nil {
			databaseHealthy.Store(false)
			return errors.New("database is unavailable")
		}
		err := store.CheckDatabase(taskContext)
		databaseHealthy.Store(err == nil || errors.Is(err, storage.ErrDatabaseDegraded))
		if err == nil && databaseUnavailable {
			if complete, setupErr := store.SetupComplete(taskContext); setupErr == nil && complete {
				if tokenErr := store.RevokeSetupToken(filepath.Join(cfg.ConfigDir, "setup_token.txt")); tokenErr != nil {
					slog.Error("remove setup token after database recovery", "error", tokenErr)
				}
			}
		}
		return err
	}
	checkDisk := func(taskContext context.Context) error {
		if err := taskContext.Err(); err != nil {
			diskHealthy.Store(false)
			return err
		}
		usage, err := disk.Usage(cfg.DataDir)
		if err != nil {
			diskHealthy.Store(false)
			return errors.New("data volume usage is unavailable")
		}
		if usage.UsedPercent > float64(maintenanceSettings["maintenance.cleanup.disk_threshold"].(int)) {
			retentionDays := maintenanceSettings["maintenance.cleanup.log_retention_days"].(int)
			if cleanupErr := cleanupDiskPressure(taskContext, cfg.LogDir, cfg.CacheDir, cfg.InternalName, retentionDays, backupAdmin, activeAccessLog, "scheduler.log"); cleanupErr != nil {
				slog.Warn("disk-pressure cleanup was incomplete", "error", cleanupErr)
			}
			usage, err = disk.Usage(cfg.DataDir)
			if err != nil {
				diskHealthy.Store(false)
				return errors.New("data volume usage is unavailable after cleanup")
			}
		}
		probe, err := os.CreateTemp(cfg.DataDir, ".healthz-probe-*")
		if err != nil {
			diskHealthy.Store(false)
			return errors.New("data volume probe write failed")
		}
		probeName := probe.Name()
		_, writeErr := probe.Write([]byte("healthz\n"))
		closeErr := probe.Close()
		removeErr := os.Remove(probeName)
		if writeErr != nil || closeErr != nil || removeErr != nil {
			diskHealthy.Store(false)
			return errors.New("data volume probe write or cleanup failed")
		}
		if usage.Free < 64<<20 {
			diskHealthy.Store(false)
			return errors.New("data volume has less than 64 MiB free")
		}
		diskHealthy.Store(true)
		return nil
	}
	if store != nil {
		initialCheckContext, cancel := context.WithTimeout(ctx, 4*time.Second)
		if err := checkDatabase(initialCheckContext); err != nil {
			slog.Warn("initial database health probe failed", "error", err)
		}
		cancel()
	}
	initialDiskContext, cancelInitialDisk := context.WithTimeout(ctx, 2*time.Second)
	if diskErr := checkDisk(initialDiskContext); diskErr != nil {
		slog.Warn("initial disk health probe failed", "error", diskErr)
	}
	cancelInitialDisk()
	geoIPManager := geoip.NewManager(geoip.ManagerOptions{Directory: filepath.Join(cfg.DataDir, "security", "geoip")})
	if err := geoIPManager.Load(); err != nil {
		slog.Warn("one or more GeoIP databases are unavailable", "error", err)
	}
	blocklistDirectory := filepath.Join(cfg.DataDir, "security", "blocklists")
	userAgentName := cfg.ProjectName
	if userAgentName == "" {
		userAgentName = "casanon"
	}
	userAgentVersion := cfg.Version
	if userAgentVersion == "" {
		userAgentVersion = "devel"
	}
	blocklistManager, err := blocklist.NewManager(blocklist.ManagerOptions{Directory: blocklistDirectory, UserAgent: userAgentName + "/" + userAgentVersion})
	if err != nil {
		return fmt.Errorf("configure blocklist data: %w", err)
	}
	blocklistCatalog := server.NewBlocklistCatalog()
	blocklistSources := make([]blocklist.Source, 0, len(cfg.Blocklists.ExtraSources)+1)
	var blocklistSourcesMu sync.RWMutex
	blocklistSources = append(blocklistSources, blocklist.BuiltinSource())
	blocklistSources = append(blocklistSources, cfg.Blocklists.ExtraSources...)
	snapshotBlocklistSources := func() []blocklist.Source {
		blocklistSourcesMu.RLock()
		defer blocklistSourcesMu.RUnlock()
		return append([]blocklist.Source(nil), blocklistSources...)
	}
	trustedBlocklistRanges := append([]string(nil), cfg.TrustedProxies...)
	for _, entry := range cfg.SecurityAllowlist {
		trustedBlocklistRanges = append(trustedBlocklistRanges, entry.CIDR)
	}
	updateBlocklist := func(updateContext context.Context, id string, force bool) error {
		var source blocklist.Source
		for _, candidate := range snapshotBlocklistSources() {
			if candidate.ID == id {
				source = candidate
				break
			}
		}
		if source.ID == "" || !source.Enabled {
			return fmt.Errorf("blocklist source %q is unavailable", id)
		}
		updated, updateErr := blocklistManager.Update(updateContext, source, trustedBlocklistRanges, force)
		if updateErr != nil {
			return updateErr
		}
		blocklistCatalog.Replace(updated)
		if healthServer != nil {
			healthServer.RefreshHealthSnapshot(updateContext)
		}
		return nil
	}
	blocklistFreshness := func() []blocklist.Freshness {
		sources := snapshotBlocklistSources()
		freshness := make([]blocklist.Freshness, 0, len(sources))
		for _, source := range sources {
			if source.Enabled {
				freshness = append(freshness, blocklistManager.Freshness(source.ID))
			}
		}
		return freshness
	}
	for _, source := range snapshotBlocklistSources() {
		if !cfg.Blocklists.Enabled {
			break
		}
		if !source.Enabled {
			continue
		}
		loaded, loadErr := blocklistManager.Load(source, trustedBlocklistRanges)
		if loadErr == nil {
			blocklistCatalog.Replace(loaded)
		}
		if loadErr != nil || blocklistManager.Freshness(source.ID).Degraded {
			startupWorkers.Add(1)
			go func(source blocklist.Source) {
				defer startupWorkers.Done()
				updateContext, cancel := context.WithTimeout(serviceContext, 10*time.Minute)
				defer cancel()
				if err := updateBlocklist(updateContext, source.ID, false); err != nil {
					slog.Warn("initial blocklist update failed", "source", source.ID, "error", err)
				}
			}(source)
		}
	}
	startupWorkers.Add(1)
	go func() {
		defer startupWorkers.Done()
		updateContext, cancel := context.WithTimeout(serviceContext, 10*time.Minute)
		defer cancel()
		if err := geoIPManager.Update(updateContext); err != nil {
			slog.Warn("initial GeoIP database update failed", "error", "one or more datasets could not be updated")
		}
		if err := geoIPManager.Load(); err != nil {
			slog.Warn("GeoIP database reload failed", "error", "one or more datasets remain unavailable")
		}
	}()
	var accessLogWriter io.Writer
	if cfg.LogDir != "" {
		accessLogCloser, writer, err := openAccessLogger(cfg.LogDir, cfg.AccessLogFile)
		if err != nil {
			return fmt.Errorf("initialize access log: %w", err)
		}
		accessLogWriter = writer
		if loki != nil && cfg.MetricsLokiEnabled {
			accessLogWriter = logging.LokiWriter{Writer: writer, Sink: loki}
		}
		if syslog != nil && cfg.SyslogEnabled {
			accessLogWriter = logging.SyslogWriter{Writer: accessLogWriter, Sink: syslog}
		}
		defer func() {
			if err := accessLogCloser.Close(); err != nil {
				slog.Error("close access log", "error", err)
			}
		}()
	}
	schedulerRunning := false
	var schedulerControl server.SchedulerControl
	var acmeManager *appssl.ACME
	if cfg.SSLLetsEncryptEnabled {
		credentials, credentialErr := config.ReadLetsEncryptDNSCredentials(cfg.ConfigDir)
		if credentialErr != nil {
			return fmt.Errorf("read Let's Encrypt DNS credentials: %w", credentialErr)
		}
		domains := append([]string(nil), cfg.SSLLetsEncryptDomains...)
		if len(domains) == 0 {
			domains = []string{certificateHostname(cfg)}
		}
		acmeManager, err = appssl.NewACME(appssl.ACMEConfig{
			ConfigDir: cfg.ConfigDir, Email: cfg.SSLLetsEncryptEmail, Staging: cfg.SSLLetsEncryptStaging,
			Challenge: cfg.SSLLetsEncryptChallenge, DNSProvider: cfg.SSLLetsEncryptDNSProvider,
			Credentials: credentials, Domains: domains,
		})
		if err != nil {
			return fmt.Errorf("configure Let's Encrypt: %w", err)
		}
	}
	var retryKeyserverPublications func(context.Context) error
	var updateConfigMu sync.RWMutex
	updateClient := updatepkg.Client{HTTP: &http.Client{Timeout: 20 * time.Second}, Owner: cfg.ProjectOrg, Repository: cfg.ProjectName, UserAgent: userAgentName + "/" + userAgentVersion}
	checkUpdates := func(checkContext context.Context, scheduled bool) (updatepkg.Result, error) {
		updateConfigMu.RLock()
		branch, deferDays := cfg.UpdateBranch, cfg.UpdateDeferDays
		updateConfigMu.RUnlock()
		result, checkErr := updateClient.Check(checkContext, cfg.Version, branch, cfg.BuildEpoch, deferDays, scheduled)
		if checkErr != nil {
			return updatepkg.Result{}, checkErr
		}
		if store != nil {
			if saveErr := store.SaveUpdateCheck(checkContext, storage.UpdateCheckState{ID: "server", Channel: result.Channel, CurrentVersion: cfg.Version, LatestVersion: result.Latest, Available: result.Available, CheckedAt: time.Now().UTC()}); saveErr != nil {
				return updatepkg.Result{}, saveErr
			}
		}
		return result, nil
	}
	if store != nil {
		logFile, logger, err := openSchedulerLogger(cfg.LogDir)
		if err != nil {
			return fmt.Errorf("initialize scheduler log: %w", err)
		}
		schedulerContext, cancel := context.WithCancel(ctx)
		tasks := []scheduler.Task{
			{ID: "ssl_renewal", Name: "SSL certificate renewal", Type: "local", Enabled: acmeManager != nil && schedulerTaskEnabled(cfg, "ssl_renewal", logger), CanDisable: true, Spec: schedulerTaskSchedule(cfg, "ssl_renewal", "0 3 * * *"), FallbackSpec: "0 3 * * *", RetryOnFail: cfg.SchedulerRetryOnFail["ssl_renewal"], RetryDelay: schedulerTaskRetryDelay(cfg, "ssl_renewal"), Timeout: schedulerTaskTimeout(cfg, "ssl_renewal"), Run: func(taskContext context.Context) error {
				if acmeManager == nil {
					return nil
				}
				if err := acmeManager.IssueOrRenew(taskContext); err != nil {
					return fmt.Errorf("renew managed TLS certificate: %w", err)
				}
				if cfg.SSLLetsEncryptChallenge == "dns-01" && store != nil {
					if err := store.SetAppSecret(taskContext, "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
						return fmt.Errorf("record successful DNS-01 validation: %w", err)
					}
				}
				return nil
			}},
			{ID: "update_check", Name: "Update check", Type: "local", Enabled: schedulerTaskEnabled(cfg, "update_check", logger), CanDisable: true, Spec: schedulerTaskSchedule(cfg, "update_check", "0 6 * * *"), FallbackSpec: "0 6 * * *", RetryOnFail: cfg.SchedulerRetryOnFail["update_check"], RetryDelay: schedulerTaskRetryDelay(cfg, "update_check"), Timeout: schedulerTaskTimeout(cfg, "update_check"), Run: func(taskContext context.Context) error {
				result, checkErr := checkUpdates(taskContext, true)
				if checkErr != nil {
					return checkErr
				}
				updateConfigMu.RLock()
				autoInstall := cfg.UpdateAutoInstall
				updateConfigMu.RUnlock()
				if result.Available && autoInstall {
					if !startedElevated {
						slog.Warn("update available; automatic installation skipped because the process did not start elevated", "version", result.Latest)
						return nil
					}
					if _, stageErr := updateClient.DownloadVerified(taskContext, *result.Release, cfg.ProjectName, filepath.Join(cfg.DataDir, "update")); stageErr != nil {
						return stageErr
					}
					slog.Warn("update staged and requires a supervised restart", "version", result.Latest)
					updateRestartRequested.Store(true)
					cancelServices()
				}
				if result.Available {
					slog.Info("server update available", "version", result.Latest)
				}
				return nil
			}},
			{ID: "keyserver_retry", Name: "PGP keyserver retry", Type: "local", Enabled: schedulerTaskEnabled(cfg, "keyserver_retry", logger), Spec: schedulerTaskSchedule(cfg, "keyserver_retry", "@every 15m"), FallbackSpec: "@every 15m", RetryOnFail: cfg.SchedulerRetryOnFail["keyserver_retry"], RetryDelay: schedulerTaskRetryDelay(cfg, "keyserver_retry"), Timeout: schedulerTaskTimeout(cfg, "keyserver_retry"), Run: func(taskContext context.Context) error {
				if retryKeyserverPublications == nil {
					return nil
				}
				return retryKeyserverPublications(taskContext)
			}},
			{ID: "ip_block_cleanup", Name: "IP block cleanup", Type: "global", Enabled: schedulerTaskEnabled(cfg, "ip_block_cleanup", logger), Spec: schedulerTaskSchedule(cfg, "ip_block_cleanup", "@every 1m"), FallbackSpec: "@every 1m", RetryOnFail: cfg.SchedulerRetryOnFail["ip_block_cleanup"], RetryDelay: schedulerTaskRetryDelay(cfg, "ip_block_cleanup"), Timeout: schedulerTaskTimeout(cfg, "ip_block_cleanup"), Run: func(taskContext context.Context) error {
				_, err := store.ReleaseExpiredIPBlocks(taskContext, time.Now().UTC())
				return err
			}},
			{ID: "security_cleanup", Name: "Security cleanup", Type: "global", Enabled: schedulerTaskEnabled(cfg, "security_cleanup", logger), Spec: schedulerTaskSchedule(cfg, "security_cleanup", "30 3 * * *"), FallbackSpec: "30 3 * * *", RetryOnFail: cfg.SchedulerRetryOnFail["security_cleanup"], RetryDelay: schedulerTaskRetryDelay(cfg, "security_cleanup"), Timeout: schedulerTaskTimeout(cfg, "security_cleanup"), Run: func(taskContext context.Context) error {
				learnedOriginsErr := store.PruneLearnedOrigins(taskContext, time.Now().UTC())
				retentionDays, ok := positiveSettingInt(readSecuritySetting("security.ip_block.history_retention_days"))
				if !ok || retentionDays < 1 || retentionDays > 3650 {
					retentionDays = 90
				}
				_, historyErr := store.DeleteIPBlockHistoryBefore(taskContext, time.Now().UTC().Add(-time.Duration(retentionDays)*24*time.Hour))
				reportRetention, valid := positiveSettingInt(readSecuritySetting("security.reports.retention_days"))
				if !valid || reportRetention < 1 || reportRetention > 3650 {
					reportRetention = 365
				}
				_, reportErr := store.DeleteClosedSecurityReportsBefore(taskContext, time.Now().UTC().Add(-time.Duration(reportRetention)*24*time.Hour))
				fileErr := cleanupSecurityFiles(cfg.ConfigDir, cfg.BackupDir, time.Now().UTC())
				databaseSnapshotErr := store.CleanupLibSQLPremigrationSnapshots(taskContext, time.Now().UTC().Add(-7*24*time.Hour))
				return errors.Join(learnedOriginsErr, historyErr, reportErr, fileErr, databaseSnapshotErr)
			}},
			{ID: "geoip_update", Name: "GeoIP database update", Type: "local", Enabled: schedulerTaskEnabled(cfg, "geoip_update", logger), CanDisable: true, Spec: schedulerTaskSchedule(cfg, "geoip_update", "0 3 * * 0"), FallbackSpec: "0 3 * * 0", RetryOnFail: cfg.SchedulerRetryOnFail["geoip_update"], RetryDelay: schedulerTaskRetryDelay(cfg, "geoip_update"), Timeout: schedulerTaskTimeout(cfg, "geoip_update"), Run: func(taskContext context.Context) error {
				updateErr := geoIPManager.Update(taskContext)
				loadErr := geoIPManager.Load()
				if healthServer != nil {
					healthServer.RefreshHealthSnapshot(taskContext)
				}
				return errors.Join(updateErr, loadErr)
			}},
			{ID: "blocklist_update", Name: "IP and domain blocklist update", Type: "local", Enabled: cfg.Blocklists.Enabled && cfg.Blocklists.AutoUpdate && schedulerTaskEnabled(cfg, "blocklist_update", logger), CanDisable: true, Spec: schedulerTaskSchedule(cfg, "blocklist_update", "0 4 * * *"), FallbackSpec: "0 4 * * *", RetryOnFail: cfg.SchedulerRetryOnFail["blocklist_update"], RetryDelay: schedulerTaskRetryDelay(cfg, "blocklist_update"), Timeout: schedulerTaskTimeout(cfg, "blocklist_update"), Run: func(taskContext context.Context) error {
				var failures []error
				for _, source := range snapshotBlocklistSources() {
					if source.Enabled {
						if err := updateBlocklist(taskContext, source.ID, false); err != nil {
							failures = append(failures, fmt.Errorf("update blocklist %s: %w", source.ID, err))
						}
					}
				}
				return errors.Join(failures...)
			}},
			{ID: "database_check", Name: "Database check", Type: "local", Enabled: schedulerTaskEnabled(cfg, "database_check", logger), Spec: schedulerTaskSchedule(cfg, "database_check", "@every 1m"), FallbackSpec: "@every 1m", RetryOnFail: cfg.SchedulerRetryOnFail["database_check"], RetryDelay: schedulerTaskRetryDelay(cfg, "database_check"), Timeout: 5 * time.Second, Run: checkDatabase},
			{ID: "health_probe", Name: "Health probes", Type: "local", Enabled: schedulerTaskEnabled(cfg, "health_probe", logger), Spec: schedulerTaskSchedule(cfg, "health_probe", "@every 30s"), FallbackSpec: "@every 30s", RetryOnFail: cfg.SchedulerRetryOnFail["health_probe"], RetryDelay: schedulerTaskRetryDelay(cfg, "health_probe"), Timeout: 10 * time.Second, Run: func(taskContext context.Context) error {
				databaseContext, cancel := context.WithTimeout(taskContext, 2*time.Second)
				databaseErr := checkDatabase(databaseContext)
				cancel()
				diskErr := checkDisk(taskContext)
				if healthServer != nil {
					healthServer.RefreshHealthSnapshotAfterProbe(taskContext)
				}
				return errors.Join(databaseErr, diskErr)
			}},
			{ID: "session_cleanup", Name: "Session cleanup", Type: "local", Enabled: schedulerTaskEnabled(cfg, "session_cleanup", logger), Spec: schedulerTaskSchedule(cfg, "session_cleanup", "@every 15m"), FallbackSpec: "@every 15m", RetryOnFail: cfg.SchedulerRetryOnFail["session_cleanup"], RetryDelay: schedulerTaskRetryDelay(cfg, "session_cleanup"), Timeout: schedulerTaskTimeout(cfg, "session_cleanup"), Run: func(taskContext context.Context) error {
				_, err := store.CleanupExpiredAdminSessions(taskContext, time.Now())
				return err
			}},
			{ID: "token_cleanup", Name: "Token cleanup", Type: "local", Enabled: schedulerTaskEnabled(cfg, "token_cleanup", logger), Spec: schedulerTaskSchedule(cfg, "token_cleanup", "@every 15m"), FallbackSpec: "@every 15m", RetryOnFail: cfg.SchedulerRetryOnFail["token_cleanup"], RetryDelay: schedulerTaskRetryDelay(cfg, "token_cleanup"), Timeout: schedulerTaskTimeout(cfg, "token_cleanup"), Run: func(taskContext context.Context) error {
				_, err := store.CleanupExpiredTokens(taskContext, time.Now())
				return err
			}},
		}
		if cfg.I2PEnabled {
			tasks = append(tasks, scheduler.Task{ID: "i2p_health", Name: "I2P health", Type: "local", Enabled: schedulerTaskEnabled(cfg, "i2p_health", logger), Spec: schedulerTaskSchedule(cfg, "i2p_health", "@every 10m"), FallbackSpec: "@every 10m", RetryOnFail: cfg.SchedulerRetryOnFail["i2p_health"], RetryDelay: schedulerTaskRetryDelay(cfg, "i2p_health"), Timeout: schedulerTaskTimeout(cfg, "i2p_health"), Run: func(taskContext context.Context) error {
				i2pConfigMu.Lock()
				enabled, binary, samAddress := cfg.I2PEnabled, cfg.I2PBinary, cfg.I2PSAMAddress
				i2pConfigMu.Unlock()
				if !enabled {
					return nil
				}
				if err := i2pService.Health(taskContext); err == nil {
					return nil
				}
				return i2pService.RestartWithSettings(taskContext, enabled, binary, samAddress)
			}})
		}
		taskScheduler, err := scheduler.New(store, tasks, scheduler.Options{Timezone: cfg.SchedulerTimezone, DefaultZone: "America/New_York", CatchUpWindow: cfg.SchedulerCatchUpWindow, Logger: logger})
		if err != nil {
			cancel()
			_ = logFile.Close()
			return fmt.Errorf("configure scheduler: %w", err)
		}
		stopScheduler = func() {
			cancel()
			taskScheduler.Wait()
		}
		if err := taskScheduler.Start(schedulerContext); err != nil {
			wasCanceled := schedulerContext.Err() != nil
			cancel()
			_ = logFile.Close()
			if wasCanceled {
				return nil
			}
			return fmt.Errorf("start scheduler: %w", err)
		}
		schedulerRunning = true
		schedulerControl = taskScheduler
		defer func() {
			cancel()
			taskScheduler.Wait()
			if err := logFile.Close(); err != nil {
				slog.Error("close scheduler log", "error", err)
			}
		}()
	}
	if cfg.Port == "" {
		port, err := randomPort(cfg.Address)
		if err != nil {
			return fmt.Errorf("select listen port: %w", err)
		}
		cfg.Port = port
	}
	httpPort, httpsPort, dualPorts, err := listenerPorts(cfg.Port, cfg.SSLEnabled)
	if err != nil {
		return err
	}
	listenPort := httpPort
	if listenPort == "" {
		listenPort = httpsPort
	}
	port, _ := strconv.Atoi(listenPort)
	if port == 0 && listener == nil && startup == nil {
		return fmt.Errorf("invalid listen port %q", cfg.Port)
	}
	address := net.JoinHostPort(strings.Trim(cfg.Address, "[]"), listenPort)
	httpsEnabled := httpsPort != ""
	if listener == nil && startup != nil {
		listener = startup.main
	}
	if listener == nil {
		listener, err = net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", address, err)
		}
		defer func() { _ = listener.Close() }()
	}
	var httpsListener net.Listener
	if startup != nil {
		httpsListener = startup.https
	}
	var certificate tls.Certificate
	certificateSource := "none"
	certificateLoaded := false
	var tlsConfig *tls.Config
	if startup != nil {
		certificate, certificateSource, certificateLoaded, tlsConfig = startup.certificate, startup.certificateSource, startup.certificateLoaded, startup.tlsConfig
	} else if httpsEnabled || cfg.DNSEnabled {
		certificate, certificateSource, err = appssl.LoadConfiguredCertificate(cfg.ConfigDir, cfg.SSLCert, cfg.SSLKey, certificateHostname(cfg), "", time.Now())
		if err == nil {
			certificateLoaded = true
			if cfg.SSLCert != "" && certificateSource != "user" {
				slog.Warn("configured TLS certificate could not be loaded; using a discovered certificate", "key", "ssl.cert")
			}
		} else if httpsEnabled && !cfg.SSLLetsEncryptEnabled {
			return fmt.Errorf("HTTPS certificate unavailable: %w", err)
		} else {
			slog.Warn("DNS-over-TLS is unavailable because no valid certificate was found", "error", err)
		}
	}
	if startup == nil && certificateLoaded {
		minVersion := uint16(tls.VersionTLS12)
		if cfg.SSLMinVersion == "TLS1.3" {
			minVersion = tls.VersionTLS13
		}
		tlsConfig = &tls.Config{MinVersion: minVersion, Certificates: []tls.Certificate{certificate}}
	}
	if acmeManager != nil {
		if tlsConfig == nil {
			minVersion := uint16(tls.VersionTLS12)
			if cfg.SSLMinVersion == "TLS1.3" {
				minVersion = tls.VersionTLS13
			}
			tlsConfig = &tls.Config{MinVersion: minVersion}
		}
		tlsConfig = tlsConfig.Clone()
		tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			managed, _, loadErr := appssl.LoadConfiguredCertificate(cfg.ConfigDir, cfg.SSLCert, cfg.SSLKey, hello.ServerName, "", time.Now())
			if loadErr != nil {
				return nil, loadErr
			}
			return &managed, nil
		}
		tlsConfig = acmeManager.TLSConfig(tlsConfig)
	}
	var dnsPacketConn net.PacketConn
	var dnsStreamListener net.Listener
	var dnsTLSListener net.Listener
	if startup != nil {
		dnsPacketConn, dnsStreamListener, dnsTLSListener = startup.dnsPacket, startup.dnsStream, startup.dnsTLS
	}
	if cfg.DNSEnabled && cfg.DNSPort != "" {
		if dnsPacketConn == nil {
			dnsAddress := net.JoinHostPort(strings.Trim(cfg.DNSAddress, "[]"), cfg.DNSPort)
			dnsPacketConn, err = net.ListenPacket("udp", dnsAddress)
			if err != nil {
				return fmt.Errorf("listen for DNS datagrams on %s: %w", dnsAddress, err)
			}
			dnsStreamListener, err = net.Listen("tcp", dnsAddress)
			if err != nil {
				_ = dnsPacketConn.Close()
				return fmt.Errorf("listen for DNS streams on %s: %w", dnsAddress, err)
			}
			if tlsConfig != nil {
				dnsTLSAddress := net.JoinHostPort(strings.Trim(cfg.DNSAddress, "[]"), "853")
				dnsTLSListener, err = net.Listen("tcp", dnsTLSAddress)
				if err != nil {
					_ = dnsPacketConn.Close()
					_ = dnsStreamListener.Close()
					return fmt.Errorf("listen for DNS-over-TLS on %s: %w", dnsTLSAddress, err)
				}
			}
		}
		defer func() { _ = dnsPacketConn.Close() }()
		defer func() { _ = dnsStreamListener.Close() }()
		if dnsTLSListener != nil {
			defer func() { _ = dnsTLSListener.Close() }()
		}
	}
	var httpProxyListener net.Listener
	if startup != nil {
		httpProxyListener = startup.httpProxy
	}
	activeHTTPProxyAddress := ""
	activeHTTPProxyPort := ""
	if cfg.HTTPProxyEnabled {
		proxyPort := cfg.HTTPProxyPort
		if proxyPort == "" {
			proxyPort = "3128"
		}
		if httpProxyListener == nil {
			proxyAddress := net.JoinHostPort(strings.Trim(cfg.HTTPProxyAddress, "[]"), proxyPort)
			httpProxyListener, err = net.Listen("tcp", proxyAddress)
			if err != nil {
				return fmt.Errorf("listen for HTTP proxy clients on %s: %w", proxyAddress, err)
			}
		}
		activeHTTPProxyAddress = httpProxyListener.Addr().String()
		activeHTTPProxyPort = strconv.Itoa(httpProxyListener.Addr().(*net.TCPAddr).Port)
		defer func() { _ = httpProxyListener.Close() }()
	}
	httpProxySourceRanges, err := resolverdns.ParseSourceRanges(cfg.HTTPProxyAllowedSources)
	if err != nil {
		return fmt.Errorf("configure HTTP proxy source ranges: %w", err)
	}
	var socksListener net.Listener
	if startup != nil {
		socksListener = startup.socks
	}
	socksListenerAddress := ""
	activeSOCKSPort := ""
	if cfg.SOCKSEnabled {
		socksAddress := cfg.SOCKSAddress
		configuredSOCKSPort := cfg.SOCKSPort
		if configuredSOCKSPort == "" {
			socksAddress = "127.0.0.1"
			configuredSOCKSPort = "0"
		}
		if socksListener == nil {
			socksListenerAddress = net.JoinHostPort(strings.Trim(socksAddress, "[]"), configuredSOCKSPort)
			socksListener, err = net.Listen("tcp", socksListenerAddress)
			if err != nil {
				return fmt.Errorf("listen for SOCKS clients on %s: %w", socksListenerAddress, err)
			}
		}
		socksListenerAddress = socksListener.Addr().String()
		activeSOCKSPort = strconv.Itoa(socksListener.Addr().(*net.TCPAddr).Port)
		defer func() { _ = socksListener.Close() }()
	}
	socksSourceRanges, err := resolverdns.ParseSourceRanges(cfg.SOCKSAllowedSources)
	if err != nil {
		return fmt.Errorf("configure SOCKS source ranges: %w", err)
	}
	startedAt := time.Now().UTC()
	logFiles := map[string]string{"access": cfg.AccessLogFile}
	if cfg.LogDir != "" {
		logFiles["audit"] = filepath.Join(cfg.LogDir, "audit.log")
	}
	defer func() {
		if torService == nil {
			return
		}
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		torService.Stop(shutdownContext)
	}()
	dnsSourceRanges, err := resolverdns.ParseSourceRanges(cfg.DNSAllowedSources)
	if err != nil {
		return fmt.Errorf("configure DNS source ranges: %w", err)
	}
	dnsResolver := resolverdns.New(resolverdns.Options{
		Clearnet: resolverdns.NewSystemBackend(),
		Onion: resolverdns.NewDynamicTorDNSBackend(func() string {
			if torService == nil {
				return ""
			}
			return torService.DNSAddress()
		}),
		I2P: resolverdns.NewI2PBackend(func(lookupContext context.Context, hostname string) (string, error) {
			destination, lookupErr := i2pService.LookupDestination(lookupContext, hostname)
			if errors.Is(lookupErr, i2p.ErrUnknownName) {
				return "", resolverdns.ErrUnknownName
			}
			return destination, lookupErr
		}),
		SourceRanges: dnsSourceRanges,
	})
	appName := "Casanon"
	var emailConfigMu sync.Mutex
	var emailReconfigureMu sync.Mutex
	var runtimeCSSMu sync.RWMutex
	makeEmailConfig := func() email.Config {
		emailConfigMu.Lock()
		defer emailConfigMu.Unlock()
		fromName := cfg.SMTPFromName
		if fromName == "" {
			fromName = appName
		}
		fromEmail := cfg.SMTPFromEmail
		if fromEmail == "" && cfg.FQDN != "" {
			fromEmail = "no-reply@" + cfg.FQDN
		}
		return email.Config{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, TLS: cfg.SMTPTLS, FromName: fromName, FromEmail: fromEmail, FQDN: cfg.FQDN, Timeout: 10 * time.Second}
	}
	emailManager := &email.Manager{}
	emailContext, cancelEmail := context.WithTimeout(ctx, 90*time.Second)
	emailErr := emailManager.Configure(emailContext, makeEmailConfig())
	cancelEmail()
	if emailErr != nil {
		if cfg.SMTPHost != "" {
			slog.Warn("configured SMTP server is unavailable; email features are disabled", "error", emailErr)
		} else {
			slog.Info("no SMTP server detected; email features are disabled")
		}
	}
	configureEmail := func(timeout time.Duration) error {
		emailReconfigureMu.Lock()
		defer emailReconfigureMu.Unlock()
		configureContext, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		err := emailManager.Configure(configureContext, makeEmailConfig())
		if err != nil {
			slog.Warn("SMTP configuration is unavailable; email features are disabled", "error", err)
		}
		return err
	}
	securityTxtFile := ""
	if cfg.DataDir != "" {
		securityTxtFile = filepath.Join(cfg.DataDir, "web", ".well-known", "security.txt")
	}
	privacySettings := config.DefaultPrivacySettings()
	if loadedPrivacySettings, settingsErr := config.ReadPrivacySettings(cfg.ConfigDir); settingsErr == nil {
		privacySettings = loadedPrivacySettings
	} else if !errors.Is(settingsErr, os.ErrNotExist) {
		return fmt.Errorf("load privacy settings: %w", settingsErr)
	}
	announcementSettings, err := config.ReadAnnouncementSettings(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("load announcement settings: %w", err)
	}
	rateLimitSettings, err := config.ReadRateLimitSettings(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("load rate-limit settings: %w", err)
	}
	rateLimits, err := rateLimitPolicy(rateLimitSettings)
	if err != nil {
		return fmt.Errorf("validate rate-limit settings: %w", err)
	}
	var rateLimitBackend ratelimit.Backend = store
	if store == nil {
		rateLimitBackend, err = ratelimit.NewMemoryBackend(100000)
		if err != nil {
			return fmt.Errorf("initialize in-memory rate limit backend: %w", err)
		}
	}
	rateLimiter, err := ratelimit.New(rateLimitBackend, rateLimits, nil)
	if err != nil {
		return fmt.Errorf("initialize rate limiter: %w", err)
	}
	var rateLimitSettingsMu sync.Mutex
	currentRateLimitSettings := cloneRateLimitSettings(rateLimitSettings)
	externalAuth, err := auth.NewProviderManager(ctx, &cfg)
	if err != nil {
		return fmt.Errorf("initialize external authentication: %w", err)
	}
	protocolService, err := auth.NewProtocolService(externalAuth, emailApplicationURL(cfg, httpsEnabled))
	if err != nil {
		return fmt.Errorf("initialize external authentication protocols: %w", err)
	}
	for _, provider := range externalAuth.Providers("saml") {
		if provider.Enabled && externalAuth.FamilyEnabled("saml") {
			if err := protocolService.EnsureSAMLCertificate(ctx, provider.Name); err != nil {
				slog.Error("initialize SAML service-provider certificate", "provider", provider.Name, "error", err)
			}
		}
	}
	brandingSettings, err := config.ReadBrandingSettings(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("load branding settings: %w", err)
	}
	notificationSettings, err := config.ReadNotificationSettings(cfg.ConfigDir, cfg.SettingsArgs)
	if err != nil {
		return fmt.Errorf("load notification settings: %w", err)
	}
	urlDetectionSettings, err := config.ReadURLDetectionSettings(cfg.ConfigDir, cfg.SettingsArgs, cfg.Mode)
	if err != nil {
		return fmt.Errorf("load URL detection settings: %w", err)
	}
	handler := server.New(server.Options{
		BackupAdmin: backupAdmin, BackupRestoreStatus: func(context.Context) (map[string]any, error) {
			return readBackupRestoreOperation(cfg.DataDir)
		}, ExternalAuth: externalAuth,
		ExternalAuthBaseURL: emailApplicationURL(cfg, httpsEnabled),
		MetricsEnabled:      cfg.MetricsEnabled, MetricsRootEnabled: cfg.MetricsRootEnabled,
		MetricsAllowUnauthenticated: cfg.MetricsAllowUnauthenticated,
		MetricsIncludeSystem:        cfg.MetricsIncludeSystem, MetricsIncludeRuntime: cfg.MetricsIncludeRuntime,
		MetricsPrometheusToken: cfg.MetricsPrometheusToken, MetricsGrafanaToken: cfg.MetricsGrafanaToken,
		MetricsLokiToken: cfg.MetricsLokiToken, MetricsDurationBuckets: cfg.MetricsDurationBuckets, MetricsSizeBuckets: cfg.MetricsSizeBuckets,
		MetricsLokiStatus: func() server.LokiDeliveryStatus {
			if loki == nil {
				return server.LokiDeliveryStatus{State: "disabled"}
			}
			status := loki.Status()
			return server.LokiDeliveryStatus{Enabled: status.Enabled, State: status.State, QueueDepth: status.QueueDepth, LastSuccessAt: status.LastSuccessAt, LastFailureCode: status.LastFailureCode}
		},
		MetricsLokiDropped: func() uint64 {
			if loki == nil {
				return 0
			}
			return loki.Dropped()
		},
		MetricsSyslogDropped: func() uint64 {
			if syslog == nil {
				return 0
			}
			return syslog.Dropped()
		},
		MetricsDataDir: cfg.DataDir, SecurityTxtFile: securityTxtFile,
		Address: address, Mode: cfg.Mode, StartTime: startedAt,
		DNSListenerEnabled: cfg.DNSEnabled, DNSListenerAddress: cfg.DNSAddress, DNSListenerPort: cfg.DNSPort,
		DNSOverTLSListenerEnabled: dnsTLSListener != nil, TLSListenerEnabled: httpsEnabled,
		CertificateSource: certificateSource, CertificateExpiresAt: certificateExpiry(certificate, certificateLoaded),
		RenewCertificate: func(renewContext context.Context) (time.Time, error) {
			if acmeManager == nil {
				return time.Time{}, errors.New("managed certificate renewal is unavailable")
			}
			if err := acmeManager.ForceRenew(renewContext); err != nil {
				return time.Time{}, err
			}
			if cfg.SSLLetsEncryptChallenge == "dns-01" && store != nil {
				if err := store.SetAppSecret(renewContext, "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
					return time.Time{}, fmt.Errorf("record successful DNS-01 validation: %w", err)
				}
			}
			managed, _, err := appssl.LoadConfiguredCertificate(cfg.ConfigDir, cfg.SSLCert, cfg.SSLKey, certificateHostname(cfg), "", time.Now())
			if err != nil {
				return time.Time{}, fmt.Errorf("load renewed certificate: %w", err)
			}
			expiresAt := certificateExpiry(managed, true)
			if expiresAt.IsZero() {
				return time.Time{}, errors.New("renewed certificate has no expiry")
			}
			return expiresAt, nil
		},
		SOCKSListenerAddress: socksListenerAddress, SOCKSListenerEnabled: cfg.SOCKSEnabled, SOCKSListenerPort: activeSOCKSPort,
		HTTPProxyListenerAddress: activeHTTPProxyAddress, HTTPProxyListenerEnabled: cfg.HTTPProxyEnabled, HTTPProxyListenerPort: activeHTTPProxyPort,
		TrustedProxies: cfg.TrustedProxies, ProxyIPHeader: cfg.ProxyIPHeader,
		AccessLog: accessLogWriter, AccessLogType: cfg.AccessLogType, AccessLogFormat: cfg.AccessLogFormat,
		ProjectName: cfg.ProjectName, ProjectOrg: cfg.ProjectOrg,
		Version: cfg.Version, Commit: cfg.CommitID, BuildDate: cfg.BuildDate,
		DataDir:              cfg.DataDir,
		DatabaseDriver:       store.Driver(),
		ReadDatabaseSettings: func() (map[string]any, error) { return config.ReadDatabaseSettings(cfg.ConfigDir) },
		SaveDatabaseSettings: func(values map[string]any) error { return config.WriteDatabaseSettings(cfg.ConfigDir, values) },
		TestDatabaseConnection: func(testContext context.Context, values map[string]any) error {
			options, err := databaseOptionsFromSettings(values, cfg.ConfigDir)
			if err != nil {
				return err
			}
			driver := strings.ToLower(strings.TrimSpace(options.Driver))
			if driver == "" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
				for _, key := range []string{"db.url", "db.host", "db.port", "db.name", "db.username"} {
					if value := strings.TrimSpace(fmt.Sprint(values[key])); value != "" && value != "<nil>" && value != "0" {
						return errors.New("custom SQLite connection tests are unavailable")
					}
				}
				return store.Ping(testContext)
			}
			return storage.TestConnection(testContext, options)
		},
		WebUIAccent: cfg.WebUIAccent, ToastDuration: cfg.ToastDuration, ToastWarningDuration: cfg.ToastWarningDuration,
		RuntimeStyleSettingsConfigured: true,
		RuntimeCSSSettings: func() (string, int, int) {
			runtimeCSSMu.RLock()
			defer runtimeCSSMu.RUnlock()
			return cfg.WebUIAccent, cfg.ToastDuration, cfg.ToastWarningDuration
		},
		Updates: newUpdateAdminOperations(&cfg, store, updateClient, checkUpdates, startedElevated, &updateConfigMu, func() {
			updateRestartRequested.Store(true)
			cancelServices()
		}),
		Store: store, DatabaseHealthy: func() bool { return databaseHealthy.Load() },
		MaintenanceRetryInterval: maintenanceSettings["maintenance.self_healing.retry_interval"].(time.Duration),
		MaintenanceMaxAttempts:   maintenanceSettings["maintenance.self_healing.max_attempts"].(int),
		MaintenanceNotifyOnEnter: maintenanceSettings["maintenance.notify.on_enter"].(bool),
		MaintenanceNotifyOnExit:  maintenanceSettings["maintenance.notify.on_exit"].(bool),
		MaintenanceAppURL:        emailApplicationURL(cfg, httpsEnabled),
		CacheHealthy:             func() bool { return true }, DiskHealthy: func() bool { return diskHealthy.Load() },
		ConfigDir: cfg.ConfigDir, LogDir: cfg.LogDir, LogFiles: logFiles, TorInstalled: cfg.TorInstalled,
		GeoIPManager: geoIPManager, GeoIPPolicy: func() geoip.Policy { return cfg.GeoIPPolicy },
		SecurityAllowlist: cfg.SecurityAllowlist,
		RateLimiter:       rateLimiter,
		BlocklistCatalog:  blocklistCatalog, BlocklistsEnabled: cfg.Blocklists.Enabled, BlocklistsAutoUpdate: cfg.Blocklists.AutoUpdate,
		BlocklistsAction: cfg.Blocklists.Action, BlocklistsRejectMessage: cfg.Blocklists.RejectMessage,
		BlocklistsLogBlocked: cfg.Blocklists.LogBlocked,
		BlocklistSources:     snapshotBlocklistSources,
		SaveBlocklistSources: func(sources []blocklist.Source) error {
			persisted := make([]map[string]any, 0, len(sources))
			for _, source := range sources {
				if source.ID == blocklist.BuiltinID {
					continue
				}
				persisted = append(persisted, map[string]any{"id": source.ID, "type": string(source.Type), "url": source.URL, "format": string(source.Format), "enabled": source.Enabled})
			}
			if err := config.WriteServerSettings(cfg.ConfigDir, cfg.SettingsArgs, map[string]any{"security.blocklists.extra_sources": persisted}); err != nil {
				return err
			}
			blocklistSourcesMu.Lock()
			blocklistSources = []blocklist.Source{blocklist.BuiltinSource()}
			for _, source := range sources {
				if source.ID != blocklist.BuiltinID {
					blocklistSources = append(blocklistSources, source)
				}
			}
			blocklistSourcesMu.Unlock()
			return nil
		},
		BlocklistFreshness: blocklistFreshness, UpdateBlocklist: updateBlocklist,
		ContactSettings: cfg.ContactSettings, ContactEnabled: cfg.ContactEnabled, ContactCaptcha: cfg.ContactCaptcha,
		ContactCaptchaSiteKey: cfg.ContactCaptchaSiteKey, ContactCaptchaSecretKey: cfg.ContactCaptchaSecretKey,
		ContactSuccessMessage: cfg.ContactSuccessMessage, SecurityEncryptionKey: cfg.SecurityEncryptionKey,
		SecurityEncryptionKeyVersion: cfg.SecurityEncryptionKeyVersion,
		SendContactEmail: func(sendContext context.Context, to, replyTo, subject, body string) error {
			return emailManager.Send(sendContext, email.Message{To: to, ReplyTo: replyTo, Subject: subject, Text: body})
		},
		DNSResolver: dnsResolver, DNSAllowClient: dnsResolver.AllowsSource,
		RobotsAllow: cfg.RobotsAllow, RobotsDeny: cfg.RobotsDeny, MCPProjectHelp: cfg.MCPProjectHelp, HelpContent: cfg.HelpContent,
		RootHealthzEnabled: cfg.RootHealthzEnabled,
		CORSPolicy:         cfg.CORSPolicy, CORSConfigured: true, FQDN: cfg.FQDN,
		TorEnabled: cfg.TorEnabled, TorConfigured: true, TorExpose: cfg.TorExpose, TorContactEmail: cfg.TorContactEmail,
		CLIMinVersion: cfg.CLIMinVersion, I2PEnabled: cfg.I2PEnabled, I2PExpose: cfg.I2PExpose,
		I2PStatus: i2pService.Snapshot,
		I2PRestart: func(context.Context) error {
			i2pConfigMu.Lock()
			enabled, binary, samAddress := cfg.I2PEnabled, cfg.I2PBinary, cfg.I2PSAMAddress
			i2pConfigMu.Unlock()
			return i2pService.RestartWithSettings(serviceContext, enabled, binary, samAddress)
		},
		I2PRegenerate: func(context.Context) error {
			i2pConfigMu.Lock()
			enabled, binary, samAddress := cfg.I2PEnabled, cfg.I2PBinary, cfg.I2PSAMAddress
			i2pConfigMu.Unlock()
			return i2pService.RegenerateWithSettings(serviceContext, enabled, binary, samAddress)
		},
		TorStatus: func() tor.State {
			if torService == nil {
				return tor.State{}
			}
			return torService.Snapshot()
		}, AdminPath: cfg.AdminPath,
		EmailAvailable: emailManager.Available,
		EmailPasswordConfigured: func() bool {
			emailConfigMu.Lock()
			defer emailConfigMu.Unlock()
			return cfg.SMTPPassword != ""
		},
		SendTestEmail: func(testContext context.Context, recipient string) error {
			return emailManager.SendTest(testContext, recipient, appName, emailApplicationURL(cfg, httpsEnabled))
		},
		SendTemplateTestEmail: func(testContext context.Context, recipient, subject, textBody string) error {
			return emailManager.Send(testContext, email.Message{To: recipient, Subject: subject, Text: textBody})
		},
		AdminEmailAddresses: func(readContext context.Context, adminID int64) (string, string, error) {
			if store == nil {
				return "", "", errors.New("administrator storage is unavailable")
			}
			return store.AdminEmailAddresses(readContext, adminID)
		},
		ServerSettings: mergeServerSettings(mergeServerSettings(mergeServerSettings(notificationSettings, urlDetectionSettings), map[string]any{
			"web.announcements.enabled":  announcementSettings["web.announcements.enabled"],
			"web.announcements.messages": announcementSettings["web.announcements.messages"],
			"update.branch":              cfg.UpdateBranch, "update.auto_install": cfg.UpdateAutoInstall, "update.defer_days": cfg.UpdateDeferDays,
			"update.cli_min_version": cfg.UpdateCLIMinVersion, "update.agent_min_version": cfg.UpdateAgentMinVersion,
			"server.admin_path": securitySettings["server.admin_path"], "web.cors": securitySettings["web.cors"],
			"server.baseurl":  cfg.BaseURL,
			"web.csp.enabled": securitySettings["web.csp.enabled"], "web.hsts.enabled": securitySettings["web.hsts.enabled"],
			"web.hsts.max_age_seconds":  securitySettings["web.hsts.max_age_seconds"],
			"security.ip_block.enabled": securitySettings["security.ip_block.enabled"], "security.ip_block.escalation": securitySettings["security.ip_block.escalation"],
			"security.ip_block.first_duration": securitySettings["security.ip_block.first_duration"], "security.ip_block.max_duration": securitySettings["security.ip_block.max_duration"],
			"security.ip_block.history_retention_days":         securitySettings["security.ip_block.history_retention_days"],
			"security.account_lockout.soft_lock_attempts":      securitySettings["security.account_lockout.soft_lock_attempts"],
			"security.account_lockout.soft_lock_window":        securitySettings["security.account_lockout.soft_lock_window"],
			"security.account_lockout.soft_lock_duration":      securitySettings["security.account_lockout.soft_lock_duration"],
			"security.account_lockout.hard_lock_attempts":      securitySettings["security.account_lockout.hard_lock_attempts"],
			"security.account_lockout.hard_lock_window":        securitySettings["security.account_lockout.hard_lock_window"],
			"security.account_lockout.hard_lock_duration":      securitySettings["security.account_lockout.hard_lock_duration"],
			"security.account_lockout.permanent_lock_attempts": securitySettings["security.account_lockout.permanent_lock_attempts"],
			"security.account_lockout.permanent_lock_window":   securitySettings["security.account_lockout.permanent_lock_window"],
			"security.reports.retention_days":                  securitySettings["security.reports.retention_days"],
			"limit.read.requests":                              rateLimitSettings["limit.read.requests"], "limit.read.window": rateLimitSettings["limit.read.window"],
			"limit.write.requests": rateLimitSettings["limit.write.requests"], "limit.write.window": rateLimitSettings["limit.write.window"],
			"limit.health.requests": rateLimitSettings["limit.health.requests"], "limit.health.window": rateLimitSettings["limit.health.window"],
			"limit.strict.requests": rateLimitSettings["limit.strict.requests"], "limit.strict.window": rateLimitSettings["limit.strict.window"],
			"limit.auth_failures.requests": rateLimitSettings["limit.auth_failures.requests"], "limit.auth_failures.window": rateLimitSettings["limit.auth_failures.window"],
			"limit.auth_failures.prefix_requests": rateLimitSettings["limit.auth_failures.prefix_requests"], "limit.auth_failures.global_requests": rateLimitSettings["limit.auth_failures.global_requests"],
			"limit.file_upload.requests": rateLimitSettings["limit.file_upload.requests"], "limit.file_upload.window": rateLimitSettings["limit.file_upload.window"],
			"limit.global_burst":   rateLimitSettings["limit.global_burst"],
			"geoip.deny_countries": cfg.GeoIPPolicy.DenyCountries, "geoip.allow_countries": cfg.GeoIPPolicy.AllowCountries,
			"geoip.unknown_behavior": cfg.GeoIPPolicy.UnknownBehavior, "geoip.tor_behavior": cfg.GeoIPPolicy.TorBehavior,
			"geoip.content_restrictions": cfg.GeoIPPolicy.ContentRestrictions, "geoip.presets": cfg.GeoIPPolicy.Presets,
			"i2p.enabled": cfg.I2PEnabled, "i2p.binary": cfg.I2PBinary, "i2p.sam_address": cfg.I2PSAMAddress,
			"web.ui.accent": cfg.WebUIAccent, "notify.webui.position": cfg.ToastPosition, "notify.webui.duration": cfg.ToastDuration, "notify.webui.warning_duration": cfg.ToastWarningDuration,
			"dns.address": cfg.DNSAddress, "dns.allowed_sources": cfg.DNSAllowedSources, "dns.enabled": cfg.DNSEnabled, "dns.port": cfg.DNSPort,
			"metrics.allow_unauthenticated": cfg.MetricsAllowUnauthenticated, "metrics.enabled": cfg.MetricsEnabled,
			"metrics.include_runtime": cfg.MetricsIncludeRuntime, "metrics.include_system": cfg.MetricsIncludeSystem, "metrics.root.enabled": cfg.MetricsRootEnabled,
			"server.address": cfg.Address, "server.daemonize": cfg.Daemon,
			"server.fqdn": cfg.FQDN, "server.mode": cfg.Mode,
			"web.security.policy": cfg.SecurityPolicy,
			"server.pid":          cfg.PIDEnabled, "server.port": cfg.Port,
			"proxy.ip_header": cfg.ProxyIPHeader, "proxy.trusted": cfg.TrustedProxies,
			"page.help.mcp":        cfg.MCPProjectHelp,
			"page.help.content":    cfg.HelpContent,
			"healthz.root.enabled": cfg.RootHealthzEnabled,
			"ssl.enabled":          cfg.SSLEnabled, "ssl.letsencrypt.enabled": cfg.SSLLetsEncryptEnabled,
			"ssl.letsencrypt.email": cfg.SSLLetsEncryptEmail, "ssl.letsencrypt.staging": cfg.SSLLetsEncryptStaging,
			"ssl.letsencrypt.challenge": cfg.SSLLetsEncryptChallenge, "ssl.letsencrypt.dns_provider": cfg.SSLLetsEncryptDNSProvider,
			"ssl.letsencrypt.domains": cfg.SSLLetsEncryptDomains,
			"notify.email.smtp_host":  cfg.SMTPHost, "notify.email.smtp_port": cfg.SMTPPort,
			"notify.email.smtp_username": cfg.SMTPUsername, "notify.email.smtp_tls": cfg.SMTPTLS,
			"notify.email.from_name": cfg.SMTPFromName, "notify.email.from_email": cfg.SMTPFromEmail,
		}), brandingSettings),
		PrivacySettings: privacySettings,
		SettingsArgs:    cfg.SettingsArgs,
		SaveServerSettings: func(values map[string]any) error {
			rateLimitSettingsMu.Lock()
			defer rateLimitSettingsMu.Unlock()
			nextRateLimitSettings := cloneRateLimitSettings(currentRateLimitSettings)
			changedRateLimit := false
			for key, value := range values {
				if strings.HasPrefix(key, "limit.") {
					nextRateLimitSettings[key] = value
					changedRateLimit = true
				}
			}
			var nextRateLimits map[ratelimit.Class]ratelimit.Limit
			if changedRateLimit {
				var policyErr error
				nextRateLimits, policyErr = rateLimitPolicy(nextRateLimitSettings)
				if policyErr != nil {
					return policyErr
				}
			}
			if err := config.WriteServerSettings(cfg.ConfigDir, cfg.SettingsArgs, values); err != nil {
				return err
			}
			updateConfigMu.Lock()
			for key, value := range values {
				switch key {
				case "update.branch":
					cfg.UpdateBranch, _ = value.(string)
				case "update.auto_install":
					cfg.UpdateAutoInstall, _ = value.(bool)
				case "update.defer_days":
					if n, ok := value.(int64); ok {
						cfg.UpdateDeferDays = int(n)
					} else if n, ok := value.(int); ok {
						cfg.UpdateDeferDays = n
					} else if n, ok := value.(float64); ok {
						cfg.UpdateDeferDays = int(n)
					}
				case "update.cli_min_version":
					cfg.UpdateCLIMinVersion, _ = value.(string)
				case "update.agent_min_version":
					cfg.UpdateAgentMinVersion, _ = value.(string)
				}
			}
			updateConfigMu.Unlock()
			securitySettingsMu.Lock()
			for key, value := range values {
				if _, exists := currentSecuritySettings[key]; exists {
					currentSecuritySettings[key] = value
				}
			}
			securitySettingsMu.Unlock()
			if changedRateLimit {
				if err := rateLimiter.SetLimits(nextRateLimits); err != nil {
					return err
				}
				currentRateLimitSettings = nextRateLimitSettings
			}
			policy := cfg.GeoIPPolicy
			for key, value := range values {
				switch key {
				case "geoip.deny_countries":
					policy.DenyCountries, _ = value.([]string)
				case "geoip.allow_countries":
					policy.AllowCountries, _ = value.([]string)
				case "geoip.unknown_behavior":
					policy.UnknownBehavior, _ = value.(string)
				case "geoip.tor_behavior":
					policy.TorBehavior, _ = value.(string)
				case "geoip.content_restrictions":
					policy.ContentRestrictions, _ = value.(map[string][]string)
				case "geoip.presets":
					policy.Presets, _ = value.(map[string][]string)
				}
			}
			if normalized, err := geoip.NormalizePolicy(policy); err == nil {
				cfg.GeoIPPolicy = normalized
			}
			changedEmail := false
			i2pConfigMu.Lock()
			for key, value := range values {
				switch key {
				case "web.ui.accent":
					runtimeCSSMu.Lock()
					cfg.WebUIAccent = value.(string)
					runtimeCSSMu.Unlock()
				case "notify.webui.duration":
					runtimeCSSMu.Lock()
					cfg.ToastDuration = int(value.(int64))
					runtimeCSSMu.Unlock()
				case "notify.webui.warning_duration":
					runtimeCSSMu.Lock()
					cfg.ToastWarningDuration = int(value.(int64))
					runtimeCSSMu.Unlock()
				case "notify.webui.position":
					cfg.ToastPosition = value.(string)
				case "i2p.enabled":
					cfg.I2PEnabled = value.(bool)
				case "i2p.binary":
					cfg.I2PBinary = value.(string)
				case "i2p.sam_address":
					cfg.I2PSAMAddress = value.(string)
				}
			}
			i2pConfigMu.Unlock()
			emailConfigMu.Lock()
			for key, value := range values {
				switch key {
				case "notify.email.smtp_host":
					cfg.SMTPHost = value.(string)
					changedEmail = true
				case "notify.email.smtp_port":
					cfg.SMTPPort = int(value.(int64))
					changedEmail = true
				case "notify.email.smtp_username":
					cfg.SMTPUsername = value.(string)
					changedEmail = true
				case "notify.email.smtp_tls":
					cfg.SMTPTLS = value.(string)
					changedEmail = true
				case "notify.email.from_name":
					cfg.SMTPFromName = value.(string)
					changedEmail = true
				case "notify.email.from_email":
					cfg.SMTPFromEmail = value.(string)
					changedEmail = true
				}
			}
			emailConfigMu.Unlock()
			if changedEmail {
				_ = configureEmail(10 * time.Second)
			}
			return nil
		},
		DeleteServerSettings: func(keys []string) error {
			return config.RemoveServerSettings(cfg.ConfigDir, cfg.SettingsArgs, keys)
		},
		SaveSMTPPassword: func(password *string) error {
			if err := config.SaveSMTPPassword(cfg.ConfigDir, password); err != nil {
				return err
			}
			emailConfigMu.Lock()
			if password == nil {
				cfg.SMTPPassword = ""
			} else {
				cfg.SMTPPassword = *password
			}
			emailConfigMu.Unlock()
			_ = configureEmail(10 * time.Second)
			return nil
		},
		SaveMetricsToken: func(service, value string) (string, error) {
			return config.SaveMetricsToken(cfg.ConfigDir, service, value)
		},
		OperatorToken: operatorToken,
		RegenerateOperatorToken: func() (string, error) {
			return config.RegenerateOperatorToken(cfg.ConfigDir)
		},
		OperatorTokenInvalid: cfg.OperatorTokenInvalid,
		SecretsUnreadable:    cfg.SecretsUnreadable,
		TokenDefaultExpiry:   cfg.TokenDefaultExpiry, TokenMaxExpiry: cfg.TokenMaxExpiry,
		MaxActiveRequests: cfg.MaxActiveRequests, MaxBodySize: cfg.MaxBodySize,
		SchedulerRunning: schedulerRunning, Scheduler: schedulerControl,
	})
	healthServer = handler
	operation, operationErr := recoverBackupRestoreOperation(cfg.DataDir)
	if operationErr != nil {
		slog.Error("recover backup restore operation state", "error", operationErr)
		healthServer.SetBackupRestoreMaintenance(true)
	} else if backupRestoreRequiresMaintenance(operation) {
		healthServer.SetBackupRestoreMaintenance(true)
	}
	retryKeyserverPublications = handler.RunKeyserverRetry
	if httpsEnabled {
		certificateExpiryTime := certificateExpiry(certificate, certificateLoaded)
		if err := handler.RegisterHealthCheck("certificate_tls", false, func(context.Context) string {
			expiresAt := certificateExpiryTime
			if acmeManager != nil {
				managed, _, loadErr := appssl.LoadConfiguredCertificate(cfg.ConfigDir, cfg.SSLCert, cfg.SSLKey, certificateHostname(cfg), "", time.Now())
				if loadErr != nil {
					return "degraded"
				}
				expiresAt = managed.Leaf.NotAfter
			}
			return certificateHealthStatus(expiresAt, time.Now())
		}); err != nil {
			return fmt.Errorf("register TLS certificate health check: %w", err)
		}
	}
	handler.RefreshHealthSnapshot(ctx)
	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 30 * time.Second
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	var applicationHandler http.Handler = handler
	if acmeManager != nil {
		applicationHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
				acmeManager.HTTPHandler().ServeHTTP(w, r)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}
	if dualPorts && httpsListener != nil {
		ownHosts := append([]string(nil), cfg.SSLLetsEncryptDomains...)
		ownHosts = append(ownHosts, cfg.FQDN)
		applicationHandler = redirectHTTPToHTTPS(applicationHandler, certificateHostname(cfg), httpsPort, ownHosts)
	}
	srv = &http.Server{
		Addr:              address,
		Handler:           applicationHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         tlsConfig,
	}
	var torListener net.Listener
	if cfg.TorEnabled && cfg.TorInstalled {
		backend, listenErr := randomLoopbackListener()
		if listenErr != nil {
			slog.Warn("Tor backend listener unavailable", "error", listenErr)
		} else {
			backendPort := backend.Addr().(*net.TCPAddr).Port
			torService = newTorRuntime(tor.Config{
				Binary: cfg.TorBinary, ConfigDir: cfg.ConfigDir, DataDir: cfg.DataDir,
				BackendPort: backendPort, VirtualPort: 80, UseNetwork: cfg.TorUseNetwork || cfg.TorAllowUserPreference,
			})
			torListener = newTorCircuitListener(backend)
			go torService.Run(ctx)
		}
	}
	if torListener != nil {
		go func() {
			if serveErr := srv.Serve(torListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && ctx.Err() == nil {
				slog.Warn("Tor backend stopped", "error", serveErr)
			}
		}()
		defer func() {
			if err := torListener.Close(); err != nil {
				slog.Warn("close Tor listener", "error", err)
			}
		}()
	}
	if cfg.I2PEnabled {
		go func() {
			if startErr := i2pService.Start(serviceContext); startErr != nil {
				if errors.Is(startErr, i2p.ErrNoProvider) && serviceContext.Err() == nil {
					slog.Warn("no I2P provider is available")
				} else if !errors.Is(startErr, i2p.ErrDisabled) && serviceContext.Err() == nil {
					slog.Warn("I2P eepsite unavailable", "error", startErr)
				}
				return
			}
			state := i2pService.Snapshot()
			slog.Info("I2P eepsite address available", "address", state.Hostname)
		}()
	}
	socksServeErr := make(chan error, 1)
	if socksListener != nil {
		socksService := &gatewayproxy.SOCKS5Server{
			Dialer: torDestinationDialer{tor: torService},
			AllowedSource: func(remote net.Addr) bool {
				return resolverdns.SourceAllowed(socksSourceRanges, remote.String())
			},
		}
		go func() {
			if serveErr := socksService.Serve(serviceContext, socksListener, cfg.MaxActiveRequests); serveErr != nil {
				socksServeErr <- serveErr
			}
		}()
		slog.Info("SOCKS5 listener starting", "address", socksListener.Addr().String())
	}
	var httpProxyService *gatewayproxy.Proxy
	var httpProxyServer *http.Server
	httpProxyServeErr := make(chan error, 1)
	if httpProxyListener != nil {
		destinationDialer := torDestinationDialer{tor: torService}
		httpProxyService = gatewayproxy.New(gatewayproxy.Options{
			Tor: destinationDialer,
			AllowedSource: func(remote string) bool {
				return resolverdns.SourceAllowed(httpProxySourceRanges, remote)
			},
			MaxConcurrent: cfg.MaxActiveRequests, MaxRequestBytes: cfg.MaxBodySize,
		})
		httpProxyServer = &http.Server{
			Handler: server.AccessLogMiddleware(accessLogWriter, cfg.AccessLogType, cfg.AccessLogFormat, httpProxyService), ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20,
		}
		defer httpProxyService.CloseIdleConnections()
		defer func() { _ = httpProxyServer.Close() }()
		go func() {
			if serveErr := httpProxyServer.Serve(httpProxyListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				httpProxyServeErr <- serveErr
			}
		}()
		slog.Info("HTTP proxy listener starting", "address", httpProxyListener.Addr().String())
	}
	serveErr := make(chan error, 2)
	mainListener := listener
	if httpsEnabled && !dualPorts && tlsConfig != nil {
		mainListener = tls.NewListener(listener, tlsConfig)
	}
	go func() {
		serveErr <- srv.Serve(mainListener)
	}()
	if dualPorts && httpsListener != nil {
		if tlsConfig == nil {
			return errors.New("HTTPS listener has no TLS configuration")
		}
		go func() {
			serveErr <- srv.Serve(tls.NewListener(httpsListener, tlsConfig))
		}()
	}
	if acmeManager != nil {
		go func() {
			issueContext, cancel := context.WithTimeout(serviceContext, 60*time.Second)
			defer cancel()
			if issueErr := acmeManager.IssueOrRenew(issueContext); issueErr != nil {
				slog.Error("initial Let's Encrypt certificate request failed", "error", issueErr)
			} else if cfg.SSLLetsEncryptChallenge == "dns-01" && store != nil {
				if secretErr := store.SetAppSecret(issueContext, "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); secretErr != nil {
					slog.Error("record successful DNS-01 validation", "error", secretErr)
				}
			}
		}()
	}
	startupReadyErr := make(chan error, 1)
	if updateAttempt != "" {
		go func() {
			deadline := time.NewTimer(60 * time.Second)
			defer deadline.Stop()
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
				response := httptest.NewRecorder()
				srv.Handler.ServeHTTP(response, request)
				if response.Code == http.StatusOK {
					if err := updatepkg.WriteReadyMarker(filepath.Join(cfg.DataDir, "update"), updateAttempt); err != nil {
						startupReadyErr <- err
					}
					return
				}
				select {
				case <-deadline.C:
					startupReadyErr <- errors.New("updated server did not become ready within 60 seconds")
					return
				case <-serviceContext.Done():
					startupReadyErr <- errors.New("updated server stopped before readiness")
					return
				case <-ticker.C:
				}
			}
		}()
	}
	slog.Info("server starting", "address", listener.Addr().String(), "version", cfg.Version)
	dnsServeErr := make(chan error, 3)
	if dnsPacketConn != nil && dnsStreamListener != nil {
		go func() {
			if serveErr := dnsResolver.ServeUDP(serviceContext, dnsPacketConn); serveErr != nil {
				dnsServeErr <- fmt.Errorf("serve DNS datagrams: %w", serveErr)
			}
		}()
		go func() {
			if serveErr := dnsResolver.ServeTCP(serviceContext, dnsStreamListener); serveErr != nil {
				dnsServeErr <- fmt.Errorf("serve DNS streams: %w", serveErr)
			}
		}()
		if dnsTLSListener != nil {
			go func() {
				if serveErr := dnsResolver.ServeTCP(serviceContext, tls.NewListener(dnsTLSListener, tlsConfig)); serveErr != nil {
					dnsServeErr <- fmt.Errorf("serve DNS-over-TLS: %w", serveErr)
				}
			}()
		}
		slog.Info("DNS listeners starting", "udp", dnsPacketConn.LocalAddr().String(), "tcp", dnsStreamListener.Addr().String(), "tls", listenerAddress(dnsTLSListener))
	}
	userName, groupName := effectiveIdentity()
	mode := strings.TrimSpace(cfg.Mode)
	if mode == "prod" {
		mode = "production"
	}
	if mode == "dev" || mode == "devel" {
		mode = "development"
	}
	if mode == "" {
		mode = "production"
	}
	if cfg.Debug {
		mode += " [debugging]"
	}
	urls := startupBannerURLs(cfg, httpsEnabled, dualPorts, httpsPort)
	onionURL, i2pURL := "", ""
	if torService != nil {
		if address := torService.OnionHostname(); address != "" {
			onionURL = "http://" + address
		}
	}
	if state := i2pService.Snapshot(); state.Running && state.Hostname != "" {
		i2pURL = "http://" + state.Hostname
	}
	setupURL := ""
	if setupTokenBanner != "" {
		setupURL, _ = handler.BuildStartupURL("/server/" + cfg.AdminPath + "/setup")
	}
	adminToken := ""
	if cfg.OperatorTokenGenerated {
		adminToken = operatorToken
	}
	var forceColor *bool
	switch strings.ToLower(strings.TrimSpace(cfg.Color)) {
	case "on":
		enabled := true
		forceColor = &enabled
	case "off":
		disabled := false
		forceColor = &disabled
	}
	if err := serverbanner.Print(serverbanner.ServerBannerInfo{
		AppName: "Casanon", Version: cfg.Version, AppMode: mode,
		StartupDatetime: time.Now().Format("January 02, 2006 at 15:04:05 MST"), URLs: urls,
		OnionURL: onionURL, I2PURL: i2pURL, AdminToken: adminToken, SetupURL: setupURL,
		RunUser: userName, RunGroup: groupName, Lang: cfg.Language, ForceColor: forceColor,
	}); err != nil {
		return fmt.Errorf("print startup banner: %w", err)
	}
	if setupTokenBanner != "" && stdoutIsTerminal() {
		if _, err := fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", setupTokenBanner); err != nil {
			return fmt.Errorf("display initial setup token: %w", err)
		}
	}
	select {
	case err := <-startupReadyErr:
		return err
	case err := <-i2pServeErr:
		return err
	case err := <-socksServeErr:
		return fmt.Errorf("serve SOCKS clients: %w", err)
	case err := <-httpProxyServeErr:
		return fmt.Errorf("serve HTTP proxy clients: %w", err)
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve requests: %w", err)
	case err := <-dnsServeErr:
		return err
	case <-serviceContext.Done():
		if restoreActive.Load() || updateRestartRequested.Load() {
			select {
			case <-restoreRestart:
			case <-ctx.Done():
			}
		}
		goto shutdown
	case <-restoreRestart:
		goto shutdown
	case <-ctx.Done():
		cancelServices()
		goto shutdown
	}

shutdown:
	slog.Info("server shutdown requested")
	shutdownStarted := time.Now()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if httpProxyServer != nil {
		if err := httpProxyServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful HTTP proxy shutdown: %w", err)
		}
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	slog.Info("HTTP servers shut down", "duration", time.Since(shutdownStarted).String())
	serveCount := 1
	if dualPorts && httpsListener != nil {
		serveCount++
	}
	for range serveCount {
		err := <-serveErr
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve requests during shutdown: %w", err)
		}
	}
	if (updateRestartRequested.Load() || restoreActive.Load()) && ctx.Err() == nil {
		return service.ErrRestartRequested
	}
	return nil
}

func cloneRateLimitSettings(settings map[string]any) map[string]any {
	cloned := make(map[string]any, len(settings))
	for key, value := range settings {
		cloned[key] = value
	}
	return cloned
}

func rateLimitPolicy(settings map[string]any) (map[ratelimit.Class]ratelimit.Limit, error) {
	limits := ratelimit.DefaultLimits()
	for name, class := range map[string]ratelimit.Class{
		"read": ratelimit.Read, "write": ratelimit.Write, "health": ratelimit.Health,
		"strict": ratelimit.Strict, "auth_failures": ratelimit.AuthFailures,
		"file_upload": ratelimit.FileUpload,
	} {
		requests, requestsOK := positiveSettingInt(settings["limit."+name+".requests"])
		window, windowOK := positiveSettingInt(settings["limit."+name+".window"])
		if !requestsOK || requests > ratelimit.MaxRequests || !windowOK || time.Duration(window)*time.Second > ratelimit.MaxWindow {
			return nil, fmt.Errorf("invalid rate-limit settings for %s", name)
		}
		limits[class] = ratelimit.Limit{Requests: requests, Window: time.Duration(window) * time.Second}
	}
	for key, class := range map[string]ratelimit.Class{"prefix_requests": ratelimit.AuthPrefix, "global_requests": ratelimit.AuthGlobal} {
		requests, ok := positiveSettingInt(settings["limit.auth_failures."+key])
		if !ok || requests > ratelimit.MaxRequests {
			return nil, fmt.Errorf("invalid rate-limit setting limit.auth_failures.%s", key)
		}
		limits[class] = ratelimit.Limit{Requests: requests, Window: limits[ratelimit.AuthFailures].Window}
	}
	global, ok := positiveSettingInt(settings["limit.global_burst"])
	if !ok || global > ratelimit.MaxRequests {
		return nil, errors.New("invalid rate-limit setting limit.global_burst")
	}
	burst := limits[ratelimit.GlobalBurst]
	burst.Requests = global
	limits[ratelimit.GlobalBurst] = burst
	return limits, nil
}

func positiveSettingInt(value any) (int, bool) {
	var number int64
	switch typed := value.(type) {
	case int:
		number = int64(typed)
	case int64:
		number = typed
	case int32:
		number = int64(typed)
	case uint:
		if uint64(typed) > uint64(^uint(0)>>1) {
			return 0, false
		}
		number = int64(typed)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(typed))
		if err != nil {
			return 0, false
		}
		number = int64(parsed)
	default:
		return 0, false
	}
	if number < 1 || int64(int(number)) != number {
		return 0, false
	}
	return int(number), true
}

func emailApplicationURL(cfg config.ServerConfig, httpsEnabled bool) string {
	scheme := "http"
	if httpsEnabled {
		scheme = "https"
	}
	host := cfg.FQDN
	if host == "" {
		host = "localhost"
	}
	httpPort, httpsPort, _, portErr := listenerPorts(cfg.Port, cfg.SSLEnabled)
	port := httpPort
	if httpsEnabled {
		port = httpsPort
	}
	if portErr != nil {
		port = cfg.Port
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") || port == "" {
		port = ""
	} else {
		port = ":" + port
	}
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "/"
	}
	if !strings.HasPrefix(baseURL, "/") {
		baseURL = "/" + baseURL
	}
	return scheme + "://" + host + port + strings.TrimRight(baseURL, "/")
}

func listenerAddress(listener net.Listener) string {
	if listener == nil {
		return "disabled"
	}
	return listener.Addr().String()
}

func certificateHostname(cfg config.ServerConfig) string {
	if domain := strings.TrimSpace(strings.Split(os.Getenv("DOMAIN"), ",")[0]); domain != "" {
		if strings.Contains(domain, "://") {
			if parsed, err := url.Parse(domain); err == nil {
				domain = parsed.Hostname()
			}
		}
		if host, _, err := net.SplitHostPort(domain); err == nil {
			domain = host
		}
		return strings.TrimSuffix(strings.ToLower(domain), ".")
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.FQDN)), ".")
}

func certificateHealthStatus(expiresAt, now time.Time) string {
	if expiresAt.IsZero() || !expiresAt.After(now) {
		return "error"
	}
	if expiresAt.Sub(now) < 7*24*time.Hour {
		return "degraded"
	}
	return "ok"
}

func certificateExpiry(certificate tls.Certificate, loaded bool) time.Time {
	if !loaded || certificate.Leaf == nil {
		return time.Time{}
	}
	return certificate.Leaf.NotAfter.UTC()
}

func schedulerTaskEnabled(cfg config.ServerConfig, name string, logger *slog.Logger) bool {
	if enabled, exists := cfg.SchedulerEnabled[name]; exists && !enabled && (name == "geoip_update" || name == "blocklist_update") {
		return false
	}
	if enabled, exists := cfg.SchedulerEnabled[name]; exists && !enabled {
		logger.Warn("required scheduler task cannot be disabled", "task", name)
	}
	return true
}

func schedulerTaskSchedule(cfg config.ServerConfig, name, fallback string) string {
	if value := cfg.SchedulerSchedules[name]; value != "" {
		return value
	}
	return fallback
}

func schedulerTaskRetryDelay(cfg config.ServerConfig, name string) time.Duration {
	if value := cfg.SchedulerRetryDelay[name]; value > 0 {
		return value
	}
	return 5 * time.Minute
}

func schedulerTaskTimeout(cfg config.ServerConfig, name string) time.Duration {
	if value := cfg.SchedulerTimeout[name]; value > 0 {
		return value
	}
	return time.Hour
}

func openSchedulerLogger(logDir string) (io.Closer, *slog.Logger, error) {
	if logDir == "" {
		return nil, nil, errors.New("log directory is required for scheduler logging")
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(logDir, 0700); err != nil {
		return nil, nil, err
	}
	path := filepath.Join(logDir, "scheduler.log")
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("scheduler log path %s is not a regular file", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, slog.New(slog.NewJSONHandler(file, nil)), nil
}

func openAccessLogger(logDir, fileName string) (io.Closer, io.Writer, error) {
	if logDir == "" {
		return nil, nil, errors.New("log directory is required for access logging")
	}
	if fileName == "" {
		fileName = "access.log"
	}
	if filepath.Base(fileName) != fileName || strings.ContainsAny(fileName, "/\\") || strings.ContainsAny(fileName, "\x00\r\n") {
		return nil, nil, errors.New("access log filename must be a single filename")
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(logDir, 0700); err != nil {
		return nil, nil, err
	}
	path := filepath.Join(logDir, fileName)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("access log path %s is not a regular file", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, file, nil
}

func mergeServerSettings(base, overrides map[string]any) map[string]any {
	for key, value := range overrides {
		base[key] = value
	}
	return base
}

func stdoutIsTerminal() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func randomPort(address string) (string, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		number, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return "", fmt.Errorf("generate random port: %w", err)
		}
		candidate := 64000 + int(number.Int64())
		listenAddress := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(candidate))
		listener, err := net.Listen("tcp", listenAddress)
		if err == nil {
			if closeErr := listener.Close(); closeErr != nil {
				return "", fmt.Errorf("close port probe: %w", closeErr)
			}
			return strconv.Itoa(candidate), nil
		}
	}
	return "", errors.New("no available port in the range 64000-64999")
}

func randomLoopbackListener() (net.Listener, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		number, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return nil, fmt.Errorf("generate Tor backend port: %w", err)
		}
		port := 64000 + int(number.Int64())
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return listener, nil
		}
	}
	return nil, errors.New("no available Tor backend port in the range 64000-64999")
}

func effectiveIdentity() (string, string) {
	current, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getegid())
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		return current.Username, strconv.Itoa(os.Getegid())
	}
	return current.Username, group.Name
}

func startupBannerURLs(cfg config.ServerConfig, httpsEnabled, dualPorts bool, httpsPort string) []string {
	host := strings.Trim(strings.TrimSpace(cfg.FQDN), "[]")
	if host == "" {
		return nil
	}
	httpPort, _, _, err := listenerPorts(cfg.Port, cfg.SSLEnabled)
	if err != nil {
		return nil
	}
	urls := make([]string, 0, 2)
	appendURL := func(port string, secure bool) {
		if port == "" {
			return
		}
		scheme, defaultPort := "http", "80"
		if secure {
			scheme, defaultPort = "https", "443"
		}
		address := host
		if port != defaultPort {
			address = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			address = "[" + host + "]"
		}
		base := strings.Trim(cfg.BaseURL, "/")
		if base != "" {
			base = "/" + base
		}
		urls = append(urls, scheme+"://"+address+base)
	}
	if dualPorts {
		appendURL(httpPort, false)
		appendURL(httpsPort, true)
	} else {
		appendURL(httpPort, httpsEnabled)
	}
	return urls
}
