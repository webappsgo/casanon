package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/webappsgo/casanon/src/client/tui"
	"github.com/webappsgo/casanon/src/common/clihelp"
	"github.com/webappsgo/casanon/src/common/console"
	"github.com/webappsgo/casanon/src/common/display"
	"github.com/webappsgo/casanon/src/common/terminal"
	"github.com/webappsgo/casanon/src/common/theme"
	"github.com/webappsgo/casanon/src/config"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
	ProjectName  = "casanon"
	ProjectOrg   = "webappsgo"
	InternalName = "casanon"
)

func init() {
	BuildDate = buildDate(BuildEpoch)
}

var ErrAuthentication = errors.New("your API token was rejected (revoked, expired or no longer valid); run 'casanon-cli login' to re-authenticate")

var (
	ErrLoginRejected    = errors.New("invalid credentials or second factor")
	ErrPermissionDenied = errors.New("permission denied")
	ErrNotFound         = errors.New("resource not found")
	ErrInvalidInput     = errors.New("server rejected the input")
	ErrConfiguration    = errors.New("invalid client configuration")
)

type cliConfig struct {
	Server struct {
		Primary    string   `yaml:"primary"`
		APIVersion string   `yaml:"api_version"`
		AdminPath  string   `yaml:"admin_path"`
		Timeout    string   `yaml:"timeout"`
		Retry      int      `yaml:"retry"`
		RetryDelay string   `yaml:"retry_delay"`
		Cluster    []string `yaml:"cluster"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Output struct {
		Format  string `yaml:"format"`
		Color   string `yaml:"color"`
		Emoji   *bool  `yaml:"emoji"`
		Pager   string `yaml:"pager"`
		Quiet   bool   `yaml:"quiet"`
		Verbose bool   `yaml:"verbose"`
	} `yaml:"output"`
	TUI struct {
		Enabled *bool  `yaml:"enabled"`
		Mouse   *bool  `yaml:"mouse"`
		Unicode *bool  `yaml:"unicode"`
		Theme   string `yaml:"theme"`
	} `yaml:"tui"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	Log struct {
		Level  string `yaml:"level"`
		File   string `yaml:"file"`
		Rotate string `yaml:"rotate"`
		Keep   string `yaml:"keep"`
	} `yaml:"log"`
	Cache struct {
		Enabled *bool  `yaml:"enabled"`
		TTL     string `yaml:"ttl"`
		MaxSize string `yaml:"max_size"`
	} `yaml:"cache"`
	Update struct {
		Auto bool `yaml:"auto"`
	} `yaml:"update"`
	Debug    bool           `yaml:"debug"`
	Defaults map[string]any `yaml:"defaults"`
}

func main() {
	name := filepath.Base(os.Args[0])
	os.Exit(runClient(os.Args[1:], name, os.Stdout, os.Stderr))
}

func envPrefix(project string) string {
	var value strings.Builder
	for _, char := range strings.ToUpper(project) {
		if char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			value.WriteRune(char)
		} else {
			value.WriteByte('_')
		}
	}
	return strings.Trim(value.String(), "_")
}

func ensureUserDirectories() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve user home: %w", err)
	}
	var directories []string
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = filepath.Join(home, "AppData", "Local")
		}
		root := filepath.Join(base, ProjectOrg, InternalName)
		directories = []string{filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "log")}
	} else {
		directories = []string{
			filepath.Join(home, ".local", "share", ProjectOrg, InternalName),
			filepath.Join(home, ".cache", ProjectOrg, InternalName),
			filepath.Join(home, ".local", "log", ProjectOrg, InternalName),
		}
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create %s: %w", directory, err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(directory, 0700); err != nil {
				return fmt.Errorf("secure %s: %w", directory, err)
			}
		}
	}
	return nil
}

func runClient(args []string, name string, stdout, stderr io.Writer) int {
	projectPrefix := envPrefix(ProjectName)
	if len(args) == 1 && args[0] == "help" {
		printHelp(stdout, name)
		return 0
	}
	if len(args) > 1 && args[len(args)-1] == "help" {
		if containsArgument(args[:len(args)-1], "--admin") {
			printAdminHelp(stdout, name)
		} else if containsArgument(args[:len(args)-1], "--shell") {
			_ = clihelp.Print(stdout, name, name+" --shell [command]", clihelp.Section{Title: "Shell commands", Items: []clihelp.Item{{Name: "--shell completions [SHELL]", Description: "Print shell completion definitions"}, {Name: "--shell init [SHELL]", Description: "Print shell initialization"}}})
		} else {
			printHelp(stdout, name)
		}
		return 0
	}
	if _, found := commandHelp(args, "admin"); found {
		printAdminHelp(stdout, name)
		return 0
	}
	if _, found := commandHelp(args, "shell"); found {
		_ = clihelp.Print(stdout, name, name+" --shell [command]", clihelp.Section{Title: "Shell commands", Items: []clihelp.Item{{Name: "--shell completions [SHELL]", Description: "Print shell completion definitions"}, {Name: "--shell init [SHELL]", Description: "Print shell initialization"}}})
		return 0
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "Server URL")
	token := fs.String("token", "", "API token")
	tokenFile := fs.String("token-file", "", "Read API token from file")
	configPath := fs.String("config", "", "Configuration profile or file")
	format := fs.String("format", envOr(projectPrefix+"_OUTPUT_FORMAT", "table"), "Output format: table, json, or plain")
	shell := fs.String("shell", "", "Shell integration command")
	debug := fs.Bool("debug", false, "Enable debug output")
	admin := fs.Bool("admin", false, "Run an administration command")
	color := fs.String("color", envOr(projectPrefix+"_OUTPUT_COLOR", "auto"), "Color output: auto, on, off")
	language := fs.String("lang", "", "Language for output")
	showHelp := fs.Bool("help", false, "Show help")
	fs.BoolVar(showHelp, "h", false, "Show help")
	showVersion := fs.Bool("version", false, "Show version")
	fs.BoolVar(showVersion, "v", false, "Show version")
	if err := fs.Parse(args); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v; run '%s --help'\n", err, name)
		return 2
	}
	if *showHelp {
		printHelp(stdout, name)
		return 0
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n", name, Version, CommitID, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	}
	if err := ensureUserDirectories(); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: initialize client directories: %v\n", err)
		return 78
	}
	cfg, resolvedConfig, err := loadClientConfig(*configPath)
	if err != nil {
		writeClientReadError(stderr, err)
		return 78
	}
	applyClientConfigDefaults(&cfg)
	explicitTokenFile := *tokenFile != ""
	if *token == "" && explicitTokenFile {
		path := *tokenFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(resolvedConfig), path)
		}
		value, readErr := readCredential(path)
		if readErr != nil {
			writeClientReadError(stderr, readErr)
			return 2
		}
		*token = value
	}
	if *token == "" {
		*token = os.Getenv(projectPrefix + "_TOKEN")
	}
	if *token == "" {
		*token = os.Getenv("TOKEN")
	}
	if *token == "" {
		*token = cfg.Auth.Token
	}
	if *token == "" && cfg.Auth.TokenFile != "" {
		path := cfg.Auth.TokenFile
		if !filepath.IsAbs(path) {
			configRoot, rootErr := clientConfigRoot()
			if rootErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error: resolve client config directory: %v\n", rootErr)
				return 78
			}
			path = filepath.Join(configRoot, path)
		}
		value, readErr := readCredential(path)
		if readErr == nil {
			*token = value
		} else if !errors.Is(readErr, os.ErrNotExist) {
			writeClientReadError(stderr, readErr)
			return 2
		}
	}
	formatWasSet := false
	colorWasSet := false
	debugWasSet := false
	serverFlagWasSet := false
	tokenFlagWasSet := false
	fs.Visit(func(current *flag.Flag) {
		switch current.Name {
		case "format":
			formatWasSet = true
		case "color":
			colorWasSet = true
		case "debug":
			debugWasSet = true
		case "server":
			serverFlagWasSet = true
		case "token":
			tokenFlagWasSet = true
		}
	})
	var serverCandidates []serverCandidate
	if serverFlagWasSet {
		serverCandidates = append(serverCandidates, serverCandidate{URL: *server, Source: "--server", Explicit: true})
	}
	if value := os.Getenv(projectPrefix + "_SERVER_PRIMARY"); value != "" {
		serverCandidates = append(serverCandidates, serverCandidate{URL: value, Source: projectPrefix + "_SERVER_PRIMARY", Explicit: true})
	}
	if domain := domainServer(os.Getenv("DOMAIN"), os.Getenv("PORT")); domain != "" {
		serverCandidates = append(serverCandidates, serverCandidate{URL: domain, Source: "DOMAIN/PORT", Explicit: true})
	}
	if cfg.Server.Primary != "" {
		serverCandidates = append(serverCandidates, serverCandidate{URL: cfg.Server.Primary, Source: "server.primary"})
	}
	for _, clusterURL := range cfg.Server.Cluster {
		serverCandidates = append(serverCandidates, serverCandidate{URL: clusterURL, Source: "server.cluster"})
	}
	if OfficialSite != "" {
		serverCandidates = append(serverCandidates, serverCandidate{URL: OfficialSite, Source: "OfficialSite"})
	}
	if !formatWasSet && os.Getenv(projectPrefix+"_OUTPUT_FORMAT") == "" && cfg.Output.Format != "" {
		*format = cfg.Output.Format
	}
	if !colorWasSet && os.Getenv(projectPrefix+"_OUTPUT_COLOR") == "" && cfg.Output.Color != "" {
		*color = cfg.Output.Color
	}
	if !debugWasSet {
		*debug = cfg.Debug
		if value := os.Getenv(projectPrefix + "_DEBUG"); value != "" {
			parsed, parseErr := config.ParseBool(value, false)
			if parseErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error: invalid %s value %q\n", projectPrefix+"_DEBUG", value)
				return 2
			}
			*debug = parsed
		}
	}
	if emojiValue := os.Getenv(projectPrefix + "_OUTPUT_EMOJI"); emojiValue != "" {
		parsed, parseErr := config.ParseBool(emojiValue, false)
		if parseErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error: invalid %s value %q\n", projectPrefix+"_OUTPUT_EMOJI", emojiValue)
			return 2
		}
		cfg.Output.Emoji = &parsed
	}
	if *token == "" {
		configRoot, rootErr := clientConfigRoot()
		if rootErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error: resolve client config directory: %v\n", rootErr)
			return 78
		}
		value, readErr := readCredential(filepath.Join(configRoot, "token"))
		if readErr == nil {
			*token = value
		} else if errors.Is(readErr, errUnsafeCredentialPermissions) {
			writeClientReadError(stderr, readErr)
		}
	}
	if *shell != "" {
		if err := writeShellCommand(stdout, *shell, fs.Args(), name); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		return 0
	}
	forceColor, err := parseColorOverride(*color)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v; run '%s --help'\n", err, name)
		return 2
	}
	if *language != "" && !validLanguageTag(*language) {
		_, _ = fmt.Fprintf(stderr, "Error: invalid language code %q; run '%s --help'\n", *language, name)
		return 2
	}
	if *admin && fs.NArg() == 0 {
		printAdminHelp(stdout, name)
		return 0
	}
	if *format != "table" && *format != "json" && *format != "plain" {
		_, _ = fmt.Fprintln(stderr, "Error: --format must be table, json, or plain")
		return 2
	}
	timeout := 30 * time.Second
	if cfg.Server.Timeout != "" {
		configured, parseErr := time.ParseDuration(cfg.Server.Timeout)
		if parseErr != nil || configured < time.Second || configured > 10*time.Minute {
			_, _ = fmt.Fprintf(stderr, "Error: invalid server.timeout %q (expected 1s through 10m)\n", cfg.Server.Timeout)
			return 78
		}
		timeout = configured
	}
	if value := os.Getenv(projectPrefix + "_SERVER_TIMEOUT"); value != "" {
		configured, parseErr := time.ParseDuration(value)
		if parseErr != nil || configured < time.Second || configured > 10*time.Minute {
			_, _ = fmt.Fprintf(stderr, "Error: invalid %s value %q\n", projectPrefix+"_SERVER_TIMEOUT", value)
			return 2
		}
		timeout = configured
	}
	client := &http.Client{Timeout: timeout}
	configuredPrimary := cfg.Server.Primary
	selected, attempted, explicitFailure, discoveryErr := discoverServerCandidates(client, serverCandidates, *token)
	if discoveryErr != nil && explicitFailure {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", discoveryErr)
		return 2
	}
	if discoveryErr == nil {
		*server = selected.URL
		cfg.Server.Primary = selected.URL
		cfg.Server.APIVersion = selected.APIVersion
		if selected.Source == "--server" && !serverPrimaryWasValid(client, configuredPrimary, *token) {
			if err := saveServerPrimary(resolvedConfig, selected.URL); err != nil {
				_, _ = fmt.Fprintf(stderr, "Error: save validated server URL: %v\n", err)
				return 78
			}
		}
	} else if fs.NArg() > 0 {
		if len(attempted) == 0 {
			_, _ = fmt.Fprintf(stderr, "Error: --server is required; set %s_SERVER_PRIMARY, DOMAIN/PORT, server.primary, a cluster node, or a verified OfficialSite in cli.yml\n", projectPrefix)
		} else {
			_, _ = fmt.Fprintf(stderr, "Error: cannot discover Casanon server: %v\n", discoveryErr)
		}
		return 2
	}
	if fs.NArg() == 0 {
		cfg.Auth.Token = *token
		if discoveryErr != nil {
			cfg.Server.Primary = ""
		}
		return runInteractiveClient(cfg, resolvedConfig, name, stdout, stderr)
	}
	serverVersion := selected.Version
	if serverVersion != "" && majorVersion(serverVersion) != "" && majorVersion(Version) != "" && majorVersion(serverVersion) != majorVersion(Version) {
		_, _ = fmt.Fprintf(stderr, "Warning: CLI version %s and server version %s have different major versions.\n", Version, serverVersion)
	}
	languageCode := *language
	if languageCode == "" {
		languageCode = languageFromEnvironment(os.Getenv("LANG"))
		if languageCode == "" {
			if configured, ok := cfg.Defaults["lang"].(string); ok && configured != "auto" {
				languageCode = configured
			}
		}
	}
	if len(fs.Args()) == 1 && fs.Args()[0] == "login" {
		loginErr := loginClient(client, strings.TrimRight(*server, "/"), cfg.Server.APIVersion, resolvedConfig, stdout, stderr)
		if loginErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", loginErr)
			return exitCode(loginErr)
		}
		return 0
	}
	if len(fs.Args()) == 1 && fs.Args()[0] == "logout" {
		if err := clearSavedToken(resolvedConfig); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: remove saved token: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "Saved token removed.")
		return 0
	}
	var commandErr error
	if *admin {
		commandErr = runAdmin(client, strings.TrimRight(*server, "/"), cfg.Server.APIVersion, cfg.Server.AdminPath, *token, *format, fs.Args(), stdout)
	} else {
		commandErr = runConfigured(client, strings.TrimRight(*server, "/"), *token, *format, fs.Args(), stdout, languageCode, *debug, console.ColorEnabled(forceColor), resolvedConfig, &cfg)
	}
	if commandErr != nil {
		if errors.Is(commandErr, ErrAuthentication) {
			invalidateCachedCredentials(resolvedConfig, cfg.Auth.TokenFile)
			_, _ = fmt.Fprintf(stderr, "error: your API token was rejected (revoked, expired or no longer valid). Run '%s login' to re-authenticate.\n", name)
		} else {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", commandErr)
		}
		return exitCode(commandErr)
	}
	if tokenFlagWasSet && *token != "" {
		baseURL := strings.TrimRight(*server, "/")
		if _, err := validateClientToken(context.Background(), client, baseURL, cfg.Server.APIVersion, *token); err == nil {
			existingTokenValid := false
			if cfg.Auth.Token != "" {
				_, existingErr := validateClientToken(context.Background(), client, baseURL, cfg.Server.APIVersion, cfg.Auth.Token)
				existingTokenValid = !errors.Is(existingErr, ErrAuthentication)
			}
			if err := storeValidatedExplicitToken(resolvedConfig, *token, existingTokenValid); err != nil {
				_, _ = fmt.Fprintf(stderr, "Error: save validated API token: %v\n", err)
				return 78
			}
		}
	}
	return 0
}

func applyClientConfigDefaults(cfg *cliConfig) {
	if cfg.Server.APIVersion == "" {
		cfg.Server.APIVersion = "v1"
	}
	if cfg.Server.AdminPath == "" {
		cfg.Server.AdminPath = "administration"
	}
	if cfg.Server.Timeout == "" {
		cfg.Server.Timeout = "30s"
	}
	if cfg.Server.Retry == 0 {
		cfg.Server.Retry = 3
	}
	if cfg.Server.RetryDelay == "" {
		cfg.Server.RetryDelay = "1s"
	}
	if cfg.Output.Format == "" {
		cfg.Output.Format = "table"
	}
	if cfg.Output.Color == "" {
		cfg.Output.Color = "auto"
	}
	if cfg.Output.Pager == "" {
		cfg.Output.Pager = "auto"
	}
	if cfg.TUI.Enabled == nil {
		value := true
		cfg.TUI.Enabled = &value
	}
	if cfg.TUI.Mouse == nil {
		value := true
		cfg.TUI.Mouse = &value
	}
	if cfg.TUI.Unicode == nil {
		value := true
		cfg.TUI.Unicode = &value
	}
	if cfg.TUI.Theme == "" {
		cfg.TUI.Theme = "dark"
	}
	if cfg.Display.Mode == "" {
		cfg.Display.Mode = "auto"
	}
	if cfg.Log.Level == "" {
		cfg.Log.Level = "warn"
	}
	if cfg.Log.Rotate == "" {
		cfg.Log.Rotate = "weekly,50MB"
	}
	if cfg.Log.Keep == "" {
		cfg.Log.Keep = "none"
	}
	if cfg.Cache.TTL == "" {
		cfg.Cache.TTL = "5m"
	}
	if cfg.Cache.MaxSize == "" {
		cfg.Cache.MaxSize = "100MB"
	}
	if cfg.Cache.Enabled == nil {
		value := true
		cfg.Cache.Enabled = &value
	}
}

func serverPrimaryWasValid(client *http.Client, primary, token string) bool {
	if !validServerURL(primary) {
		return false
	}
	_, _, err := discoverServer(client, strings.TrimRight(primary, "/"), token)
	return err == nil
}

func saveServerPrimary(configPath, serverURL string) error {
	root, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, root) {
		return errors.New("cannot save a server URL to an external read-only config file")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = make(map[string]any)
		values["server"] = server
	}
	server["primary"] = serverURL
	updated, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writePrivateConfig(configPath, updated)
}

func saveClientSetup(configPath, serverURL, token string, setDefault bool) error {
	if !validServerURL(serverURL) {
		return errors.New("server URL is invalid")
	}
	if token != "" && (strings.ContainsAny(token, "\r\n\x00") || len(token) > 4096) {
		return errors.New("API token contains invalid characters or exceeds the size limit")
	}
	root, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, root) {
		return errors.New("cannot save setup values to an external read-only config file")
	}
	if err := updateClientSetupFile(configPath, serverURL, token); err != nil {
		return err
	}
	if !setDefault {
		return nil
	}
	defaultConfig := filepath.Join(root, "cli.yml")
	if filepath.Clean(configPath) == filepath.Clean(defaultConfig) {
		return nil
	}
	if _, _, err := loadClientConfig(""); err != nil {
		return fmt.Errorf("load default client config: %w", err)
	}
	return updateClientSetupFile(defaultConfig, serverURL, token)
}

func updateClientSetupFile(path, serverURL, token string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		server = make(map[string]any)
		values["server"] = server
	}
	server["primary"] = serverURL
	authConfig, ok := values["auth"].(map[string]any)
	if !ok {
		authConfig = make(map[string]any)
		values["auth"] = authConfig
	}
	authConfig["token"] = token
	delete(authConfig, "token_file")
	updated, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, updated)
}

func runInteractiveClient(cfg cliConfig, configPath, name string, stdout, stderr io.Writer) int {
	env := display.DetectDisplayEnv()
	mode, err := selectClientMode(env, cfg.Display.Mode)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		if errors.Is(err, ErrConfiguration) {
			return 78
		}
		return 2
	}
	canTUI := mode == display.DisplayModeTUI && (cfg.TUI.Enabled == nil || *cfg.TUI.Enabled)
	size := terminal.GetTerminalSize()
	inline := env.IsDumbTerminal() || size.Cols < 40 || !canTUI
	if cfg.Server.Primary == "" {
		if !env.IsTerminal || !term.IsTerminal(int(os.Stdin.Fd())) {
			printHelp(stdout, name)
			_, _ = fmt.Fprintln(stderr, "Error: no server is configured and setup requires an interactive terminal; set server.primary in cli.yml")
			return 2
		}
		if mode == display.DisplayModeTUI && cfg.TUI.Enabled != nil && !*cfg.TUI.Enabled && strings.EqualFold(strings.TrimSpace(cfg.Display.Mode), "tui") {
			_, _ = fmt.Fprintln(stderr, "Error: tui_unavailable: tui.enabled is false")
			return 2
		}
		if inline {
			cfg, err = runInlineSetupWizard(cfg, configPath, stdout, stderr)
		} else {
			cfg, err = runTUISetupWizard(cfg, configPath)
		}
		if errors.Is(err, tui.ErrPromptCancelled) {
			return 0
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: setup failed: %v\n", err)
			return 1
		}
		if mode != display.DisplayModeTUI || !canTUI || env.IsDumbTerminal() {
			printHelp(stdout, name)
			return 0
		}
	}
	if mode != display.DisplayModeTUI || !canTUI {
		printHelp(stdout, name)
		_, _ = fmt.Fprintln(stderr, "Error: interactive client requires a full-screen terminal; configure server.primary in cli.yml or run a command")
		return 2
	}
	return runClientTUI(cfg, configPath, stdout, stderr)
}

func runTUISetupWizard(cfg cliConfig, configPath string) (cliConfig, error) {
	var setup discoveredServer
	setupToken := cfg.Auth.Token
	client := &http.Client{Timeout: 30 * time.Second}
	themeMode := resolvedTUITheme(cfg.TUI.Theme)
	forceColor, err := clientColorOverride(cfg.Output.Color)
	if err != nil {
		return cfg, err
	}
	_, promptErr := tui.Prompt(context.Background(), tui.FormOptions{
		Title: "Casanon CLI setup",
		Intro: "No server is configured. Connect to a Casanon server to continue.",
		Theme: themeMode, Colored: console.ColorEnabled(forceColor), Unicode: cfg.TUI.Unicode,
		Fields: []tui.FormField{
			{Name: "server", Label: "Server URL", Placeholder: "https://", Required: true, MaxLength: 2048, Validate: validateServerFormURL},
			{Name: "token", Label: "API token (optional)", Help: "The token is masked while you edit it.", Value: cfg.Auth.Token, Secret: true, MaxLength: 4096},
			{Name: "save", Label: "Save to configuration", Toggle: true, Initial: true, OnLabel: "Save", OffLabel: "Do not save"},
			{Name: "default", Label: "Set as default server", Toggle: true, Initial: false, OnLabel: "Yes", OffLabel: "No"},
		},
		Validate: func(values tui.FormValues) error {
			save, _ := values.Bool("save")
			setDefault, _ := values.Bool("default")
			if setDefault && !save {
				return errors.New("save to configuration must be enabled before setting a default server")
			}
			return nil
		},
		Submit: func(ctx context.Context, values tui.FormValues) (tui.FormSubmitResult, error) {
			serverURL := strings.TrimRight(strings.TrimSpace(values["server"]), "/")
			token := strings.TrimSpace(values["token"])
			apiVersion, serverVersion, err := discoverServerContext(ctx, client, serverURL, token)
			if err != nil {
				return tui.FormSubmitResult{}, fmt.Errorf("server discovery failed: %w", err)
			}
			setupToken = token
			if token != "" {
				kind, err := validateClientToken(ctx, client, serverURL, apiVersion, token)
				if err != nil {
					return tui.FormSubmitResult{}, err
				}
				serverVersion += " (token kind: " + kind + ")"
			}
			save, _ := values.Bool("save")
			setDefault, _ := values.Bool("default")
			if save {
				if err := saveClientSetup(configPath, serverURL, token, setDefault); err != nil {
					return tui.FormSubmitResult{}, err
				}
			}
			setup = discoveredServer{URL: serverURL, APIVersion: apiVersion, Version: serverVersion}
			return tui.FormSubmitResult{Message: "Connection verified with Casanon " + serverVersion + ".", Complete: true}, nil
		},
	})
	if promptErr != nil {
		return cfg, promptErr
	}
	cfg.Server.Primary = setup.URL
	cfg.Server.APIVersion = setup.APIVersion
	cfg.Auth.Token = setupToken
	return cfg, nil
}

func runInlineSetupWizard(cfg cliConfig, configPath string, stdout, stderr io.Writer) (cliConfig, error) {
	reader := bufio.NewReader(os.Stdin)
	if _, err := fmt.Fprint(stderr, "Server URL: "); err != nil {
		return cfg, err
	}
	serverURL, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return cfg, err
	}
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if err := validateServerFormURL(serverURL); err != nil {
		return cfg, err
	}
	token, err := readOptionalHiddenInput(stderr, "API token (optional; press Enter to skip): ")
	if err != nil {
		return cfg, err
	}
	save, err := readChoice(reader, stderr, "Save to configuration [Y/n]: ", true)
	if err != nil {
		return cfg, err
	}
	setDefault, err := readChoice(reader, stderr, "Set as default server [y/N]: ", false)
	if err != nil {
		return cfg, err
	}
	if setDefault && !save {
		return cfg, errors.New("save to configuration must be enabled before setting a default server")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	apiVersion, serverVersion, err := discoverServerContext(context.Background(), client, serverURL, token)
	if err != nil {
		return cfg, fmt.Errorf("server discovery failed: %w", err)
	}
	if token != "" {
		kind, checkErr := validateClientToken(context.Background(), client, serverURL, apiVersion, token)
		if checkErr != nil {
			return cfg, checkErr
		}
		_, _ = fmt.Fprintf(stderr, "Token kind: %s\n", kind)
	}
	if save {
		if err := saveClientSetup(configPath, serverURL, token, setDefault); err != nil {
			return cfg, err
		}
		_, _ = fmt.Fprintln(stdout, "Connection verified and settings saved.")
	} else {
		_, _ = fmt.Fprintln(stdout, "Connection verified. Settings apply to this run only.")
	}
	cfg.Server.Primary = serverURL
	cfg.Server.APIVersion = apiVersion
	cfg.Auth.Token = token
	if serverVersion != "" && majorVersion(serverVersion) != "" && majorVersion(Version) != "" && majorVersion(serverVersion) != majorVersion(Version) {
		_, _ = fmt.Fprintf(stderr, "Warning: CLI version %s and server version %s have different major versions.\n", Version, serverVersion)
	}
	return cfg, nil
}

func validateServerFormURL(serverURL string) error {
	if !validServerURL(strings.TrimSpace(serverURL)) {
		return errors.New("server URL must be an absolute HTTP or HTTPS URL without credentials, query, or fragment")
	}
	return nil
}

func readChoice(reader *bufio.Reader, output io.Writer, prompt string, defaultValue bool) (bool, error) {
	if _, err := fmt.Fprint(output, prompt); err != nil {
		return false, err
	}
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "y", "yes":
		return defaultValue || strings.TrimSpace(value) != "", nil
	case "n", "no":
		return false, nil
	default:
		return false, errors.New("enter yes or no")
	}
}

func resolvedTUITheme(themeMode string) string {
	themeMode = strings.ToLower(strings.TrimSpace(themeMode))
	if themeMode != "light" && themeMode != "system" {
		return "dark"
	}
	if themeMode == "system" {
		if theme.IsTerminalDarkTheme() {
			return "dark"
		}
		return "light"
	}
	return themeMode
}

func runClientTUI(cfg cliConfig, configPath string, stdout, stderr io.Writer) int {
	themeMode := resolvedTUITheme(cfg.TUI.Theme)
	forceColor, err := clientColorOverride(cfg.Output.Color)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 78
	}
	options := tui.Options{
		Title:   ProjectName + " CLI",
		Theme:   themeMode,
		Colored: console.ColorEnabled(forceColor),
		Mouse:   cfg.TUI.Mouse,
		Unicode: cfg.TUI.Unicode,
		Entries: []tui.Entry{
			{ID: "health", Title: "Server health", Description: "Query server health"},
			{ID: "login", Title: "Sign in", Description: "Sign in and save an API token"},
			{ID: "logout", Title: "Sign out", Description: "Remove the locally saved API token"},
		},
		OnSelect: func(ctx context.Context, entry tui.Entry) (tui.ActionResult, error) {
			switch entry.ID {
			case "health":
				if cfg.Server.Primary == "" {
					return tui.ActionResult{}, errors.New("set server.primary in cli.yml before querying health")
				}
				client := &http.Client{Timeout: 30 * time.Second}
				var output bytes.Buffer
				if err := runConfigured(client, cfg.Server.Primary, cfg.Auth.Token, "table", []string{"health"}, &output, "", false, false, configPath, &cfg); err != nil {
					return tui.ActionResult{}, err
				}
				return tui.ActionResult{Message: strings.TrimSpace(output.String())}, nil
			case "login":
				if cfg.Server.Primary == "" {
					return tui.ActionResult{}, errors.New("set server.primary in cli.yml before signing in")
				}
				client := &http.Client{Timeout: 30 * time.Second}
				apiVersion, _, err := discoverServer(client, strings.TrimRight(cfg.Server.Primary, "/"), "")
				if err != nil {
					return tui.ActionResult{}, err
				}
				if err := loginClient(client, strings.TrimRight(cfg.Server.Primary, "/"), apiVersion, configPath, stdout, stderr); err != nil {
					return tui.ActionResult{}, err
				}
				return tui.ActionResult{Message: "Login successful."}, nil
			case "logout":
				if err := clearSavedToken(configPath); err != nil {
					return tui.ActionResult{}, err
				}
				return tui.ActionResult{Message: "Saved token removed."}, nil
			default:
				return tui.ActionResult{}, fmt.Errorf("unknown client action %q", entry.ID)
			}
		},
	}
	if err := tui.Run(context.Background(), options); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func clientColorOverride(value string) (*bool, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	return parseColorOverride(value)
}

func selectClientMode(env display.DisplayEnv, requested string) (display.DisplayMode, error) {
	mode := strings.ToLower(strings.TrimSpace(requested))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "gui":
		return display.DisplayModeHeadless, errors.New("gui_unavailable: this static client was built without GUI support")
	case "tui":
		if !env.IsTerminal || env.IsDumbTerminal() {
			return display.DisplayModeHeadless, errors.New("tui_unavailable: an interactive non-dumb terminal is required")
		}
		return display.DisplayModeTUI, nil
	case "auto":
		if env.IsDumbTerminal() {
			return display.DisplayModeCLI, nil
		}
		if env.IsSSH || env.IsMosh {
			if env.IsTerminal {
				return display.DisplayModeTUI, nil
			}
			return display.DisplayModeHeadless, nil
		}
		if env.IsTerminal {
			return display.DisplayModeTUI, nil
		}
		return display.DisplayModeHeadless, nil
	default:
		return display.DisplayModeHeadless, fmt.Errorf("%w: invalid display.mode %q (expected auto, gui, or tui)", ErrConfiguration, requested)
	}
}

func loginClient(client *http.Client, baseURL, apiVersion, configPath string, output, diagnostics io.Writer) error {
	if !validAPIVersion(apiVersion) {
		return fmt.Errorf("%w: server.api_version %q", ErrConfiguration, apiVersion)
	}
	reader := bufio.NewReader(os.Stdin)
	if _, err := fmt.Fprint(diagnostics, "Username or email: "); err != nil {
		return err
	}
	username, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read username: %w", err)
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username or email is required")
	}
	password, err := readPasswordInput(diagnostics, "Password: ")
	if err != nil {
		return err
	}
	result, err := authPost(client, baseURL, apiVersion, "login", map[string]string{"username": username, "password": password})
	if err != nil {
		return err
	}
	if result.Requires2FA {
		if result.PartialToken == "" {
			return errors.New("login response requested two-factor authentication without a partial token")
		}
		if _, err := fmt.Fprint(diagnostics, "Second factor [code/recovery]: "); err != nil {
			return err
		}
		method, err := reader.ReadString('\n')
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return fmt.Errorf("read second-factor method: %w", err)
			}
		}
		var endpoint, field string
		switch strings.ToLower(strings.TrimSpace(method)) {
		case "", "code", "c":
			endpoint, field = "2fa", "code"
		case "recovery", "recovery-key", "r":
			endpoint, field = "recovery/use", "recovery_key"
		default:
			return errors.New("second-factor method must be code or recovery")
		}
		secret, err := readHiddenInput(reader, diagnostics, "Two-factor "+strings.ReplaceAll(field, "_", " ")+": ")
		if err != nil {
			return err
		}
		result, err = authPost(client, baseURL, apiVersion, endpoint, map[string]string{"partial_token": result.PartialToken, field: secret})
		if err != nil {
			return err
		}
	}
	if result.Token == "" || !strings.HasPrefix(result.Token, "adm_") {
		return errors.New("login response did not contain a supported Bearer token")
	}
	if err := saveAuthToken(configPath, result.Token); err != nil {
		return fmt.Errorf("save authentication token: %w", err)
	}
	_, _ = fmt.Fprintln(output, "Login successful; token saved to the selected client configuration.")
	return nil
}

type authResult struct {
	Token        string `json:"token"`
	Requires2FA  bool   `json:"requires_2fa"`
	PartialToken string `json:"partial_token"`
}

func authPost(client *http.Client, baseURL, apiVersion, endpoint string, payload map[string]string) (authResult, error) {
	var result authResult
	body, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	request, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/"+apiVersion+"/server/auth/"+endpoint, strings.NewReader(string(body)))
	if err != nil {
		return result, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
	response, err := client.Do(request)
	if err != nil {
		return result, fmt.Errorf("authentication request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		return result, ErrLoginRejected
	}
	var envelope struct {
		OK   bool       `json:"ok"`
		Data authResult `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
		return result, fmt.Errorf("decode authentication response: %w", err)
	}
	if response.StatusCode >= http.StatusBadRequest || !envelope.OK {
		return result, fmt.Errorf("authentication request rejected with status %d", response.StatusCode)
	}
	return envelope.Data, nil
}

func readHiddenInput(_ *bufio.Reader, diagnostics io.Writer, prompt string) (string, error) {
	value, err := readHiddenInputRaw(diagnostics, prompt)
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("credential input cannot be empty")
	}
	return value, nil
}

func readPasswordInput(diagnostics io.Writer, prompt string) (string, error) {
	value, err := readHiddenInputRaw(diagnostics, prompt)
	if err != nil {
		return "", err
	}
	if err := validatePasswordInput(value); err != nil {
		return "", err
	}
	return value, nil
}

func validatePasswordInput(value string) error {
	if value == "" {
		return errors.New("password cannot be empty")
	}
	if strings.TrimSpace(value) != value {
		return errors.New("password cannot start or end with whitespace")
	}
	return nil
}

func readOptionalHiddenInput(diagnostics io.Writer, prompt string) (string, error) {
	value, err := readHiddenInputRaw(diagnostics, prompt)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(value), nil
}

func readHiddenInputRaw(diagnostics io.Writer, prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("secure credential input requires an interactive terminal")
	}
	if _, err := fmt.Fprint(diagnostics, prompt); err != nil {
		return "", err
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(diagnostics)
	if err != nil {
		return "", fmt.Errorf("read hidden input: %w", err)
	}
	return string(value), nil
}

func saveAuthToken(configPath, token string) error {
	root, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, root) {
		return errors.New("cannot save credentials to an external read-only config file")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	auth, ok := values["auth"].(map[string]any)
	if !ok {
		auth = make(map[string]any)
		values["auth"] = auth
	}
	if current, ok := auth["token"].(string); ok && current != "" {
		return errors.New("configuration already contains a token; refusing to overwrite it")
	}
	auth["token"] = token
	updated, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writePrivateConfig(configPath, updated)
}

func storeValidatedExplicitToken(configPath, token string, existingTokenValid bool) error {
	if existingTokenValid {
		return nil
	}
	root, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, root) {
		return nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	auth, ok := values["auth"].(map[string]any)
	if !ok {
		auth = make(map[string]any)
		values["auth"] = auth
	}
	auth["token"] = token
	updated, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writePrivateConfig(configPath, updated)
}

func clearSavedToken(configPath string) error {
	root, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, root) {
		return errors.New("cannot modify an external read-only config file")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	if auth, ok := values["auth"].(map[string]any); ok {
		delete(auth, "token")
		delete(auth, "token_file")
	}
	updated, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(configPath, updated); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(filepath.Dir(configPath), "token")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writePrivateConfig(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".cli.yml-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func discoverServer(client *http.Client, baseURL, token string) (string, string, error) {
	return discoverServerContext(context.Background(), client, baseURL, token)
}

func discoverServerContext(ctx context.Context, client *http.Client, baseURL, token string) (string, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/autodiscover", nil)
	if err != nil {
		return "", "", fmt.Errorf("build autodiscovery request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", "", fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("server returned status %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			API     struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
		return "", "", fmt.Errorf("invalid response: %w", err)
	}
	if !envelope.OK || !strings.EqualFold(envelope.Data.Name, ProjectName) {
		return "", "", errors.New("response does not identify a Casanon server")
	}
	version := envelope.Data.API.CurrentVersion
	if !validAPIVersion(version) {
		return "", "", fmt.Errorf("server advertised invalid API version %q", version)
	}
	return version, envelope.Data.Version, nil
}

func validateClientToken(ctx context.Context, client *http.Client, baseURL, apiVersion, token string) (string, error) {
	if token == "" {
		return "", errors.New("API token is empty")
	}
	if !validAPIVersion(apiVersion) {
		return "", fmt.Errorf("%w: server.api_version %q", ErrConfiguration, apiVersion)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/"+apiVersion+"/server/auth/check", nil)
	if err != nil {
		return "", fmt.Errorf("build token-check request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("check API token: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		return "", ErrAuthentication
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token check returned status %d", response.StatusCode)
	}
	var result struct {
		Kind  string `json:"kind"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return "", fmt.Errorf("decode token-check response: %w", err)
	}
	switch result.Kind {
	case "operator", "owner", "user":
	default:
		return "", errors.New("token check response contained an unsupported token kind")
	}
	return result.Kind, nil
}

type serverCandidate struct {
	URL      string
	Source   string
	Explicit bool
}

type discoveredServer struct {
	URL        string
	APIVersion string
	Version    string
	Source     string
}

func discoverServerCandidates(client *http.Client, candidates []serverCandidate, token string) (discoveredServer, []string, bool, error) {
	var attempted []string
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		candidate.URL = strings.TrimRight(strings.TrimSpace(candidate.URL), "/")
		if candidate.URL == "" {
			continue
		}
		if _, exists := seen[candidate.URL]; exists {
			continue
		}
		seen[candidate.URL] = struct{}{}
		var checkErr error
		if !validServerURL(candidate.URL) {
			checkErr = errors.New("URL is not an absolute HTTP or HTTPS server URL")
		} else {
			apiVersion, version, err := discoverServer(client, candidate.URL, token)
			if err == nil {
				return discoveredServer{URL: candidate.URL, APIVersion: apiVersion, Version: version, Source: candidate.Source}, attempted, false, nil
			}
			checkErr = err
		}
		attempted = append(attempted, candidate.URL+" ("+candidate.Source+"): "+checkErr.Error())
		if candidate.Explicit {
			return discoveredServer{}, attempted, true, fmt.Errorf("server candidate %s from %s failed autodiscovery: %w", candidate.URL, candidate.Source, checkErr)
		}
	}
	if len(attempted) == 0 {
		return discoveredServer{}, attempted, false, errors.New("no Casanon server URL was configured")
	}
	return discoveredServer{}, attempted, false, fmt.Errorf("no server candidate passed Casanon autodiscovery: %s", strings.Join(attempted, "; "))
}

func majorVersion(version string) string {
	version = strings.TrimPrefix(version, "v")
	parts := strings.SplitN(version, ".", 2)
	if len(parts) == 0 || parts[0] == "" || !regexp.MustCompile(`^[0-9]+$`).MatchString(parts[0]) {
		return ""
	}
	return parts[0]
}

func printAdminHelp(output io.Writer, name string) {
	_ = clihelp.Print(output, name+" administration commands", name+" --admin server RESOURCE VERB [ID] [--data FILE]", clihelp.Section{Title: "Mounted server administration resources", Items: []clihelp.Item{
		{Name: "settings list|get|set", Description: "Read or patch server settings"},
		{Name: "metrics list|set", Description: "Read or patch metrics settings"},
		{Name: "blocklist list|set|create|remove|stats|check|update", Description: "Manage blocklist sources"},
		{Name: "admins invite|invites|revoke|count|disable|enable|remove", Description: "Manage administrator invitations and accounts"},
		{Name: "updates list|set|check|apply|dismiss", Description: "Manage server updates"},
		{Name: "backup list|set", Description: "Read or patch backup settings"},
		{Name: "security list|set", Description: "Read or patch security settings"},
		{Name: "--format MODE", Description: "Output format: table, json, or plain"},
		{Name: "--data FILE", Description: "Request JSON body; use - to read standard input"},
	}})
}

func runAdmin(client *http.Client, baseURL, apiVersion, adminPath, token, format string, args []string, output io.Writer) error {
	if token == "" || !strings.HasPrefix(token, "adm_") {
		return ErrAuthentication
	}
	if !validAPIVersion(apiVersion) {
		return fmt.Errorf("%w: server.api_version %q", ErrConfiguration, apiVersion)
	}
	if adminPath == "" {
		adminPath = "administration"
	}
	if !regexp.MustCompile(`^[a-z0-9-]{1,64}$`).MatchString(adminPath) {
		return fmt.Errorf("%w: server.admin_path is invalid", ErrConfiguration)
	}
	if len(args) < 3 || args[0] != "server" {
		return errors.New("usage: --admin server RESOURCE VERB [ID] [--data FILE]")
	}
	method, path, body, err := adminRequest(args[1:])
	if err != nil {
		return err
	}
	request, err := http.NewRequest(method, strings.TrimRight(baseURL, "/")+"/api/"+apiVersion+"/server/"+adminPath+path, body)
	if err != nil {
		return fmt.Errorf("build admin request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("cannot reach Casanon server: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		return ErrAuthentication
	}
	if response.StatusCode == http.StatusForbidden {
		return ErrPermissionDenied
	}
	if response.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if response.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("server rejected the request with status %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read admin response: %w", err)
	}
	var envelope struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
		Error string         `json:"error"`
	}
	if err := json.Unmarshal(responseBody, &envelope); err != nil {
		return fmt.Errorf("decode admin response: %w", err)
	}
	if !envelope.OK {
		if envelope.Error == "" {
			envelope.Error = "server returned an unsuccessful response"
		}
		return errors.New(envelope.Error)
	}
	if format == "json" {
		_, err = output.Write(append(responseBody, '\n'))
		return err
	}
	var decoded any
	if err := json.Unmarshal(envelope.Data, &decoded); err != nil {
		return fmt.Errorf("decode admin response data: %w", err)
	}
	return writeAdminData(output, decoded, format)
}

func adminRequest(args []string) (string, string, io.Reader, error) {
	if len(args) < 2 {
		return "", "", nil, errors.New("usage: --admin server RESOURCE VERB [ID]")
	}
	resource, verb := args[0], args[1]
	path := ""
	method := http.MethodGet
	var body io.Reader
	id := ""
	if len(args) > 2 && !strings.HasPrefix(args[2], "--") {
		id = url.PathEscape(args[2])
	}
	base := map[string]string{
		"settings": "/settings", "metrics": "/metrics", "blocklist": "/network/blocklists",
		"admins": "/admins", "updates": "/updates", "backup": "/backup/settings", "security": "/security/settings",
	}[resource]
	if base == "" {
		return "", "", nil, fmt.Errorf("unsupported admin resource %q", resource)
	}
	switch resource + ":" + verb {
	case "settings:list", "metrics:list", "blocklist:list", "admins:invites", "admins:count", "updates:list", "backup:list", "security:list":
		path = base
		if resource == "admins" {
			path += "/" + verb
		}
	case "settings:set", "metrics:set", "backup:set", "security:set":
		method, path = http.MethodPatch, base
	case "blocklist:set":
		method, path = http.MethodPatch, base
	case "blocklist:stats":
		path = base + "/stats"
	case "blocklist:check":
		if id == "" { return "", "", nil, errors.New("blocklist check requires an IP address") }
		path = base + "/check/" + id
	case "blocklist:update":
		method, path = http.MethodPost, base + "/update"
		if id != "" { path += "/" + id }
	case "blocklist:create":
		method, path = http.MethodPost, base + "/sources"
	case "blocklist:remove":
		if id == "" { return "", "", nil, errors.New("blocklist remove requires a source ID") }
		method, path = http.MethodDelete, base + "/sources/" + id
	case "admins:invite":
		method, path = http.MethodPost, base + "/invite"
	case "admins:revoke", "admins:remove":
		if id == "" { return "", "", nil, errors.New("admin removal requires an ID or username") }
		method, path = http.MethodDelete, base + "/invites/" + id
		if verb == "remove" { path = base + "/" + id }
	case "admins:disable", "admins:enable":
		if id == "" { return "", "", nil, errors.New("admin action requires a username") }
		method, path = http.MethodPost, base + "/" + id + "/" + verb
	case "updates:set":
		method, path = http.MethodPatch, base
	case "updates:check", "updates:apply", "updates:dismiss":
		method, path = http.MethodPost, base + "/" + verb
	default:
		return "", "", nil, fmt.Errorf("unsupported %s verb %q", resource, verb)
	}
	for i := 2; i < len(args); i++ {
		if args[i] == "--data" {
			if i+1 >= len(args) { return "", "", nil, errors.New("--data requires a file path or -") }
			var data []byte
			var err error
			if args[i+1] == "-" { data, err = io.ReadAll(os.Stdin) } else { data, err = os.ReadFile(args[i+1]) }
			if err != nil { return "", "", nil, fmt.Errorf("read admin JSON body: %w", err) }
			if !json.Valid(data) { return "", "", nil, errors.New("admin request body must be valid JSON") }
			body = bytes.NewReader(data)
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--") {
			key := strings.TrimPrefix(args[i], "--")
			value := "true"
			if strings.Contains(key, "=") {
				parts := strings.SplitN(key, "=", 2)
				key, value = parts[0], parts[1]
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				value = args[i+1]
				i++
			}
			if key == "force" {
				continue
			}
			var fields map[string]any
			if body != nil {
				data, err := io.ReadAll(body)
				if err != nil { return "", "", nil, fmt.Errorf("read admin JSON body: %w", err) }
				if err := json.Unmarshal(data, &fields); err != nil { return "", "", nil, errors.New("--data JSON must be an object when combined with field flags") }
			} else { fields = make(map[string]any) }
			var parsed any
			if json.Unmarshal([]byte(value), &parsed) != nil { parsed = value }
			fields[key] = parsed
			data, err := json.Marshal(fields)
			if err != nil { return "", "", nil, fmt.Errorf("encode admin fields: %w", err) }
			body = bytes.NewReader(data)
		}
	}
	return method, path, body, nil
}

func writeAdminData(output io.Writer, data any, format string) error {
	if format == "plain" {
		return json.NewEncoder(output).Encode(data)
	}
	rows, ok := data.([]any)
	if !ok || len(rows) == 0 { return json.NewEncoder(output).Encode(data) }
	first, ok := rows[0].(map[string]any)
	if !ok { return json.NewEncoder(output).Encode(data) }
	columns := make([]string, 0, len(first))
	for key := range first { columns = append(columns, key) }
	sort.Strings(columns)
	writer := tabwriter.NewWriter(output, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, strings.Join(columns, "\t"))
	for _, row := range rows {
		values, ok := row.(map[string]any); if !ok { continue }
		cells := make([]string, len(columns)); for i, key := range columns { cells[i] = fmt.Sprint(values[key]) }
		_, _ = fmt.Fprintln(writer, strings.Join(cells, "\t"))
	}
	return writer.Flush()
}

func invalidateCachedCredentials(configPath, tokenFile string) {
	configRoot, err := clientConfigRoot()
	if err != nil || !isWithinDirectory(configPath, configRoot) {
		return
	}
	data, err := os.ReadFile(configPath)
	if err == nil {
		var root map[string]any
		if yaml.Unmarshal(data, &root) == nil {
			if auth, ok := root["auth"].(map[string]any); ok {
				delete(auth, "token")
			}
			if updated, marshalErr := yaml.Marshal(root); marshalErr == nil {
				_ = os.WriteFile(configPath, updated, 0600)
				_ = os.Chmod(configPath, 0600)
			}
		}
	}
	if tokenFile != "" {
		if !filepath.IsAbs(tokenFile) {
			tokenFile = filepath.Join(filepath.Dir(configPath), tokenFile)
		}
		if isWithinDirectory(tokenFile, configRoot) {
			_ = os.Remove(tokenFile)
		}
	}
	_ = os.Remove(filepath.Join(filepath.Dir(configPath), "token"))
}

func clientConfigRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home: %w", err)
	}
	if os.Getenv("APPDATA") != "" {
		return filepath.Join(os.Getenv("APPDATA"), ProjectOrg, InternalName), nil
	}
	return filepath.Join(home, ".config", ProjectOrg, InternalName), nil
}

func loadClientConfig(selector string) (cliConfig, string, error) {
	var cfg cliConfig
	root, err := clientConfigRoot()
	if err != nil {
		return cfg, "", fmt.Errorf("resolve user home: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return cfg, "", fmt.Errorf("resolve user home: %w", err)
	}
	path := filepath.Join(root, "cli.yml")
	if selector != "" {
		if strings.HasPrefix(selector, "~/") {
			selector = filepath.Join(home, selector[2:])
		}
		if filepath.IsAbs(selector) {
			path = selector
		} else {
			path = filepath.Join(root, selector)
		}
		if filepath.Ext(path) == "" {
			if _, e := os.Stat(path + ".yml"); e == nil {
				path += ".yml"
			} else if _, e = os.Stat(path + ".yaml"); e == nil {
				path += ".yaml"
			} else {
				path += ".yml"
			}
		}
	}
	if isWithinDirectory(path, root) {
		if err := os.MkdirAll(root, 0700); err != nil {
			return cfg, path, fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(root, 0700); err != nil {
			return cfg, path, fmt.Errorf("secure config directory: %w", err)
		}
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) && isWithinDirectory(path, root) {
		if err := os.WriteFile(path, []byte(defaultClientConfig), 0600); err != nil {
			return cfg, path, err
		}
		info, err = os.Stat(path)
	}
	if err != nil {
		return cfg, path, fmt.Errorf("read config file %s: %w", path, err)
	}
	if err := checkCredentialFilePermissions(path, info.Mode()); err != nil {
		return cfg, path, fmt.Errorf("config file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, path, fmt.Errorf("read config file %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, path, fmt.Errorf("parse config file %s: %w", path, err)
	}
	return cfg, path, nil
}

const defaultClientConfig = "server:\n" +
	"  primary: \"\"\n  api_version: v1\n  admin_path: administration\n" +
	"  timeout: 30s\n  retry: 3\n  retry_delay: 1s\n  cluster: []\n" +
	"auth:\n  token: \"\"\n  token_file: \"\"\noutput:\n" +
	"  format: table\n  color: auto\n  pager: auto\n  quiet: false\n  verbose: false\nlog:\n" +
	"  level: warn\n  file: \"\"\n  rotate: weekly,50MB\n  keep: none\ncache:\n" +
	"  enabled: true\n  ttl: 5m\n  max_size: 100MB\ntui:\n" +
	"  enabled: true\n  mouse: true\n  unicode: true\n  theme: dark\n" +
	"display:\n  mode: auto\nupdate:\n  auto: false\ndebug: false\n" +
	"defaults:\n  lang: auto\n"

func isWithinDirectory(path, directory string) bool {
	relative, err := filepath.Rel(directory, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func readCredential(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if err := checkCredentialFilePermissions(path, info.Mode()); err != nil {
		return "", fmt.Errorf("credential file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func writeClientReadError(stderr io.Writer, err error) {
	if errors.Is(err, errUnsafeCredentialPermissions) {
		_, _ = fmt.Fprintf(stderr, "Warning: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
}

func domainServer(domain, port string) string {
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		return strings.TrimRight(domain, "/")
	}
	scheme := "https"
	if port == "80" {
		scheme = "http"
	}
	if port != "" && port != "80" && port != "443" {
		return scheme + "://" + domain + ":" + port
	}
	return scheme + "://" + domain
}

func run(client *http.Client, baseURL, token, format string, args []string, stdout io.Writer) error {
	return runWithOptions(client, baseURL, token, format, args, stdout, "", false, false)
}

func runWithOptions(client *http.Client, baseURL, token, format string, args []string, stdout io.Writer, language string, debug, color bool) error {
	return runConfigured(client, baseURL, token, format, args, stdout, language, debug, color, "", nil)
}

func runConfigured(client *http.Client, baseURL, token, format string, args []string, stdout io.Writer, language string, debug, color bool, configPath string, cfg *cliConfig) error {
	if format != "table" && format != "json" && format != "plain" {
		return errors.New("output format must be table, json, or plain")
	}
	if len(args) != 1 || args[0] != "health" {
		return fmt.Errorf("unknown command; available command: health (run with --help)")
	}
	apiVersion := "v1"
	if cfg != nil && cfg.Server.APIVersion != "" {
		apiVersion = cfg.Server.APIVersion
	}
	if !validAPIVersion(apiVersion) {
		return fmt.Errorf("%w: server.api_version %q", ErrConfiguration, apiVersion)
	}
	path := "/api/" + apiVersion + "/server/healthz"
	urls := []string{strings.TrimRight(baseURL, "/")}
	if cfg != nil {
		for _, candidate := range cfg.Server.Cluster {
			candidate = strings.TrimRight(candidate, "/")
			if validServerURL(candidate) && !containsString(urls, candidate) {
				urls = append(urls, candidate)
			}
		}
	}
	var response *http.Response
	var requestErr error
	for _, candidate := range urls {
		req, err := http.NewRequest(http.MethodGet, candidate+path, nil)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
		if format == "plain" {
			req.Header.Set("Accept", "text/plain")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if language != "" {
			req.Header.Set("Accept-Language", language)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if debug {
			_, _ = fmt.Fprintf(os.Stderr, "Debug: GET %s\n", req.URL.Path)
		}
		response, requestErr = client.Do(req)
		if requestErr != nil {
			continue
		}
		if response.StatusCode >= http.StatusInternalServerError {
			status := response.StatusCode
			_ = response.Body.Close()
			response = nil
			requestErr = fmt.Errorf("server returned status %d", status)
			continue
		}
		break
	}
	if response == nil {
		if requestErr == nil {
			requestErr = errors.New("all configured server URLs failed")
		}
		return fmt.Errorf("cannot reach Casanon server at any of %d configured URLs: %w", len(urls), requestErr)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		return ErrAuthentication
	}
	if response.StatusCode == http.StatusForbidden {
		return ErrPermissionDenied
	}
	if response.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if response.StatusCode == http.StatusUnprocessableEntity || response.StatusCode == http.StatusBadRequest {
		return ErrInvalidInput
	}
	if response.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("server rejected the request with status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read health response: %w", err)
	}
	if cfg != nil {
		if cluster := clusterNodes(body); len(cluster) > 0 {
			cfg.Server.Cluster = cluster
			if configPath != "" {
				if err := saveCluster(configPath, cluster); err != nil {
					return fmt.Errorf("save discovered cluster nodes: %w", err)
				}
			}
		}
	}
	if format == "plain" {
		_, err = stdout.Write(body)
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		return nil
	}
	if format == "json" {
		_, err = stdout.Write(body)
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	} else {
		var data map[string]any
		if err := json.Unmarshal(body, &data); err != nil {
			return fmt.Errorf("decode health response: %w", err)
		}
		if err := writeHealthTable(stdout, data, color); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	return nil
}

func validAPIVersion(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == ""
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func clusterNodes(body []byte) []string {
	var response struct {
		Cluster struct {
			Nodes []string `json:"nodes"`
		} `json:"cluster"`
		Data struct {
			Cluster struct {
				Nodes []string `json:"nodes"`
			} `json:"cluster"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &response) != nil {
		return nil
	}
	nodes := response.Cluster.Nodes
	if len(nodes) == 0 {
		nodes = response.Data.Cluster.Nodes
	}
	valid := make([]string, 0, len(nodes))
	for _, node := range nodes {
		node = strings.TrimRight(node, "/")
		if validServerURL(node) && !containsString(valid, node) {
			valid = append(valid, node)
		}
	}
	return valid
}

func saveCluster(configPath string, nodes []string) error {
	configRoot, err := clientConfigRoot()
	if err != nil {
		return err
	}
	if !isWithinDirectory(configPath, configRoot) {
		return nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	root := make(map[string]any)
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		server = make(map[string]any)
		root["server"] = server
	}
	server["cluster"] = nodes
	updated, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(configPath), ".cli.yml-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(updated); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, configPath)
}

func writeHealthTable(w io.Writer, data map[string]any, color bool) error {
	writer := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	keys := []string{"status", "version", "uptime", "mode"}
	for _, key := range keys {
		value, ok := data[key]
		if !ok {
			continue
		}
		text := fmt.Sprint(value)
		if key == "status" && color {
			colorCode := "36"
			switch text {
			case "healthy", "restart_required":
				colorCode = "32"
			case "degraded", "maintenance":
				colorCode = "33"
			case "unhealthy", "shutting_down":
				colorCode = "31"
			}
			text = "\x1b[" + colorCode + "m" + text + "\x1b[0m"
		}
		if _, err := fmt.Fprintf(writer, "%s\t%s\n", strings.ToUpper(key), text); err != nil {
			return err
		}
	}
	return writer.Flush()
}

var languageTagPattern = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)

func validLanguageTag(value string) bool {
	return len(value) <= 35 && languageTagPattern.MatchString(value)
}

func languageFromEnvironment(value string) string {
	if value == "" || value == "C" || value == "POSIX" {
		return ""
	}
	value = strings.SplitN(value, ".", 2)[0]
	value = strings.ReplaceAll(value, "_", "-")
	if validLanguageTag(value) {
		return value
	}
	return ""
}

func parseColorOverride(value string) (*bool, error) {
	switch strings.ToLower(value) {
	case "auto":
		return nil, nil
	case "on", "yes", "1", "true", "enable", "enabled":
		enabled := true
		return &enabled, nil
	case "off", "no", "0", "false", "disable", "disabled":
		enabled := false
		return &enabled, nil
	default:
		return nil, fmt.Errorf("invalid color mode %q", value)
	}
}

func colorizeStatus(text, status string) string {
	colorCode := "36"
	switch status {
	case "healthy", "restart_required":
		colorCode = "32"
	case "degraded", "maintenance":
		colorCode = "33"
	case "unhealthy", "shutting_down":
		colorCode = "31"
	}
	value := `"status": "` + status + `"`
	return strings.Replace(text, value, `"status": "`+"\x1b["+colorCode+"m"+status+"\x1b[0m"+`"`, 1)
}

func exitCode(err error) int {
	if errors.Is(err, ErrAuthentication) {
		return 77
	}
	if errors.Is(err, ErrLoginRejected) {
		return 77
	}
	if errors.Is(err, ErrPermissionDenied) {
		return 77
	}
	if errors.Is(err, ErrNotFound) {
		return 66
	}
	if errors.Is(err, ErrInvalidInput) {
		return 65
	}
	if errors.Is(err, ErrConfiguration) {
		return 78
	}
	if strings.Contains(err.Error(), "cannot reach") {
		return 69
	}
	return 1
}

func printHelp(w io.Writer, name string) {
	_ = clihelp.Print(w, name+" - Casanon command-line client", name+" [flags] COMMAND",
		clihelp.Section{Title: "Commands", Items: []clihelp.Item{
			{Name: "health", Description: "Query server health"},
			{Name: "login", Description: "Sign in and save an API token"},
			{Name: "logout", Description: "Remove the locally saved API token"},
			{Name: "--admin", Description: "Run a Server Admin command"},
		}},
		clihelp.Section{Title: "Flags", Items: []clihelp.Item{
			{Name: "--server URL", Description: "Server URL (or CASANON_SERVER_PRIMARY)"},
			{Name: "--token TOKEN", Description: "API token (or CASANON_TOKEN)"},
			{Name: "--token-file FILE", Description: "Read API token from a protected file"},
			{Name: "--config NAME", Description: "Configuration profile or file"},
			{Name: "--format MODE", Description: "Output format: table, json, or plain"},
			{Name: "--shell COMMAND [SHELL]", Description: "Print shell completions or initialization"},
			{Name: "--debug", Description: "Enable debug output"},
			{Name: "--update [check|yes]", Description: "Check or install a compatible update"},
			{Name: "--color MODE", Description: "auto, on, or off"},
			{Name: "--lang CODE", Description: "Language for output"},
			{Name: "-h, --help", Description: "Show help"},
			{Name: "-v, --version", Description: "Show version"},
		}},
	)
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func buildDate(epoch string) string {
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil {
		return "N/A"
	}
	if seconds <= 0 {
		return "N/A"
	}
	return time.Unix(seconds, 0).UTC().Format("2006-01-02T15:04:05Z")
}

func commandHelp(args []string, commands ...string) (string, bool) {
	for index := 0; index+1 < len(args); index++ {
		if args[index+1] != "--help" && args[index+1] != "-h" && args[index+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[index] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

func containsArgument(args []string, target string) bool {
	for _, argument := range args {
		if argument == target {
			return true
		}
	}
	return false
}

func writeShellCommand(w io.Writer, command string, args []string, binaryName string) error {
	if binaryName == "" {
		return errors.New("client binary name is required")
	}
	if command != "completions" && command != "init" {
		return fmt.Errorf("unknown --shell command %q", command)
	}
	if len(args) > 1 {
		return fmt.Errorf("--shell %s accepts at most one shell name", command)
	}
	shell := ""
	if len(args) == 1 {
		shell = args[0]
	} else {
		shell = filepath.Base(os.Getenv("SHELL"))
		if shell == "" && runtime.GOOS == "windows" {
			shell = "powershell"
		}
	}
	if shell == "pwsh" {
		shell = "powershell"
	}
	if shell == "" {
		return fmt.Errorf("set SHELL or pass a shell name")
	}
	if shell != "bash" && shell != "zsh" && shell != "fish" && shell != "powershell" && shell != "sh" && shell != "dash" && shell != "ksh" {
		return fmt.Errorf("unsupported shell %q", shell)
	}
	if command == "init" {
		if shell == "sh" || shell == "dash" || shell == "ksh" {
			_, err := fmt.Fprintf(w, "# %s has no completions for this shell\n", binaryName)
			return err
		}
		if shell == "fish" {
			_, err := fmt.Fprintf(w, "%s --shell completions fish | source\n", binaryName)
			return err
		}
		if shell == "powershell" {
			_, err := fmt.Fprintf(w, "Invoke-Expression (& %s --shell completions powershell)\n", binaryName)
			return err
		}
		_, err := fmt.Fprintln(w, "eval \"$(casanon-cli --shell completions "+shell+`)"`)
		return err
	}
	if shell == "sh" || shell == "dash" || shell == "ksh" {
		return fmt.Errorf("completions are not supported for %s", shell)
	}
	var script string
	switch shell {
	case "bash":
		functionName := completionFunctionName(binaryName)
		script = fmt.Sprintf("%s() { COMPREPLY=( $(compgen -W '--server --token --token-file --config --format --shell --debug --admin --color --lang --help --version health login logout' -- \"${COMP_WORDS[COMP_CWORD]}\") ); }\ncomplete -F %s %s\n", functionName, functionName, binaryName)
	case "zsh":
		script = fmt.Sprintf("#compdef %s\n_arguments '*:command:(health login logout --server --token --token-file --config --format --shell --debug --admin --color --lang --help --version)'\n", binaryName)
	case "fish":
		script = fmt.Sprintf("complete -c %s -f -a 'health login logout'\ncomplete -c %s -l server -r\ncomplete -c %s -l token -r\ncomplete -c %s -l token-file -r\ncomplete -c %s -l config -r\ncomplete -c %s -l format -r -a 'table json plain'\ncomplete -c %s -l shell -r -a 'completions init'\ncomplete -c %s -l admin -r -a 'server'\ncomplete -c %s -l debug\ncomplete -c %s -l color -r -a 'auto on off'\ncomplete -c %s -l lang -r\ncomplete -c %s -l help\ncomplete -c %s -l version\n", binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName)
	case "powershell":
		script = fmt.Sprintf("Register-ArgumentCompleter -CommandName %q -ScriptBlock { param($wordToComplete) '--server','--token','--token-file','--config','--format','--shell','--admin','--debug','--color','--lang','--help','--version','health','login','logout' | Where-Object { $_ -like \"$wordToComplete*\" } }\n", binaryName)
	}
	_, err := io.WriteString(w, script)
	return err
}

func completionFunctionName(binaryName string) string {
	var result strings.Builder
	result.WriteString("_complete_")
	for _, character := range binaryName {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			result.WriteRune(character)
		} else {
			result.WriteByte('_')
		}
	}
	return result.String()
}
