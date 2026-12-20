package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/common/display"
)

func TestClientBareHelpMatchesHelpFlag(t *testing.T) {
	var flagOutput, bareOutput bytes.Buffer
	if code := runClient([]string{"--help"}, "casanon-cli", &flagOutput, &flagOutput); code != 0 {
		t.Fatalf("--help exit code = %d", code)
	}
	if code := runClient([]string{"help"}, "casanon-cli", &bareOutput, &bareOutput); code != 0 {
		t.Fatalf("bare help exit code = %d", code)
	}
	if flagOutput.String() != bareOutput.String() {
		t.Fatalf("bare help differs from --help:\nflag: %s\nbare: %s", flagOutput.String(), bareOutput.String())
	}
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"health", "help"}, want: flagOutput.String()},
		{args: []string{"--admin", "server", "blocklist", "help"}, want: adminHelpOutput(t)},
	} {
		var output bytes.Buffer
		if code := runClient(test.args, "casanon-cli", &output, &output); code != 0 {
			t.Fatalf("%v exit code = %d", test.args, code)
		}
		if output.String() != test.want {
			t.Errorf("%v output differs from help reference:\n%s", test.args, output.String())
		}
	}
}

func adminHelpOutput(t *testing.T) string {
	t.Helper()
	var output bytes.Buffer
	if code := runClient([]string{"--admin", "--help"}, "casanon-cli", &output, &output); code != 0 {
		t.Fatalf("admin help exit code = %d", code)
	}
	return output.String()
}

func TestClientConfigResolutionSecurityAndCredentialInvalidation(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPDATA", root)
	config, path, err := loadClientConfig("")
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	if config.Server.APIVersion != "v1" || config.Output.Format != "table" || filepath.Base(path) != "cli.yml" {
		t.Fatalf("default client config = %+v at %q", config, path)
	}
	if config.Server.Timeout != "30s" || config.Server.Retry != 3 || config.Output.Color != "auto" || config.Defaults["lang"] != "auto" {
		t.Fatalf("default client settings = %+v", config)
	}
	configRoot := filepath.Dir(path)
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("default config permissions = %v, %v", info, err)
	}
	yamlPath := filepath.Join(configRoot, "profile.yaml")
	if err := os.WriteFile(yamlPath, []byte("server:\n  api_version: v1\nauth:\n  token: cached-test-value\n  token_file: token.secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if config, resolved, err := loadClientConfig("profile"); err != nil || config.Auth.TokenFile != "token.secret" || config.Auth.Token != "cached-test-value" || resolved != yamlPath {
		t.Fatalf("extensionless profile fields were not resolved correctly at %q: %v", resolved, err)
	}
	unsafePath := filepath.Join(configRoot, "unsafe.yml")
	if err := os.WriteFile(unsafePath, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if _, _, err := loadClientConfig(unsafePath); err == nil || !strings.Contains(err.Error(), "unsafe permissions") {
			t.Fatalf("unsafe config permissions error = %v", err)
		}
	}
	malformedPath := filepath.Join(configRoot, "malformed.yml")
	if err := os.WriteFile(malformedPath, []byte("server: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadClientConfig(malformedPath); err == nil || !strings.Contains(err.Error(), "parse config file") {
		t.Fatalf("malformed config error = %v", err)
	}
	tokenPath := filepath.Join(configRoot, "token.secret")
	if err := os.WriteFile(tokenPath, []byte(" cached-token \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := readCredential(tokenPath); err != nil || token != "cached-token" {
		t.Fatalf("readCredential() returned unexpected content or error: %v", err)
	}
	invalidateCachedCredentials(yamlPath, "token.secret")
	updated, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "token:") {
		t.Fatal("invalidated config still contains a cached token")
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("cached token file still exists: %v", err)
	}
}

func TestSelectClientMode(t *testing.T) {
	tests := []struct {
		name     string
		env      display.DisplayEnv
		mode     string
		want     display.DisplayMode
		wantText string
	}{
		{name: "local terminal", env: display.DisplayEnv{IsTerminal: true}, mode: "auto", want: display.DisplayModeTUI},
		{name: "remote overrides forwarded display", env: display.DisplayEnv{HasDisplay: true, IsTerminal: true, IsSSH: true}, mode: "auto", want: display.DisplayModeTUI},
		{name: "dumb terminal", env: display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}, mode: "auto", want: display.DisplayModeCLI},
		{name: "headless", env: display.DisplayEnv{}, mode: "auto", want: display.DisplayModeHeadless},
		{name: "forced GUI is unavailable", env: display.DisplayEnv{HasDisplay: true}, mode: "gui", wantText: "gui_unavailable"},
		{name: "forced TUI requires terminal", env: display.DisplayEnv{}, mode: "tui", wantText: "tui_unavailable"},
		{name: "invalid value is configuration error", env: display.DisplayEnv{IsTerminal: true}, mode: "other", wantText: "invalid display.mode"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectClientMode(test.env, test.mode)
			if test.wantText != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantText) {
					t.Fatalf("selectClientMode() error = %v, want text %q", err, test.wantText)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("selectClientMode() = %v, %v; want %v", got, err, test.want)
			}
		})
	}
}

func TestClientConfigExternalPathMustExist(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	selected := filepath.Join(root, "external.yml")
	if _, _, err := loadClientConfig(selected); err == nil {
		t.Fatal("missing external config was silently created")
	}
	if _, err := os.Stat(selected); !os.IsNotExist(err) {
		t.Fatalf("external config path was created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("APPDATA"), ProjectOrg, InternalName)); !os.IsNotExist(err) {
		t.Fatalf("external config created the default config directory: %v", err)
	}
}

func TestSaveClientSetupWritesCurrentAndDefaultProfilesSecurely(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	_, defaultPath, err := loadClientConfig("")
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(filepath.Dir(defaultPath), "staging.yml")
	if err := os.WriteFile(profilePath, []byte("server:\n  primary: \"\"\nauth:\n  token: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveClientSetup(profilePath, "https://example.test", "usr_example", true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		config, resolved, err := loadClientConfig(path)
		if err != nil {
			t.Fatalf("load updated config %q: %v", path, err)
		}
		if config.Server.Primary != "https://example.test" || config.Auth.Token != "usr_example" || resolved != path {
			t.Fatalf("updated config at %q = %+v", path, config)
		}
		if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("config permissions at %q = %v, %v", path, info, err)
		}
	}
	external := filepath.Join(root, "external.yml")
	if err := os.WriteFile(external, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveClientSetup(external, "https://example.test", "", false); err == nil {
		t.Fatal("saveClientSetup accepted an external config file")
	}
}

func TestSaveAndClearAuthTokenEnforcePrivateConfigScope(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	_, configPath, err := loadClientConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAuthToken(configPath, "adm_test-token"); err != nil {
		t.Fatalf("saveAuthToken: %v", err)
	}
	if info, err := os.Stat(configPath); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("saved config permissions = %v, %v", info, err)
	}
	if err := saveAuthToken(configPath, "adm_replacement"); err == nil {
		t.Fatal("saveAuthToken overwrote an existing credential")
	}
	if err := clearSavedToken(configPath); err != nil {
		t.Fatalf("clearSavedToken: %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "adm_test-token") || strings.Contains(string(data), "token_file") {
		t.Fatalf("cleared configuration retains credentials: %s", data)
	}
	external := filepath.Join(root, "external.yml")
	if err := os.WriteFile(external, []byte("auth: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveAuthToken(external, "adm_external"); err == nil {
		t.Fatal("saveAuthToken modified a config file outside the managed root")
	}
	if err := clearSavedToken(external); err == nil {
		t.Fatal("clearSavedToken modified a config file outside the managed root")
	}
}

func TestValidatedExplicitTokenReplacesOnlyInvalidCachedToken(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	_, configPath, err := loadClientConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAuthToken(configPath, "adm_invalid-cache"); err != nil {
		t.Fatal(err)
	}
	if err := storeValidatedExplicitToken(configPath, "adm_valid-explicit", false); err != nil {
		t.Fatalf("replace invalid cached token: %v", err)
	}
	config, _, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.Auth.Token != "adm_valid-explicit" {
		t.Fatalf("cached token = %q, want validated explicit token", config.Auth.Token)
	}
	if err := storeValidatedExplicitToken(configPath, "adm_other-valid", true); err != nil {
		t.Fatalf("preserve valid cached token: %v", err)
	}
	config, _, err = loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.Auth.Token != "adm_valid-explicit" {
		t.Fatalf("valid cached token was overwritten: %q", config.Auth.Token)
	}
	externalPath := filepath.Join(root, "external.yml")
	if err := os.WriteFile(externalPath, []byte("auth:\n  token: old-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := storeValidatedExplicitToken(externalPath, "adm_valid-explicit", false); err != nil {
		t.Fatalf("ignore external read-only config: %v", err)
	}
	external, err := os.ReadFile(externalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(external), "old-value") {
		t.Fatalf("external config was changed: %s", external)
	}
}

func TestClientEnvironmentPrefixAndURLValidation(t *testing.T) {
	if got := envPrefix("Casanon-CLI"); got != "CASANON_CLI" {
		t.Fatalf("environment prefix = %q", got)
	}
	for _, value := range []string{"https://example.test", "http://127.0.0.1:8080/base"} {
		if !validServerURL(value) {
			t.Errorf("validServerURL(%q) = false", value)
		}
	}
	for _, value := range []string{"example.test", "ftp://example.test", "https://user:pass@example.test", "https://example.test/?token=secret", "https://example.test/#fragment"} {
		if validServerURL(value) {
			t.Errorf("validServerURL(%q) = true", value)
		}
	}
}

func TestDomainServerBuildsOriginFromDomainAndPort(t *testing.T) {
	for _, test := range []struct{ domain, port, want string }{
		{"", "443", ""},
		{"example.test", "80", "http://example.test"},
		{"example.test", "443", "https://example.test"},
		{"example.test", "8443", "https://example.test:8443"},
		{"http://example.test/path/", "8443", "http://example.test/path"},
	} {
		if got := domainServer(test.domain, test.port); got != test.want {
			t.Errorf("domainServer(%q, %q) = %q, want %q", test.domain, test.port, got, test.want)
		}
	}
}

func TestClientCLIRejectsMissingServerAndInvalidOutputOptions(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	t.Setenv("CASANON_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "server required", args: []string{"health"}, want: "--server is required"},
		{name: "output format", args: []string{"--server", "https://example.test", "--format", "xml", "health"}, want: "--format must be table, json, or plain"},
		{name: "color mode", args: []string{"--server", "https://example.test", "--color", "sometimes", "health"}, want: "invalid color mode"},
		{name: "language tag", args: []string{"--server", "https://example.test", "--lang", "en\r\nX-Test", "health"}, want: "invalid language code"},
		{name: "token file", args: []string{"--token-file", "missing-token", "health"}, want: "Error:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if code := runClient(test.args, "casanon-cli", &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), test.want) {
				t.Fatalf("runClient() = %d, stderr %q", code, stderr.String())
			}
		})
	}
}

func TestHealthRequestIdentityAndJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("User-Agent"); got != "casanon-cli/devel" {
			t.Errorf("User-Agent = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer token" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("Accept-Language"); got != "fr-CA" {
			t.Errorf("Accept-Language = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"healthy"}`)
	}))
	defer server.Close()

	var output strings.Builder
	if err := runWithOptions(server.Client(), server.URL, "token", "json", []string{"health"}, &output, "fr-CA", false, false); err != nil {
		t.Fatal(err)
	}
	if output.String() != `{"status":"healthy"}` {
		t.Fatalf("output = %q", output.String())
	}
}

func TestDiscoverServerValidatesCasanonEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("User-Agent"); got != "casanon-cli/devel" {
			t.Errorf("User-Agent = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"Casanon","version":"1.2.3","api":{"current_version":"v1"}}}`)
	}))
	defer server.Close()
	version, serverVersion, err := discoverServer(server.Client(), server.URL, "secret")
	if err != nil || version != "v1" || serverVersion != "1.2.3" {
		t.Fatalf("discoverServer() = %q, %q, %v", version, serverVersion, err)
	}

	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"Other","api":{"current_version":"v1"}}}`)
	}))
	defer invalid.Close()
	if _, _, err := discoverServer(invalid.Client(), invalid.URL, ""); err == nil {
		t.Fatal("discovery accepted a non-Casanon server")
	}
}

func TestDiscoverServerCandidatesSkipInvalidConfiguredValuesButRejectExplicitOnes(t *testing.T) {
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"Other","api":{"current_version":"v1"}}}`)
	}))
	defer invalid.Close()
	valid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"Casanon","version":"1.0.0","api":{"current_version":"v1"}}}`)
	}))
	defer valid.Close()
	candidates := []serverCandidate{
		{URL: invalid.URL, Source: "server.primary"},
		{URL: valid.URL, Source: "cluster node"},
	}
	selected, attempted, explicitFailure, err := discoverServerCandidates(valid.Client(), candidates, "")
	if err != nil || explicitFailure || selected.URL != valid.URL || selected.Source != "cluster node" || len(attempted) != 1 {
		t.Fatalf("discoverServerCandidates() = %+v, %v, %t, %v", selected, attempted, explicitFailure, err)
	}
	_, _, explicitFailure, err = discoverServerCandidates(valid.Client(), []serverCandidate{{URL: invalid.URL, Source: "--server", Explicit: true}, candidates[1]}, "")
	if err == nil || !explicitFailure || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("explicit invalid candidate = %t, %v", explicitFailure, err)
	}
}

func TestValidateClientTokenChecksIdentityAndRejectsInvalidTokens(t *testing.T) {
	valid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/server/auth/check" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer usr_test" {
			t.Error("authorization header was not set")
		}
		_, _ = io.WriteString(w, `{"kind":"user"}`)
	}))
	defer valid.Close()
	kind, err := validateClientToken(context.Background(), valid.Client(), valid.URL, "v1", "usr_test")
	if err != nil || kind != "user" {
		t.Fatalf("validateClientToken() = %q, %v", kind, err)
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer invalid.Close()
	if _, err := validateClientToken(context.Background(), invalid.Client(), invalid.URL, "v1", "bad"); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("invalid token error = %v", err)
	}
}

func TestAdminBlocklistListUsesConfiguredAdminPathAndBearer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/server/custom/network/blocklists" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer adm_test" {
			t.Errorf("authorization header was not set")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"sources":[]}}`)
	}))
	defer server.Close()
	var output strings.Builder
	if err := runAdmin(server.Client(), server.URL, "v1", "custom", "adm_test", "json", []string{"server", "blocklist", "list"}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"sources":[]`) {
		t.Fatalf("output = %q", output.String())
	}
}

func TestAdminBlocklistCommandsAndResponseErrors(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		method string
		path   string
	}{
		{"list", []string{"server", "blocklist", "list"}, http.MethodGet, "/api/v1/server/ops/network/blocklists"},
		{"stats", []string{"server", "blocklist", "stats"}, http.MethodGet, "/api/v1/server/ops/network/blocklists/stats"},
		{"check", []string{"server", "blocklist", "check", "192.0.2.5"}, http.MethodGet, "/api/v1/server/ops/network/blocklists/check/192.0.2.5"},
		{"update all", []string{"server", "blocklist", "update"}, http.MethodPost, "/api/v1/server/ops/network/blocklists/update"},
		{"update source", []string{"server", "blocklist", "update", "feed"}, http.MethodPost, "/api/v1/server/ops/network/blocklists/update/feed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != test.method || r.URL.Path != test.path || r.Header.Get("Authorization") != "Bearer adm_cli-token" {
					t.Errorf("admin request = %s %s authorization=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true,"data":{"items":[]}}`)
			}))
			defer server.Close()
			var output strings.Builder
			if err := runAdmin(server.Client(), server.URL, "v1", "ops", "adm_cli-token", "table", test.args, &output); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), `"items":[]`) {
				t.Fatalf("decoded output = %q", output.String())
			}
		})
	}
	for _, test := range []struct {
		name string
		code int
		want error
	}{{"unauthorized", http.StatusUnauthorized, ErrAuthentication}, {"forbidden", http.StatusForbidden, ErrPermissionDenied}, {"missing", http.StatusNotFound, ErrNotFound}} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(test.code) }))
			defer server.Close()
			err := runAdmin(server.Client(), server.URL, "v1", "ops", "adm_cli-token", "json", []string{"server", "blocklist", "list"}, io.Discard)
			if !errors.Is(err, test.want) {
				t.Fatalf("runAdmin error = %v, want %v", err, test.want)
			}
		})
	}
	for _, args := range [][]string{nil, {"server", "blocklist", "check"}, {"server", "blocklist", "update", "one", "two"}, {"server", "unknown", "list"}} {
		if err := runAdmin(http.DefaultClient, "https://example.test", "v1", "ops", "adm_cli-token", "json", args, io.Discard); err == nil {
			t.Errorf("runAdmin accepted invalid command %q", args)
		}
	}
}

func TestAuthPostReadsLoginAndTwoFactorEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request = %s with content type %q", r.Method, r.Header.Get("Content-Type"))
		}
		if strings.HasSuffix(r.URL.Path, "/login") {
			_, _ = io.WriteString(w, `{"ok":true,"data":{"requires_2fa":true,"partial_token":"partial-secret"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"data":{"token":"usr_secret"}}`)
	}))
	defer server.Close()
	partial, err := authPost(server.Client(), server.URL, "v1", "login", map[string]string{"username": "user", "password": "never-print"})
	if err != nil || !partial.Requires2FA || partial.PartialToken != "partial-secret" {
		t.Fatalf("login challenge = %+v, %v", partial, err)
	}
	complete, err := authPost(server.Client(), server.URL, "v1", "2fa", map[string]string{"partial_token": partial.PartialToken, "code": "123456"})
	if err != nil || complete.Token != "usr_secret" {
		t.Fatalf("2FA completion = %+v, %v", complete, err)
	}
}

func TestAuthPostUsesRecoveryEndpointAndPasswordWhitespaceIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/auth/recovery/use" {
			t.Errorf("recovery request path = %q", r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read recovery request: %v", err)
		}
		if !strings.Contains(string(body), `"partial_token":"partial"`) || !strings.Contains(string(body), `"recovery_key":"key-value"`) || strings.Contains(string(body), `"code"`) {
			t.Errorf("recovery request payload = %s", body)
		}
		_, _ = io.WriteString(w, `{"ok":true,"data":{"token":"adm_12345678901234567890123456789012"}}`)
	}))
	defer server.Close()
	result, err := authPost(server.Client(), server.URL, "v1", "recovery/use", map[string]string{"partial_token": "partial", "recovery_key": "key-value"})
	if err != nil || result.Token == "" {
		t.Fatalf("recovery response = %+v, %v", result, err)
	}
	for _, password := range []string{" password", "password ", "\tpassword", "password\n", ""} {
		if err := validatePasswordInput(password); err == nil {
			t.Errorf("validatePasswordInput(%q) accepted invalid input", password)
		}
	}
	if err := validatePasswordInput("pass word"); err != nil {
		t.Errorf("validatePasswordInput() rejected internal whitespace: %v", err)
	}
}

func TestAuthPostUsesGenericLoginFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"ok":false,"error":{"code":"INVALID_CREDENTIALS","message":"Invalid username or password."}}`)
	}))
	defer server.Close()
	_, err := authPost(server.Client(), server.URL, "v1", "login", map[string]string{"username": "unknown", "password": "secret"})
	if !errors.Is(err, ErrLoginRejected) || strings.Contains(err.Error(), "token") {
		t.Fatalf("login failure = %v", err)
	}
}

func TestClientOutputOptions(t *testing.T) {
	if !validLanguageTag("fr-CA") || validLanguageTag("en\r\nX-Test: bad") {
		t.Fatal("language tag validation did not reject unsafe input")
	}
	if got := languageFromEnvironment("fr_CA.UTF-8"); got != "fr-CA" {
		t.Fatalf("locale language = %q", got)
	}
	if got := languageFromEnvironment("C"); got != "" {
		t.Fatalf("C locale language = %q", got)
	}
	if enabled, err := parseColorOverride("yes"); err != nil || enabled == nil || !*enabled {
		t.Fatalf("color override = %v, %v", enabled, err)
	}
	if enabled, err := parseColorOverride("off"); err != nil || enabled == nil || *enabled {
		t.Fatalf("color override = %v, %v", enabled, err)
	}
	if _, err := parseColorOverride("sometimes"); err == nil {
		t.Fatal("invalid color mode was accepted")
	}
	if got := colorizeStatus(`{"status": "healthy"}`, "healthy"); !strings.Contains(got, "\x1b[32mhealthy\x1b[0m") {
		t.Fatalf("colored health status = %q", got)
	}
	var table strings.Builder
	if err := writeHealthTable(&table, map[string]any{"status": "healthy", "version": "1.2.3"}, false); err != nil {
		t.Fatal(err)
	}
	if table.String() != "STATUS   healthy\nVERSION  1.2.3\n" {
		t.Fatalf("health table = %q", table.String())
	}
}

func TestHealthFailureAndUnknownCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"unhealthy"}`)
	}))
	defer server.Close()
	if err := run(server.Client(), server.URL, "", "plain", []string{"health"}, io.Discard); err == nil {
		t.Fatal("expected unhealthy server error")
	}
	if err := run(server.Client(), server.URL, "", "plain", []string{"unknown"}, io.Discard); err == nil {
		t.Fatal("expected unknown command error")
	}
}

func TestClientCLIOutputAndExitCodes(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	var stdout strings.Builder
	var stderr strings.Builder
	if code := runClient([]string{"--help"}, "my-cli", &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Usage: my-cli") {
		t.Fatalf("help result = %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "--output") || !strings.Contains(stdout.String(), "--format") {
		t.Fatalf("client help has noncanonical format flag: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runClient([]string{"--version"}, "my-cli", &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Built: ") || !strings.Contains(stdout.String(), "Go: ") || !strings.Contains(stdout.String(), "OS/Arch: ") {
		t.Fatalf("version result = %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runClient([]string{"--unknown"}, "my-cli", &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "my-cli --help") {
		t.Fatalf("usage result = %d, stderr %q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runClient([]string{"--output", "json", "health"}, "my-cli", &stdout, &stderr); code != 2 {
		t.Fatalf("deprecated output flag result = %d, stderr %q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runClient([]string{"--shell", "completions", "fish"}, "my-cli", &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "complete -c my-cli") {
		t.Fatalf("shell completion result = %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if exitCode(ErrAuthentication) != 77 || exitCode(errors.New("cannot reach host")) != 69 {
		t.Fatal("runtime error exit codes do not match the shared exit-code policy")
	}
}

func TestHealthAuthAndTextResponsesDoNotMixDiagnosticsWithData(t *testing.T) {
	unauthorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid"}`)
	}))
	var output strings.Builder
	err := run(unauthorized.Client(), unauthorized.URL, "expired", "json", []string{"health"}, &output)
	unauthorized.Close()
	if !errors.Is(err, ErrAuthentication) || output.Len() != 0 {
		t.Fatalf("unauthorized output = %q, error = %v", output.String(), err)
	}
	if exitCode(err) != 77 {
		t.Fatalf("authentication exit code = %d", exitCode(err))
	}
	textServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy","version":"1.0.0"}`)
	}))
	defer textServer.Close()
	output.Reset()
	if err := run(textServer.Client(), textServer.URL, "", "table", []string{"health"}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "healthy") {
		t.Fatalf("text response output = %q", output.String())
	}
	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/plain" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		_, _ = io.WriteString(w, "Status: healthy\n")
	}))
	defer plainServer.Close()
	output.Reset()
	if err := run(plainServer.Client(), plainServer.URL, "", "plain", []string{"health"}, &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "Status: healthy\n" {
		t.Fatalf("plain response = %q", output.String())
	}
}

func TestBuildDateAndShellCommands(t *testing.T) {
	t.Setenv("SHELL", "")
	if got := buildDate("1767225600"); got != "2026-01-01T00:00:00Z" {
		t.Fatalf("buildDate() = %q", got)
	}
	if got := buildDate("invalid"); got != "N/A" {
		t.Fatalf("invalid buildDate() = %q", got)
	}
	var script strings.Builder
	if err := writeShellCommand(&script, "completions", []string{"fish"}, "my-cli"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script.String(), "complete -c my-cli") {
		t.Fatalf("completion script is missing fish registration: %q", script.String())
	}
	if err := writeShellCommand(io.Discard, "completions", []string{"unsupported"}, "casanon-cli"); err == nil {
		t.Fatal("unsupported shell was accepted")
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		for _, command := range []string{"completions", "init"} {
			var output strings.Builder
			if err := writeShellCommand(&output, command, []string{shell}, "casanon-cli"); err != nil || output.Len() == 0 {
				t.Errorf("writeShellCommand(%s, %s) = %q, %v", command, shell, output.String(), err)
			}
		}
	}
	if err := writeShellCommand(io.Discard, "init", nil, "casanon-cli"); err == nil {
		t.Fatal("shell init accepted a missing shell name")
	}
	if err := writeShellCommand(io.Discard, "unknown", []string{"bash"}, "casanon-cli"); err == nil {
		t.Fatal("unknown shell command was accepted")
	}
}

func TestShellCompletionAutoDetectionAndUnsupportedShells(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/pwsh")
	var output strings.Builder
	if err := writeShellCommand(&output, "init", nil, "casanon-cli"); err != nil || !strings.Contains(output.String(), "powershell") {
		t.Fatalf("auto-detected PowerShell init = %q, %v", output.String(), err)
	}
	output.Reset()
	if err := writeShellCommand(&output, "init", []string{"sh"}, "casanon-cli"); err != nil || !strings.Contains(output.String(), "no completions") {
		t.Fatalf("POSIX init wrapper = %q, %v", output.String(), err)
	}
	if err := writeShellCommand(&output, "completions", []string{"dash"}, "casanon-cli"); err == nil {
		t.Fatal("dash completion generation unexpectedly succeeded")
	}
}

func TestClusterFailoverAndDiscovery(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	clusterURL := ""
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("fallback path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy","cluster":{"enabled":true,"primary":"`+primary.URL+`","nodes":["`+primary.URL+`","`+clusterURL+`"]}}`)
	}))
	clusterURL = cluster.URL
	defer cluster.Close()

	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  api_version: v1\n  primary: "+primary.URL+"\n  cluster:\n    - "+cluster.URL+"\nauth:\n  token: secret\noutput:\n  format: json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &cliConfig{}
	cfg.Server.APIVersion = "v1"
	cfg.Server.Cluster = []string{cluster.URL}
	var output strings.Builder
	if err := runConfigured(cluster.Client(), primary.URL, "", "json", []string{"health"}, &output, "", false, false, configPath, cfg); err != nil {
		t.Fatalf("runConfigured() = %v", err)
	}
	if !strings.Contains(output.String(), `"status":"healthy"`) {
		t.Fatalf("health output = %q", output.String())
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "token: secret") || !strings.Contains(string(updated), cluster.URL) {
		t.Fatalf("cluster save lost settings or node: %s", updated)
	}
}

func TestClientExitCodeMapping(t *testing.T) {
	for _, test := range []struct {
		err  error
		want int
	}{
		{ErrInvalidInput, 65},
		{ErrNotFound, 66},
		{ErrPermissionDenied, 77},
		{ErrConfiguration, 78},
	} {
		if got := exitCode(test.err); got != test.want {
			t.Errorf("exitCode(%v) = %d, want %d", test.err, got, test.want)
		}
	}
}

func TestCredentialACLAllowsOnlyTrustedPrincipals(t *testing.T) {
	const currentUser = "S-1-5-21-100-200-300-1001"
	for _, test := range []struct {
		name string
		aces []credentialACE
		want bool
	}{
		{
			name: "current user system administrators and unrelated deny",
			aces: []credentialACE{
				{typeID: credentialAccessAllowedACE, sid: currentUser},
				{typeID: credentialAccessAllowedACE, sid: "S-1-5-18"},
				{typeID: credentialAccessAllowedACE, sid: "S-1-5-32-544"},
				{typeID: credentialAccessDeniedACE, sid: "S-1-1-0"},
			},
			want: true,
		},
		{name: "everyone grant", aces: []credentialACE{{typeID: credentialAccessAllowedACE, sid: "S-1-1-0"}}},
		{name: "users group grant", aces: []credentialACE{{typeID: credentialAccessAllowedACE, sid: "S-1-5-32-545"}}},
		{name: "other user grant", aces: []credentialACE{{typeID: credentialAccessAllowedACE, sid: "S-1-5-21-100-200-300-1002"}}},
		{name: "unsupported grant type", aces: []credentialACE{{typeID: 9, sid: currentUser}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateCredentialACL(test.aces, currentUser)
			if (err == nil) != test.want {
				t.Fatalf("validateCredentialACL() error = %v, want safe=%t", err, test.want)
			}
			if !test.want && !errors.Is(err, errUnsafeCredentialPermissions) {
				t.Fatalf("unsafe ACL error = %v, want unsafe-permissions marker", err)
			}
		})
	}
	if err := validateCredentialACL(nil, ""); !errors.Is(err, errUnsafeCredentialPermissions) {
		t.Fatalf("missing user identity error = %v, want unsafe-permissions marker", err)
	}
}
