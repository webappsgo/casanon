package ssl

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

func TestHTTP01ProviderServesOnlyActiveTokenForMatchingHost(t *testing.T) {
	acme, err := NewACME(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "http-01"})
	if err != nil {
		t.Fatal(err)
	}
	provider := httpChallengeProvider{acme: acme}
	if err := provider.Present(context.Background(), "gateway.example.test", "token", "token.thumbprint"); err != nil {
		t.Fatal(err)
	}
	handler := acme.HTTPHandler()
	request := httptest.NewRequest("GET", "http://gateway.example.test/.well-known/acme-challenge/token", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || response.Body.String() != "token.thumbprint" {
		t.Fatalf("challenge response = %d %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("HEAD", "http://gateway.example.test/.well-known/acme-challenge/token", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || response.Body.Len() != 0 {
		t.Fatalf("HEAD challenge response = %d %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("GET", "http://gateway.example.test/.well-known/acme-challenge/token/extra", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatalf("nested challenge response = %d, want 404", response.Code)
	}
	request = httptest.NewRequest("GET", "http://other.example.test/.well-known/acme-challenge/token", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatalf("wrong-host response = %d, want 404", response.Code)
	}
	request = httptest.NewRequest("POST", "http://gateway.example.test/.well-known/acme-challenge/token", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 405 {
		t.Fatalf("mutating challenge method = %d, want 405", response.Code)
	}
	if err := provider.CleanUp(context.Background(), "gateway.example.test", "token", "token.thumbprint"); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest("GET", "http://gateway.example.test/.well-known/acme-challenge/token", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatalf("cleaned challenge response = %d, want 404", response.Code)
	}
}

func TestTLSALPNProviderPublishesChallengeCertificateOnlyDuringChallenge(t *testing.T) {
	acme, err := NewACME(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "tls-alpn-01"})
	if err != nil {
		t.Fatal(err)
	}
	provider := tlsALPNChallengeProvider{acme: acme}
	if err := provider.Present(context.Background(), "gateway.example.test", "token", "token.thumbprint"); err != nil {
		t.Fatal(err)
	}
	config := acme.TLSConfig(nil)
	base := (&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{NextProtos: []string{"h2"}}, nil
	}})
	fallback := acme.TLSConfig(base)
	fallbackConfig, fallbackErr := fallback.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "gateway.example.test", SupportedProtos: []string{"h2"}})
	if fallbackErr != nil || fallbackConfig == nil || len(fallbackConfig.NextProtos) != 1 || fallbackConfig.NextProtos[0] != "h2" {
		t.Fatalf("base TLS config fallback = %#v, err = %v", fallbackConfig, fallbackErr)
	}
	challengeConfig, err := config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "gateway.example.test", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil || challengeConfig == nil || len(challengeConfig.Certificates) != 1 || len(challengeConfig.Certificates[0].Certificate) == 0 {
		t.Fatalf("challenge TLS config = %#v, err = %v", challengeConfig, err)
	}
	if len(challengeConfig.NextProtos) != 1 || challengeConfig.NextProtos[0] != tlsalpn01.ACMETLS1Protocol {
		t.Fatalf("challenge ALPN protocols = %#v", challengeConfig.NextProtos)
	}
	if err := provider.CleanUp(context.Background(), "gateway.example.test", "token", "token.thumbprint"); err != nil {
		t.Fatal(err)
	}
	challengeConfig, err = config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "gateway.example.test", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil || challengeConfig != nil {
		t.Fatalf("cleaned challenge config = %#v, err = %v", challengeConfig, err)
	}
}

func TestDNSProviderNamesAreSortedAndIncludeCommonProviders(t *testing.T) {
	names := DNSProviderNames()
	if len(names) == 0 {
		t.Fatal("DNS provider list is empty")
	}
	for index := 1; index < len(names); index++ {
		if names[index-1] > names[index] {
			t.Fatalf("DNS providers are not sorted: %#v", names)
		}
	}
	for _, required := range []string{"cloudflare", "route53", "rfc2136"} {
		if !containsDNSProvider(required) {
			t.Errorf("DNS provider list does not include %q", required)
		}
	}
}

func TestNewACMEValidatesRequiredConfiguration(t *testing.T) {
	for _, test := range []struct {
		name   string
		config ACMEConfig
	}{
		{name: "missing directory", config: ACMEConfig{Challenge: "http-01"}},
		{name: "unknown challenge", config: ACMEConfig{ConfigDir: t.TempDir(), Challenge: "http"}},
		{name: "DNS without provider", config: ACMEConfig{ConfigDir: t.TempDir(), Challenge: "dns-01"}},
		{name: "unknown DNS provider", config: ACMEConfig{ConfigDir: t.TempDir(), Challenge: "dns-01", DNSProvider: "unknown"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewACME(test.config); err == nil {
				t.Fatal("NewACME accepted invalid configuration")
			}
		})
	}
}

func TestACMEAccountStateIsPrivateAndRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssl", "account.json")
	created, err := loadACMEUser(path, "admin@example.test")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("account mode = %04o, want 0600", info.Mode().Perm())
	}
	loaded, err := loadACMEUser(path, "ignored@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.GetEmail() != "admin@example.test" || loaded.GetPrivateKey() == nil || created.GetPrivateKey() == nil {
		t.Fatal("persisted ACME account did not retain its identity and key")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadACMEUser(path, "admin@example.test"); err == nil || !strings.Contains(err.Error(), "state is invalid") {
		t.Fatalf("corrupt account error = %v", err)
	}
	if _, err := loadACMEUser(t.TempDir(), "admin@example.test"); err == nil {
		t.Fatal("account path that is a directory was accepted")
	}
}

func TestPersistAndReadACMEResourceUsePrivateKeyPermissions(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "managed")
	resource := &certificate.Resource{Certificate: []byte("certificate"), PrivateKey: []byte("private-key"), CertURL: "https://ca.example.test/cert/1", Domains: []string{"example.test"}}
	if err := persistACMEResource(directory, resource); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "fullchain.pem", mode: 0644},
		{name: "privkey.pem", mode: 0600},
		{name: acmeResourceFile, mode: 0600},
	} {
		info, err := os.Stat(filepath.Join(directory, test.name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != test.mode {
			t.Errorf("%s mode = %04o, want %04o", test.name, info.Mode().Perm(), test.mode)
		}
	}
	loaded, err := readACMEResource(filepath.Join(directory, acmeResourceFile))
	if err != nil || string(loaded.Certificate) != "certificate" || loaded.CertURL != resource.CertURL {
		t.Fatalf("loaded resource = %#v, err = %v", loaded, err)
	}
	if _, err := readACMEResource(filepath.Join(t.TempDir(), "missing.json")); !os.IsNotExist(err) {
		t.Fatalf("missing resource error = %v", err)
	}
}

func TestACMENameAndErrorHelpersNormalizeAndRedact(t *testing.T) {
	if !sameCertificateDomains([]string{"WWW.Example.Test.", "example.test"}, []string{"example.test", "www.example.test"}) {
		t.Fatal("equivalent certificate domain sets did not match")
	}
	if sameCertificateDomains([]string{"example.test"}, []string{"other.test"}) {
		t.Fatal("different certificate domain sets matched")
	}
	if got := safeCertDirectory("*.WWW.Example.Test."); got != "www.example.test" {
		t.Fatalf("safe certificate directory = %q", got)
	}
	if got := safeCertDirectory("example.test/path\\child"); got != "example.test_path_child" {
		t.Fatalf("unsafe certificate path = %q", got)
	}
	if got := acmeHTTPKey("Gateway.Example.Test:443", "token"); got != "gateway.example.test/token" {
		t.Fatalf("HTTP challenge key = %q", got)
	}
	if offersALPN([]string{"h2", tlsalpn01.ACMETLS1Protocol}, tlsalpn01.ACMETLS1Protocol) != true || offersALPN([]string{"h2"}, tlsalpn01.ACMETLS1Protocol) {
		t.Fatal("ALPN offer matching is incorrect")
	}
	secret := "provider-secret-xyz"
	if got := safeACMEError(os.ErrPermission).Error(); strings.Contains(got, secret) || got == "" {
		t.Fatalf("ACME error was not safely represented: %q", got)
	}
	providerErr := safeDNSProviderError("cloudflare", os.ErrPermission)
	if strings.Contains(providerErr.Error(), secret) || !strings.Contains(providerErr.Error(), "cloudflare") {
		t.Fatalf("DNS provider error = %q", providerErr)
	}
	variableErr := safeDNSProviderError("cloudflare", errors.New("environment variable CF_DNS_API_TOKEN is invalid: "+secret))
	if variableErr.Error() != "DNS provider cloudflare requires or rejected variable CF_DNS_API_TOKEN" {
		t.Fatalf("DNS provider variable error = %q", variableErr)
	}
	problem := safeACMEError(&acme.ProblemDetails{HTTPStatus: 429, Type: "rateLimited"})
	if !strings.Contains(problem.Error(), "429") || !strings.Contains(problem.Error(), "rateLimited") {
		t.Fatalf("ACME problem error = %q", problem)
	}
}

func TestDNSProviderConstructionRestoresProcessEnvironment(t *testing.T) {
	const variable = "CF_DNS_API_TOKEN"
	previous, existed := os.LookupEnv(variable)
	if err := os.Setenv(variable, "preexisting-value"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(variable, previous)
		} else {
			_ = os.Unsetenv(variable)
		}
	})
	if err := ValidateDNSProvider("cloudflare", map[string]string{variable: "request-value"}); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv(variable); got != "preexisting-value" {
		t.Fatalf("DNS provider credential environment value = %q", got)
	}
	if err := os.Unsetenv(variable); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDNSProvider("cloudflare", nil); err == nil || !strings.Contains(err.Error(), "CLOUDFLARE_") {
		t.Fatalf("missing DNS credential error = %v", err)
	}
	if _, exists := os.LookupEnv(variable); exists {
		t.Fatalf("missing-credential validation unexpectedly set %s", variable)
	}
}

func TestReadACMEResourceRejectsMalformedAndIncompleteState(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, acmeResourceFile)
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readACMEResource(path); err == nil || !strings.Contains(err.Error(), "metadata is invalid") {
		t.Fatalf("malformed resource error = %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"CertURL":"https://ca.example.test/cert/1","Domains":["example.test"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readACMEResource(path); !os.IsNotExist(err) {
		t.Fatalf("missing certificate file error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "fullchain.pem"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readACMEResource(path); err == nil || !strings.Contains(err.Error(), "metadata is incomplete") {
		t.Fatalf("incomplete resource error = %v", err)
	}
}

func TestAtomicACMEFileFailureDoesNotLeaveTemporaryFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing-directory")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := atomicFile(path, []byte("data"), 0600); err == nil {
		t.Fatal("atomic replacement of a directory succeeded")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("failed atomic write left temporary entries: %#v", entries)
	}
}

func TestACMERenewalRequiresConfiguredDomains(t *testing.T) {
	manager := &ACME{config: ACMEConfig{ConfigDir: t.TempDir(), Challenge: "http-01"}}
	if err := manager.IssueOrRenew(context.Background()); err == nil || !strings.Contains(err.Error(), "domains are empty") {
		t.Fatalf("IssueOrRenew() error = %v, want missing domains", err)
	}
	if err := manager.ForceRenew(context.Background()); err == nil || !strings.Contains(err.Error(), "domains are empty") {
		t.Fatalf("ForceRenew() error = %v, want missing domains", err)
	}
}
