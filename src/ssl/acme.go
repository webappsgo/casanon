package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"
)

const (
	acmeAccountFile  = "account.json"
	acmeResourceFile = "resource.json"
	acmeRenewBefore  = 30 * 24 * time.Hour
)

var dnsProviderEnvironmentMu sync.Mutex
var dnsProviderVariablePattern = regexp.MustCompile(`[A-Z][A-Z0-9_]{2,}`)

type ACMEConfig struct {
	ConfigDir   string
	Email       string
	Staging     bool
	Challenge   string
	DNSProvider string
	Credentials map[string]string
	Domains     []string
}

type acmeAccountState struct {
	Email        string                `json:"email"`
	PrivateKey   string                `json:"private_key"`
	Registration *acme.ExtendedAccount `json:"registration,omitempty"`
}

type acmeUser struct {
	email        string
	privateKey   crypto.Signer
	registration *acme.ExtendedAccount
}

func (u *acmeUser) GetEmail() string                       { return u.email }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.privateKey }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }

type ACME struct {
	config  ACMEConfig
	renewMu sync.Mutex
	mu      sync.RWMutex
	http    map[string]string
	tls     map[string]*tls.Certificate
}

func DNSProviderNames() []string {
	names := dns.GetProviderCodes()
	names = append(names, "rfc2136")
	sort.Strings(names)
	return names
}

func ValidateDNSProvider(name string, credentials map[string]string) error {
	_, err := constructDNSProvider(name, credentials)
	if err != nil {
		slog.Error("DNS provider validation failed", "provider", name, "details", err.Error())
		return err
	}
	return err
}

func NewACME(config ACMEConfig) (*ACME, error) {
	if strings.TrimSpace(config.ConfigDir) == "" {
		return nil, errors.New("ACME configuration directory is required")
	}
	if config.Challenge != "http-01" && config.Challenge != "tls-alpn-01" && config.Challenge != "dns-01" {
		return nil, errors.New("ACME challenge must be http-01, tls-alpn-01, or dns-01")
	}
	if config.Challenge == "dns-01" {
		if strings.TrimSpace(config.DNSProvider) == "" {
			return nil, errors.New("DNS-01 requires a DNS provider")
		}
		if err := ValidateDNSProvider(config.DNSProvider, config.Credentials); err != nil {
			return nil, err
		}
	}
	return &ACME{config: config, http: make(map[string]string), tls: make(map[string]*tls.Certificate)}, nil
}

func (a *ACME) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		const prefix = "/.well-known/acme-challenge/"
		if !strings.HasPrefix(r.URL.Path, prefix) || strings.Contains(r.URL.Path[len(prefix):], "/") {
			http.NotFound(w, r)
			return
		}
		token := r.URL.Path[len(prefix):]
		a.mu.RLock()
		value, ok := a.http[acmeHTTPKey(r.Host, token)]
		a.mu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(value))
		}
	})
}

func (a *ACME) TLSConfig(base *tls.Config) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	config := base.Clone()
	previous := config.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if offersALPN(hello.SupportedProtos, tlsalpn01.ACMETLS1Protocol) {
			a.mu.RLock()
			challengeCert := a.tls[strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))]
			a.mu.RUnlock()
			if challengeCert != nil {
				return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{tlsalpn01.ACMETLS1Protocol}, Certificates: []tls.Certificate{*challengeCert}}, nil
			}
		}
		if previous != nil {
			return previous(hello)
		}
		return nil, nil
	}
	return config
}

func (a *ACME) IssueOrRenew(ctx context.Context) error {
	return a.issueOrRenew(ctx, false)
}

func (a *ACME) ForceRenew(ctx context.Context) error {
	return a.issueOrRenew(ctx, true)
}

func (a *ACME) issueOrRenew(ctx context.Context, force bool) error {
	a.renewMu.Lock()
	defer a.renewMu.Unlock()
	if len(a.config.Domains) == 0 {
		return errors.New("ACME certificate domains are empty")
	}
	resourceDir := filepath.Join(a.config.ConfigDir, "ssl", "letsencrypt", safeCertDirectory(a.config.Domains[0]))
	if err := os.MkdirAll(resourceDir, 0700); err != nil {
		return fmt.Errorf("create certificate directory: %w", err)
	}
	resourcePath := filepath.Join(resourceDir, acmeResourceFile)
	accountName := acmeAccountFile
	if a.config.Staging {
		accountName = "account-staging.json"
	}
	accountPath := filepath.Join(a.config.ConfigDir, "ssl", accountName)
	user, err := loadACMEUser(accountPath, a.config.Email)
	if err != nil {
		return err
	}
	legoConfig := lego.NewConfig(user)
	if a.config.Staging {
		legoConfig.CADirURL = lego.DirectoryURLLetsEncryptStaging
	}
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return fmt.Errorf("create ACME client: %w", err)
	}
	if user.registration == nil {
		account, registerErr := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if registerErr != nil {
			return fmt.Errorf("register ACME account: %w", safeACMEError(registerErr))
		}
		user.registration = account
		if err := saveACMEUser(accountPath, user); err != nil {
			return fmt.Errorf("save ACME account: %w", err)
		}
	}
	if err := a.configureChallenge(client); err != nil {
		return err
	}
	var resource *certificate.Resource
	oldResource, oldErr := readACMEResource(resourcePath)
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return oldErr
	}
	if oldResource != nil {
		if sameCertificateDomains(oldResource.Domains, a.config.Domains) {
			certificates, parseErr := certcrypto.ParsePEMBundle(oldResource.Certificate)
			if parseErr != nil {
				return errors.New("stored ACME certificate is invalid")
			}
			if len(certificates) == 0 {
				return errors.New("stored ACME certificate is empty")
			}
			if !force && time.Until(certificates[0].NotAfter) > acmeRenewBefore {
				return nil
			}
			keyData, readErr := os.ReadFile(filepath.Join(resourceDir, "privkey.pem"))
			if readErr != nil {
				return fmt.Errorf("read ACME private key: %w", readErr)
			}
			keyBlock, _ := pem.Decode(keyData)
			if keyBlock == nil {
				return errors.New("stored ACME private key is invalid")
			}
			privateKey, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
			if parseErr != nil {
				if ecKey, ecErr := x509.ParseECPrivateKey(keyBlock.Bytes); ecErr == nil {
					privateKey = ecKey
				} else if rsaKey, rsaErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); rsaErr == nil {
					privateKey = rsaKey
				} else {
					return errors.New("stored ACME private key is invalid")
				}
			}
			signer, ok := privateKey.(crypto.Signer)
			if !ok {
				return errors.New("stored ACME private key is invalid")
			}
			keyDER, marshalErr := x509.MarshalPKCS8PrivateKey(signer)
			if marshalErr != nil {
				return fmt.Errorf("encode stored ACME certificate key: %w", marshalErr)
			}
			oldResource.PrivateKey = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
			resource, err = client.Certificate.Renew(ctx, *oldResource, &certificate.RenewOptions{KeyType: certcrypto.EC256, Bundle: true})
		}
	}
	if resource == nil && err == nil {
		resource, err = client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: append([]string(nil), a.config.Domains...), Bundle: true})
	}
	if err != nil {
		return fmt.Errorf("obtain ACME certificate: %w", safeACMEError(err))
	}
	if err := persistACMEResource(resourceDir, resource); err != nil {
		return err
	}
	return nil
}

func sameCertificateDomains(current, configured []string) bool {
	if len(current) != len(configured) {
		return false
	}
	normalize := func(domains []string) []string {
		result := make([]string, len(domains))
		for index, domain := range domains {
			result[index] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		}
		sort.Strings(result)
		return result
	}
	currentDomains, configuredDomains := normalize(current), normalize(configured)
	for index := range currentDomains {
		if currentDomains[index] != configuredDomains[index] {
			return false
		}
	}
	return true
}

func (a *ACME) configureChallenge(client *lego.Client) error {
	switch a.config.Challenge {
	case "http-01":
		if err := client.Challenge.SetHTTP01Provider(httpChallengeProvider{acme: a}); err != nil {
			return fmt.Errorf("configure HTTP-01: %w", err)
		}
	case "tls-alpn-01":
		if err := client.Challenge.SetTLSALPN01Provider(tlsALPNChallengeProvider{acme: a}); err != nil {
			return fmt.Errorf("configure TLS-ALPN-01: %w", err)
		}
	case "dns-01":
		provider, err := constructDNSProvider(a.config.DNSProvider, a.config.Credentials)
		if err != nil {
			return fmt.Errorf("construct DNS provider: %w", err)
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return fmt.Errorf("configure DNS-01: %w", err)
		}
	default:
		return errors.New("unsupported ACME challenge")
	}
	return nil
}

type httpChallengeProvider struct{ acme *ACME }

func (p httpChallengeProvider) Present(_ context.Context, domain, token, keyAuth string) error {
	p.acme.mu.Lock()
	p.acme.http[acmeHTTPKey(domain, token)] = keyAuth
	p.acme.mu.Unlock()
	return nil
}

func (p httpChallengeProvider) CleanUp(_ context.Context, domain, token, _ string) error {
	p.acme.mu.Lock()
	delete(p.acme.http, acmeHTTPKey(domain, token))
	p.acme.mu.Unlock()
	return nil
}

type tlsALPNChallengeProvider struct{ acme *ACME }

func (p tlsALPNChallengeProvider) Present(_ context.Context, domain, _, keyAuth string) error {
	cert, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		return err
	}
	p.acme.mu.Lock()
	p.acme.tls[strings.ToLower(strings.TrimSuffix(domain, "."))] = cert
	p.acme.mu.Unlock()
	return nil
}

func (p tlsALPNChallengeProvider) CleanUp(_ context.Context, domain, _, _ string) error {
	p.acme.mu.Lock()
	delete(p.acme.tls, strings.ToLower(strings.TrimSuffix(domain, ".")))
	p.acme.mu.Unlock()
	return nil
}

func constructDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	if !containsDNSProvider(name) {
		return nil, fmt.Errorf("unknown DNS provider %q", name)
	}
	providerCredentials := make(map[string]string, len(credentials))
	for key, value := range credentials {
		providerCredentials[key] = value
	}
	if strings.EqualFold(strings.TrimSpace(name), "rfc2136") || strings.EqualFold(strings.TrimSpace(name), "dnsupdate") {
		for key, value := range credentials {
			if strings.HasPrefix(strings.ToUpper(key), "RFC2136_") {
				legoKey := "DNSUPDATE_" + strings.TrimPrefix(strings.ToUpper(key), "RFC2136_")
				if _, exists := providerCredentials[legoKey]; !exists {
					providerCredentials[legoKey] = value
				}
			}
		}
	}
	dnsProviderEnvironmentMu.Lock()
	defer dnsProviderEnvironmentMu.Unlock()
	previous := make(map[string]*string, len(providerCredentials))
	defer func() {
		for key, value := range previous {
			if value == nil {
				_ = os.Unsetenv(key)
			} else {
				_ = os.Setenv(key, *value)
			}
		}
	}()
	for key, value := range providerCredentials {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("DNS provider credential variable %q is invalid", key)
		}
		if current, ok := os.LookupEnv(key); ok {
			copy := current
			previous[key] = &copy
		} else {
			previous[key] = nil
		}
		if err := os.Setenv(key, value); err != nil {
			return nil, fmt.Errorf("set DNS provider credential %s: %w", key, err)
		}
	}
	provider, err := dns.NewDNSChallengeProviderByName(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return nil, safeDNSProviderError(name, err)
	}
	return provider, nil
}

func containsDNSProvider(name string) bool {
	for _, provider := range DNSProviderNames() {
		if strings.EqualFold(provider, strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}

func loadACMEUser(path, email string) (*acmeUser, error) {
	user := &acmeUser{email: email}
	data, err := os.ReadFile(path)
	if err == nil {
		var state acmeAccountState
		if err := json.Unmarshal(data, &state); err != nil {
			return nil, errors.New("ACME account state is invalid")
		}
		block, _ := pem.Decode([]byte(state.PrivateKey))
		if block == nil {
			return nil, errors.New("ACME account key is invalid")
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("ACME account key is invalid")
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("ACME account key is invalid")
		}
		user.email, user.privateKey, user.registration = state.Email, signer, state.Registration
		return user, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ACME account: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	user.privateKey = key
	return user, saveACMEUser(path, user)
}

func saveACMEUser(path string, user *acmeUser) error {
	der, err := x509.MarshalPKCS8PrivateKey(user.privateKey)
	if err != nil {
		return fmt.Errorf("encode ACME account key: %w", err)
	}
	state := acmeAccountState{Email: user.email, PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Registration: user.registration}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode ACME account: %w", err)
	}
	return writePrivateFile(path, data)
}

func persistACMEResource(dir string, resource *certificate.Resource) error {
	data, err := json.Marshal(resource)
	if err != nil {
		return fmt.Errorf("encode ACME certificate metadata: %w", err)
	}
	if err := writeCertificateFile(filepath.Join(dir, "fullchain.pem"), resource.Certificate, 0644); err != nil {
		return err
	}
	if err := writeCertificateFile(filepath.Join(dir, "privkey.pem"), resource.PrivateKey, 0600); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(dir, acmeResourceFile), data); err != nil {
		return fmt.Errorf("write ACME certificate metadata: %w", err)
	}
	return nil
}

func readACMEResource(path string) (*certificate.Resource, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var resource certificate.Resource
	if err := json.Unmarshal(data, &resource); err != nil {
		return nil, errors.New("ACME certificate metadata is invalid")
	}
	resource.Certificate, err = os.ReadFile(filepath.Join(filepath.Dir(path), "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	if len(resource.Certificate) == 0 || resource.CertURL == "" || len(resource.Domains) == 0 {
		return nil, errors.New("ACME certificate metadata is incomplete")
	}
	return &resource, nil
}

func writePrivateFile(path string, data []byte) error {
	return atomicFile(path, data, 0600)
}

func writeCertificateFile(path string, data []byte, mode os.FileMode) error {
	return atomicFile(path, data, mode)
}

func atomicFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create SSL directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".acme-*")
	if err != nil {
		return fmt.Errorf("create SSL temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set SSL file permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write SSL file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync SSL file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close SSL file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install SSL file: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open SSL directory: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return fmt.Errorf("sync SSL directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close SSL directory: %w", closeErr)
	}
	return nil
}

func safeCertDirectory(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	domain = strings.TrimPrefix(domain, "*.")
	return strings.NewReplacer("/", "_", "\\", "_").Replace(domain)
}

func acmeHTTPKey(host, token string) string {
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host + "/" + token
}

func offersALPN(protocols []string, wanted string) bool {
	for _, protocol := range protocols {
		if protocol == wanted {
			return true
		}
	}
	return false
}

func safeACMEError(err error) error {
	if err == nil {
		return nil
	}
	var problem *acme.ProblemDetails
	if errors.As(err, &problem) {
		slog.Error("ACME operation failed", "status", problem.HTTPStatus, "problem_type", problem.Type)
		return fmt.Errorf("ACME request failed with status %d and type %q", problem.HTTPStatus, problem.Type)
	}
	slog.Error("ACME operation failed", "error_type", fmt.Sprintf("%T", err))
	return errors.New("ACME operation failed; details were withheld to protect credentials")
}

func safeDNSProviderError(name string, err error) error {
	message := err.Error()
	lowerMessage := strings.ToLower(message)
	if strings.Contains(lowerMessage, "environment variable") || strings.Contains(lowerMessage, "env var") || strings.Contains(lowerMessage, "credentials information are missing") {
		if variable := dnsProviderVariablePattern.FindString(message); variable != "" {
			return fmt.Errorf("DNS provider %s requires or rejected variable %s", name, variable)
		}
	}
	return fmt.Errorf("DNS provider %s could not be constructed; check its required credential variable names", name)
}
