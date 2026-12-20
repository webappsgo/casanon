package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

type ProviderRepository interface {
	LoadExternalProviders(context.Context) (map[string]ProviderFamily, error)
	SaveExternalProviders(context.Context, map[string]ProviderFamily) error
}

type ProviderManager struct {
	mu                 sync.RWMutex
	repo               ProviderRepository
	families           map[string]ProviderFamily
	test               func(context.Context, string, ExternalProvider) error
	metadata           func(context.Context, string) ([]byte, error)
	regenCert          func(context.Context, string) error
	uploadCert         func(context.Context, string, string, string) error
	ensureCert         func(context.Context, string) error
	beginOIDC          func(context.Context, string, string) (string, string, error)
	completeOIDC       func(context.Context, string, string, string) (ExternalIdentity, error)
	authenticateLDAP   func(context.Context, string, string, string) (ExternalIdentity, error)
	beginSAML          func(context.Context, string, string) (string, string, error)
	completeSAML       func(context.Context, string, string, *http.Request) (ExternalIdentity, error)
	refreshOIDC         func(context.Context, string, string) (string, error)
	oidcLogoutURL      func(context.Context, string, string) (string, error)
	validateOIDCLogout func(context.Context, string, string) (string, string, string, error)
}

func (m *ProviderManager) SetOIDCLogoutOperations(logoutURL func(context.Context, string, string) (string, error), validate func(context.Context, string, string) (string, string, string, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.oidcLogoutURL, m.validateOIDCLogout = logoutURL, validate
}

func (m *ProviderManager) OIDCLogoutURL(ctx context.Context, provider, returnURL string) (string, error) {
	m.mu.RLock()
	fn := m.oidcLogoutURL
	m.mu.RUnlock()
	if fn == nil {
		return "", errors.New("OIDC logout service is unavailable")
	}
	return fn(ctx, provider, returnURL)
}

func (m *ProviderManager) ValidateOIDCLogout(ctx context.Context, provider, token string) (string, string, string, error) {
	m.mu.RLock()
	fn := m.validateOIDCLogout
	m.mu.RUnlock()
	if fn == nil {
		return "", "", "", errors.New("OIDC logout service is unavailable")
	}
	return fn(ctx, provider, token)
}

type ExternalIdentity struct {
	Source     string
	ExternalID string
	Username   string
	Email      string
	Name       string
	Groups     []string
	IDPSID     string
	RefreshToken string
}

func NewProviderManager(ctx context.Context, repo ProviderRepository) (*ProviderManager, error) {
	if repo == nil {
		return nil, errors.New("external provider repository is required")
	}
	families, err := repo.LoadExternalProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("load external authentication providers: %w", err)
	}
	for _, family := range []string{"oidc", "ldap", "saml"} {
		familyConfig, exists := families[family]
		if !exists {
			familyConfig = ProviderFamily{Providers: []ExternalProvider{}}
		}
		familyConfig.Providers = normalizedProviders(familyConfig.Providers)
		families[family] = familyConfig
	}
	return &ProviderManager{repo: repo, families: families}, nil
}

func (m *ProviderManager) SetProtocolOperations(
	test func(context.Context, string, ExternalProvider) error,
	metadata func(context.Context, string) ([]byte, error),
	regenerate func(context.Context, string) error,
	upload func(context.Context, string, string, string) error,
	ensure func(context.Context, string) error,
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.test, m.metadata, m.regenCert, m.uploadCert, m.ensureCert = test, metadata, regenerate, upload, ensure
}

func (m *ProviderManager) SetLoginOperations(
	beginOIDC func(context.Context, string, string) (string, string, error),
	completeOIDC func(context.Context, string, string, string) (ExternalIdentity, error),
	authenticateLDAP func(context.Context, string, string, string) (ExternalIdentity, error),
	beginSAML func(context.Context, string, string) (string, string, error),
	completeSAML func(context.Context, string, string, *http.Request) (ExternalIdentity, error),
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.beginOIDC, m.completeOIDC = beginOIDC, completeOIDC
	m.authenticateLDAP = authenticateLDAP
	m.beginSAML, m.completeSAML = beginSAML, completeSAML
}

func (m *ProviderManager) SetOIDCRefreshOperation(refresh func(context.Context, string, string) (string, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshOIDC = refresh
}

func (m *ProviderManager) RefreshOIDC(ctx context.Context, provider, refreshToken string) (string, error) {
	m.mu.RLock()
	fn := m.refreshOIDC
	m.mu.RUnlock()
	if fn == nil {
		return "", errors.New("OIDC refresh service is unavailable")
	}
	return fn(ctx, provider, refreshToken)
}

func (m *ProviderManager) BeginOIDC(ctx context.Context, name, callbackURL string) (string, string, error) {
	m.mu.RLock()
	fn := m.beginOIDC
	m.mu.RUnlock()
	if fn == nil {
		return "", "", errors.New("OIDC login service is unavailable")
	}
	return fn(ctx, name, callbackURL)
}

func (m *ProviderManager) CompleteOIDC(ctx context.Context, name, state, code string) (ExternalIdentity, error) {
	m.mu.RLock()
	fn := m.completeOIDC
	m.mu.RUnlock()
	if fn == nil {
		return ExternalIdentity{}, errors.New("OIDC login service is unavailable")
	}
	return fn(ctx, name, state, code)
}

func (m *ProviderManager) AuthenticateLDAP(ctx context.Context, name, username, password string) (ExternalIdentity, error) {
	m.mu.RLock()
	fn := m.authenticateLDAP
	m.mu.RUnlock()
	if fn == nil {
		return ExternalIdentity{}, errors.New("LDAP login service is unavailable")
	}
	return fn(ctx, name, username, password)
}

func (m *ProviderManager) BeginSAML(ctx context.Context, name, callbackURL string) (string, string, error) {
	m.mu.RLock()
	fn := m.beginSAML
	m.mu.RUnlock()
	if fn == nil {
		return "", "", errors.New("SAML login service is unavailable")
	}
	return fn(ctx, name, callbackURL)
}

func (m *ProviderManager) CompleteSAML(ctx context.Context, name, relayState string, request *http.Request) (ExternalIdentity, error) {
	m.mu.RLock()
	fn := m.completeSAML
	m.mu.RUnlock()
	if fn == nil {
		return ExternalIdentity{}, errors.New("SAML login service is unavailable")
	}
	return fn(ctx, name, relayState, request)
}

func (m *ProviderManager) Providers(family string) []ExternalProvider {
	m.mu.RLock()
	defer m.mu.RUnlock()
	providers := append([]ExternalProvider(nil), m.families[family].Providers...)
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name < providers[j].Name })
	return providers
}

func (m *ProviderManager) Provider(family, name string) (ExternalProvider, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, provider := range m.families[family].Providers {
		if provider.Name == name {
			return provider, true
		}
	}
	return ExternalProvider{}, false
}

func (m *ProviderManager) FamilyEnabled(family string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.families[family].Enabled
}

func (m *ProviderManager) SaveProvider(ctx context.Context, family string, provider ExternalProvider) error {
	if err := ValidateProvider(family, provider); err != nil {
		return err
	}
	m.mu.Lock()
	state, exists := m.families[family]
	if !exists {
		m.mu.Unlock()
		return errors.New("unknown provider family")
	}
	for index, current := range state.Providers {
		if current.Name == provider.Name {
			provider = preserveProviderSecrets(family, provider, current)
			state.Providers[index] = provider
			m.families[family] = state
			err := m.persist(ctx)
			ensure := m.ensureCert
			m.mu.Unlock()
			if err != nil {
				return err
			}
			if family == "saml" && provider.Enabled && ensure != nil {
				return ensure(ctx, provider.Name)
			}
			return nil
		}
	}
	state.Providers = append(state.Providers, normalizedProvider(provider))
	m.families[family] = state
	err := m.persist(ctx)
	ensure := m.ensureCert
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if family == "saml" && provider.Enabled && ensure != nil {
		return ensure(ctx, provider.Name)
	}
	return nil
}

func (m *ProviderManager) SetEnabled(ctx context.Context, family, name string, enabled bool) error {
	m.mu.Lock()
	state, exists := m.families[family]
	if !exists {
		m.mu.Unlock()
		return errors.New("unknown provider family")
	}
	for index := range state.Providers {
		if state.Providers[index].Name == name {
			state.Providers[index].Enabled = enabled
			m.families[family] = state
			err := m.persist(ctx)
			ensure := m.ensureCert
			m.mu.Unlock()
			if err != nil {
				return err
			}
			if family == "saml" && enabled && ensure != nil {
				return ensure(ctx, name)
			}
			return nil
		}
	}
	m.mu.Unlock()
	return errors.New("provider does not exist")
}

func (m *ProviderManager) SetFamilyEnabled(ctx context.Context, family string, enabled bool) error {
	m.mu.Lock()
	state, exists := m.families[family]
	if !exists {
		m.mu.Unlock()
		return errors.New("unknown provider family")
	}
	state.Enabled = enabled
	m.families[family] = state
	err := m.persist(ctx)
	state = m.families[family]
	ensure := m.ensureCert
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if family == "saml" && enabled && ensure != nil {
		for _, provider := range state.Providers {
			if provider.Enabled {
				if err := ensure(ctx, provider.Name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (m *ProviderManager) DeleteProvider(ctx context.Context, family, name string) error {
	m.mu.Lock()
	state, exists := m.families[family]
	if !exists {
		m.mu.Unlock()
		return errors.New("unknown provider family")
	}
	for index, provider := range state.Providers {
		if provider.Name == name {
			state.Providers = append(state.Providers[:index], state.Providers[index+1:]...)
			m.families[family] = state
			err := m.persist(ctx)
			m.mu.Unlock()
			return err
		}
	}
	m.mu.Unlock()
	return errors.New("provider does not exist")
}

func (m *ProviderManager) TestProvider(ctx context.Context, family string, provider ExternalProvider) error {
	if err := ValidateProvider(family, provider); err != nil {
		return err
	}
	m.mu.RLock()
	test := m.test
	m.mu.RUnlock()
	if test == nil {
		return errors.New("provider test service is unavailable")
	}
	return test(ctx, family, provider)
}

func (m *ProviderManager) SAMLMetadata(name string) ([]byte, error) {
	m.mu.RLock()
	metadata := m.metadata
	m.mu.RUnlock()
	if metadata == nil {
		return nil, errors.New("SAML metadata service is unavailable")
	}
	return metadata(context.Background(), name)
}

func (m *ProviderManager) RegenerateSAMLCertificate(ctx context.Context, name string) error {
	m.mu.RLock()
	regenerate := m.regenCert
	m.mu.RUnlock()
	if regenerate == nil {
		return errors.New("SAML certificate service is unavailable")
	}
	return regenerate(ctx, name)
}

func (m *ProviderManager) UploadSAMLCertificate(ctx context.Context, name, certPEM, keyPEM string) error {
	m.mu.RLock()
	upload := m.uploadCert
	m.mu.RUnlock()
	if upload == nil {
		return errors.New("SAML certificate service is unavailable")
	}
	return upload(ctx, name, certPEM, keyPEM)
}

func (m *ProviderManager) persist(ctx context.Context) error {
	if err := m.repo.SaveExternalProviders(ctx, cloneFamilies(m.families)); err != nil {
		return fmt.Errorf("save external authentication providers: %w", err)
	}
	return nil
}

func cloneFamilies(input map[string]ProviderFamily) map[string]ProviderFamily {
	output := make(map[string]ProviderFamily, len(input))
	for family, state := range input {
		state.Providers = append([]ExternalProvider(nil), state.Providers...)
		output[family] = state
	}
	return output
}

func preserveProviderSecrets(family string, incoming, current ExternalProvider) ExternalProvider {
	switch family {
	case "oidc":
		if incoming.OIDC.ClientSecret == "" {
			incoming.OIDC.ClientSecret = current.OIDC.ClientSecret
		}
	case "ldap":
		if incoming.LDAP.BindPassword == "" {
			incoming.LDAP.BindPassword = current.LDAP.BindPassword
		}
	case "saml":
		if incoming.SAML.SPPrivateKeyPEM == "" {
			incoming.SAML.SPPrivateKeyPEM = current.SAML.SPPrivateKeyPEM
		}
		if incoming.SAML.SPCertificatePEM == "" {
			incoming.SAML.SPCertificatePEM = current.SAML.SPCertificatePEM
		}
	}
	return incoming
}

func normalizedProviders(providers []ExternalProvider) []ExternalProvider {
	result := make([]ExternalProvider, 0, len(providers))
	for _, provider := range providers {
		result = append(result, normalizedProvider(provider))
	}
	return result
}

func normalizedProvider(provider ExternalProvider) ExternalProvider {
	provider.Name = strings.TrimSpace(provider.Name)
	provider.DisplayName = strings.TrimSpace(provider.DisplayName)
	if provider.UsernamePolicy.Mode == "" {
		provider.UsernamePolicy.Mode = "prompt_on_first_login"
		provider.UsernamePolicy.AllowCustom = true
	}
	if provider.RoleMapping == nil {
		provider.RoleMapping = map[string][]string{}
	}
	if provider.AdminGroups == nil {
		provider.AdminGroups = []string{}
	}
	return provider
}
