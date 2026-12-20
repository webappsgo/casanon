package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-ldap/ldap/v3"
	saml "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	"golang.org/x/oauth2"
)

const (
	externalAuthTimeout = 10 * time.Second
	maxSAMLMetadataSize = 2 << 20
	maxSAMLResponseSize = 2 << 20
)

type oidcTransaction struct {
	provider string
	nonce    string
	verifier string
	expires  time.Time
}

type samlTransaction struct {
	provider string
	request  string
	expires  time.Time
}

type cachedOIDCProvider struct {
	provider *oidc.Provider
	expires  time.Time
}

type cachedSAMLProvider struct {
	provider *saml.SAMLServiceProvider
	digest   [32]byte
}

type ProtocolService struct {
	providers  *ProviderManager
	startupURL string
	httpClient *http.Client
	mu         sync.Mutex
	oidcCache  map[string]cachedOIDCProvider
	oidcStates map[string]oidcTransaction
	samlStates map[string]samlTransaction
	samlCache  map[string]cachedSAMLProvider
	replays    map[string]time.Time
	ldapFails  map[string]time.Time
}

func NewProtocolService(providers *ProviderManager, startupURL string) (*ProtocolService, error) {
	if providers == nil {
		return nil, errors.New("external provider manager is required")
	}
	parsed, err := url.Parse(startupURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("startup URL is invalid")
	}
	service := &ProtocolService{
		providers: providers, startupURL: strings.TrimSuffix(startupURL, "/"),
		httpClient: safeProviderHTTPClient(), oidcCache: make(map[string]cachedOIDCProvider),
		oidcStates: make(map[string]oidcTransaction), samlStates: make(map[string]samlTransaction), samlCache: make(map[string]cachedSAMLProvider),
		replays: make(map[string]time.Time), ldapFails: make(map[string]time.Time),
	}
	providers.SetProtocolOperations(service.TestProvider, service.SAMLMetadata, service.RegenerateSAMLCertificate, service.UploadSAMLCertificate, service.EnsureSAMLCertificate)
	providers.SetLoginOperations(service.BeginOIDC, service.CompleteOIDC, service.AuthenticateLDAP, service.BeginSAML, service.CompleteSAML)
	providers.SetOIDCRefreshOperation(service.RefreshOIDC)
	providers.SetOIDCLogoutOperations(service.OIDCLogoutURL, service.ValidateOIDCLogoutToken)
	return service, nil
}

func (s *ProtocolService) TestProvider(ctx context.Context, family string, provider ExternalProvider) error {
	if err := ValidateProvider(family, provider); err != nil {
		return err
	}
	switch family {
	case "oidc":
		_, err := s.oidcProvider(ctx, provider)
		return err
	case "ldap":
		connection, err := s.ldapConnection(provider)
		if err != nil {
			return errors.New("LDAP provider connection failed")
		}
		defer func() { _ = connection.Close() }()
		if provider.LDAP.BindDN != "" {
			if err := connection.Bind(provider.LDAP.BindDN, provider.LDAP.BindPassword); err != nil {
				return errors.New("LDAP service-account bind failed")
			}
		}
		return nil
	case "saml":
		sp, err := s.samlProvider(ctx, provider)
		if err != nil {
			return err
		}
		_, err = sp.BuildAuthRequestDocument()
		return err
	default:
		return errors.New("unknown provider family")
	}
}

func (s *ProtocolService) BeginOIDC(ctx context.Context, name, callbackURL string) (string, string, error) {
	provider, ok := s.providers.Provider("oidc", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("oidc") {
		return "", "", errors.New("OIDC provider is unavailable")
	}
	idp, err := s.oidcProvider(ctx, provider)
	if err != nil {
		return "", "", err
	}
	state, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	s.oidcStates[state] = oidcTransaction{provider: name, nonce: nonce, verifier: verifier, expires: time.Now().Add(5 * time.Minute)}
	s.mu.Unlock()
	config := s.oauthConfig(provider, idp.Endpoint(), callbackURL)
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	return config.AuthCodeURL(state, options...), state, nil
}

func (s *ProtocolService) CompleteOIDC(ctx context.Context, name, state, code string) (ExternalIdentity, error) {
	s.mu.Lock()
	transaction, exists := s.oidcStates[state]
	if exists {
		delete(s.oidcStates, state)
	}
	s.mu.Unlock()
	if !exists || transaction.provider != name || time.Now().After(transaction.expires) {
		return ExternalIdentity{}, errors.New("OIDC login transaction is invalid or expired")
	}
	provider, ok := s.providers.Provider("oidc", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("oidc") {
		return ExternalIdentity{}, errors.New("OIDC provider is unavailable")
	}
	idp, err := s.oidcProvider(ctx, provider)
	if err != nil {
		return ExternalIdentity{}, err
	}
	config := s.oauthConfig(provider, idp.Endpoint(), s.oidcCallbackURL(name))
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(transaction.verifier))
	if err != nil {
		return ExternalIdentity{}, errors.New("OIDC authorization code exchange failed")
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return ExternalIdentity{}, errors.New("OIDC provider did not return an ID token")
	}
	verified, err := idp.Verifier(&oidc.Config{ClientID: provider.OIDC.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return ExternalIdentity{}, errors.New("OIDC ID token validation failed")
	}
	if verified.Nonce != transaction.nonce {
		return ExternalIdentity{}, errors.New("OIDC nonce validation failed")
	}
	claims := make(map[string]any)
	if err := verified.Claims(&claims); err != nil {
		return ExternalIdentity{}, errors.New("OIDC identity claims are invalid")
	}
	identity := identityFromClaims("oidc", name, claims, provider.ClaimsMapping, provider.OIDC.GroupsClaim)
	if identity.ExternalID == "" {
		return ExternalIdentity{}, errors.New("OIDC identity subject is missing")
	}
	identity.IDPSID = claimString(claims, "sid")
	identity.RefreshToken = token.RefreshToken
	return identity, nil
}

func (s *ProtocolService) RefreshOIDC(ctx context.Context, name, refreshToken string) (string, error) {
	provider, ok := s.providers.Provider("oidc", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("oidc") || refreshToken == "" {
		return "", errors.New("OIDC provider or refresh token is unavailable")
	}
	if provider.OIDC.TokenRefreshInterval <= 0 {
		return refreshToken, nil
	}
	idp, err := s.oidcProvider(ctx, provider)
	if err != nil {
		return "", err
	}
	config := s.oauthConfig(provider, idp.Endpoint(), s.oidcCallbackURL(name))
	expired := &oauth2.Token{RefreshToken: refreshToken, Expiry: time.Now().Add(-time.Minute)}
	token, err := config.TokenSource(ctx, expired).Token()
	if err != nil {
		return "", errors.New("OIDC refresh grant failed")
	}
	if token.RefreshToken == "" {
		token.RefreshToken = refreshToken
	}
	return token.RefreshToken, nil
}

func (s *ProtocolService) OIDCLogoutURL(ctx context.Context, name, returnURL string) (string, error) {
	provider, ok := s.providers.Provider("oidc", name)
	if !ok {
		return "", errors.New("OIDC provider does not exist")
	}
	if !provider.OIDC.RPInitiatedLogout {
		return "", nil
	}
	idp, err := s.oidcProvider(ctx, provider)
	if err != nil {
		return "", err
	}
	var metadata map[string]any
	if err := idp.Claims(&metadata); err != nil {
		return "", err
	}
	endpoint := claimString(metadata, "end_session_endpoint")
	if endpoint == "" {
		return "", nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", errors.New("OIDC end-session endpoint is invalid")
	}
	query := parsed.Query()
	query.Set("client_id", provider.OIDC.ClientID)
	query.Set("post_logout_redirect_uri", returnURL)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func (s *ProtocolService) ValidateOIDCLogoutToken(ctx context.Context, name, raw string) (string, string, string, error) {
	provider, ok := s.providers.Provider("oidc", name)
	if !ok || !provider.OIDC.BackchannelLogout || !provider.Enabled || !s.providers.FamilyEnabled("oidc") {
		return "", "", "", errors.New("OIDC back-channel logout is unavailable")
	}
	idp, err := s.oidcProvider(ctx, provider)
	if err != nil {
		return "", "", "", err
	}
	verified, err := idp.Verifier(&oidc.Config{ClientID: provider.OIDC.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", "", "", errors.New("OIDC logout token signature or claims are invalid")
	}
	var claims map[string]any
	if err := verified.Claims(&claims); err != nil {
		return "", "", "", errors.New("OIDC logout token claims are invalid")
	}
	sid, sub, jti := claimString(claims, "sid"), claimString(claims, "sub"), claimString(claims, "jti")
	if sid == "" && sub == "" || jti == "" || claimString(claims, "nonce") != "" {
		return "", "", "", errors.New("OIDC logout token is missing required claims")
	}
	var events map[string]any
	if json.Unmarshal(claimJSON(claims["events"]), &events) != nil || events["http://schemas.openid.net/event/backchannel-logout"] == nil {
		return "", "", "", errors.New("OIDC logout event claim is missing")
	}
	iat, ok := numericClaim(claims["iat"])
	if !ok {
		return "", "", "", errors.New("OIDC logout issued-at claim is invalid")
	}
	skew := provider.OIDC.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	now := time.Now()
	issued := time.Unix(int64(iat), 0)
	if issued.After(now.Add(skew)) || now.Sub(issued) > skew {
		return "", "", "", errors.New("OIDC logout issued-at claim is outside clock skew")
	}
	return sid, sub, jti, nil
}

func claimJSON(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

func numericClaim(value any) (float64, bool) {
	switch number := value.(type) {
	case float64:
		return number, true
	case json.Number:
		parsed, err := number.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func (s *ProtocolService) BeginSAML(ctx context.Context, name, callbackURL string) (string, string, error) {
	provider, ok := s.providers.Provider("saml", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("saml") {
		return "", "", errors.New("SAML provider is unavailable")
	}
	sp, err := s.samlProvider(ctx, provider)
	if err != nil {
		return "", "", err
	}
	state, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	request, err := sp.BuildAuthRequestDocument()
	if err != nil {
		return "", "", errors.New("SAML authentication request could not be created")
	}
	requestID := request.Root().SelectAttrValue("ID", "")
	if requestID == "" {
		return "", "", errors.New("SAML authentication request has no identifier")
	}
	redirect, err := sp.BuildAuthURLFromDocument(state, request)
	if err != nil {
		return "", "", errors.New("SAML authentication request could not be signed")
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	s.samlStates[state] = samlTransaction{provider: name, request: requestID, expires: time.Now().Add(5 * time.Minute)}
	s.mu.Unlock()
	return redirect, state, nil
}

func (s *ProtocolService) CompleteSAML(ctx context.Context, name, relayState string, request *http.Request) (ExternalIdentity, error) {
	s.mu.Lock()
	transaction, exists := s.samlStates[relayState]
	if exists {
		delete(s.samlStates, relayState)
	}
	s.mu.Unlock()
	if !exists || transaction.provider != name || time.Now().After(transaction.expires) {
		return ExternalIdentity{}, errors.New("SAML login transaction is invalid or expired")
	}
	provider, ok := s.providers.Provider("saml", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("saml") {
		return ExternalIdentity{}, errors.New("SAML provider is unavailable")
	}
	sp, err := s.samlProvider(ctx, provider)
	if err != nil {
		return ExternalIdentity{}, err
	}
	if err := request.ParseForm(); err != nil {
		return ExternalIdentity{}, errors.New("SAML response form is invalid")
	}
	if request.Form.Get("RelayState") != relayState {
		return ExternalIdentity{}, errors.New("SAML RelayState validation failed")
	}
	responseInfo, err := sp.RetrieveAssertionInfo(request.Form.Get("SAMLResponse"))
	if err != nil {
		return ExternalIdentity{}, errors.New("SAML assertion validation failed")
	}
	if len(responseInfo.Assertions) == 0 || !responseInfo.Assertions[0].SignatureValidated {
		return ExternalIdentity{}, errors.New("SAML assertion is unsigned")
	}
	assertion := responseInfo.Assertions[0]
	if assertion.Subject == nil || assertion.Subject.SubjectConfirmation == nil || assertion.Subject.SubjectConfirmation.SubjectConfirmationData == nil || assertion.Subject.SubjectConfirmation.SubjectConfirmationData.InResponseTo != transaction.request {
		return ExternalIdentity{}, errors.New("SAML response does not match the authentication request")
	}
	if responseInfo.WarningInfo == nil || responseInfo.WarningInfo.InvalidTime || responseInfo.WarningInfo.NotInAudience {
		return ExternalIdentity{}, errors.New("SAML assertion conditions are invalid")
	}
	if assertion.ID == "" || s.replayed("saml:"+name+":"+assertion.ID, time.Now().Add(5*time.Minute)) {
		return ExternalIdentity{}, errors.New("SAML assertion was already used")
	}
	if assertion.Subject == nil || assertion.Subject.NameID == nil || strings.TrimSpace(responseInfo.NameID) == "" {
		return ExternalIdentity{}, errors.New("SAML assertion does not contain a subject")
	}
	value := func(key string) string {
		name := provider.SAML.AttributeMapping[key]
		if name == "" {
			return ""
		}
		return responseInfo.Values.Get(name)
	}
	nameIDFormat := assertion.Subject.NameID.Format
	externalID := responseInfo.NameID
	if nameIDFormat != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		externalID = value("external_id")
	}
	if externalID == "" || (nameIDFormat == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" && value("external_id") == "") {
		return ExternalIdentity{}, errors.New("SAML stable external identifier is unavailable")
	}
	groups := []string{}
	if attribute := provider.SAML.AttributeMapping["groups"]; attribute != "" {
		groups = append(groups, responseInfo.Values.GetAll(attribute)...)
	}
	sid := responseInfo.SessionIndex
	return ExternalIdentity{Source: "saml:" + name, ExternalID: externalID, Username: value("username"), Email: value("email"), Name: value("name"), Groups: groups, IDPSID: sid}, nil
}

func (s *ProtocolService) AuthenticateLDAP(ctx context.Context, name, username, password string) (ExternalIdentity, error) {
	provider, ok := s.providers.Provider("ldap", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("ldap") {
		return ExternalIdentity{}, errors.New("invalid LDAP credentials")
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return ExternalIdentity{}, errors.New("invalid LDAP credentials")
	}
	backoffKey := name + ":" + strings.ToLower(username)
	s.mu.Lock()
	if until := s.ldapFails[backoffKey]; time.Now().Before(until) {
		s.mu.Unlock()
		return ExternalIdentity{}, errors.New("invalid LDAP credentials")
	}
	s.mu.Unlock()
	connection, err := s.ldapConnection(provider)
	if err != nil {
		return ExternalIdentity{}, errors.New("LDAP provider is unavailable")
	}
	defer func() { _ = connection.Close() }()
	if provider.LDAP.BindDN != "" {
		if err := connection.Bind(provider.LDAP.BindDN, provider.LDAP.BindPassword); err != nil {
			s.recordLDAPFailure(name+":service", provider.LDAP.BindFailureBackoff)
			return ExternalIdentity{}, errors.New("LDAP provider is unavailable")
		}
	}
	filter := strings.ReplaceAll(provider.LDAP.UserFilter, "{username}", ldap.EscapeFilter(username))
	if !strings.Contains(provider.LDAP.UserFilter, "{username}") {
		return ExternalIdentity{}, errors.New("LDAP user filter must include {username}")
	}
	uniqueAttribute := provider.LDAP.Attributes["unique_id"]
	if uniqueAttribute == "" {
		uniqueAttribute, err = s.detectLDAPUniqueID(connection)
		if err != nil {
			return ExternalIdentity{}, errors.New("LDAP unique identifier attribute could not be detected")
		}
	}
	attributes := []string{uniqueAttribute}
	for _, key := range []string{"username", "email", "name", "groups"} {
		if attribute := provider.LDAP.Attributes[key]; attribute != "" {
			attributes = append(attributes, attribute)
		}
	}
	request := ldap.NewSearchRequest(provider.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(provider.LDAP.RequestTimeout.Seconds()), false, filter, uniqueStrings(attributes), nil)
	result, err := connection.Search(request)
	if err != nil || len(result.Entries) != 1 {
		s.recordLDAPFailure(backoffKey, provider.LDAP.BindFailureBackoff)
		return ExternalIdentity{}, errors.New("invalid LDAP credentials")
	}
	entry := result.Entries[0]
	immutable := entry.GetRawAttributeValue(uniqueAttribute)
	if len(immutable) == 0 {
		return ExternalIdentity{}, errors.New("LDAP provider did not return its configured immutable identifier")
	}
	if err := s.verifyLDAPUser(provider, entry.DN, password); err != nil {
		s.recordLDAPFailure(backoffKey, provider.LDAP.BindFailureBackoff)
		return ExternalIdentity{}, errors.New("invalid LDAP credentials")
	}
	s.clearLDAPFailure(backoffKey)
	externalID := string(immutable)
	if strings.EqualFold(uniqueAttribute, "objectGUID") {
		externalID = canonicalADGUID(immutable)
	}
	identity := ExternalIdentity{Source: "ldap:" + name, ExternalID: externalID}
	identity.Username = entry.GetAttributeValue(provider.LDAP.Attributes["username"])
	identity.Email = entry.GetAttributeValue(provider.LDAP.Attributes["email"])
	identity.Name = entry.GetAttributeValue(provider.LDAP.Attributes["name"])
	if attr := provider.LDAP.Attributes["groups"]; attr != "" {
		identity.Groups = entry.GetAttributeValues(attr)
	}
	if provider.LDAP.NestedGroups {
		groups, groupErr := s.ldapNestedGroups(connection, provider, entry.DN)
		if groupErr != nil {
			return ExternalIdentity{}, errors.New("LDAP group membership could not be resolved")
		}
		identity.Groups = uniqueStrings(append(identity.Groups, groups...))
	}
	if identity.Username == "" {
		identity.Username = username
	}
	return identity, nil
}

func (s *ProtocolService) ldapNestedGroups(connection *ldap.Conn, provider ExternalProvider, userDN string) ([]string, error) {
	pageSize := provider.LDAP.PageSize
	if pageSize == 0 {
		pageSize = 500
	}
	if pageSize > 5000 {
		pageSize = 5000
	}
	filter := "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(userDN) + "))"
	request := ldap.NewSearchRequest(provider.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(provider.LDAP.RequestTimeout.Seconds()), false, filter, []string{"cn"}, nil)
	result, err := connection.SearchWithPaging(request, pageSize)
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(result.Entries))
	for _, group := range result.Entries {
		if group.DN != "" {
			groups = append(groups, group.DN)
		}
	}
	return groups, nil
}

func (s *ProtocolService) SAMLMetadata(ctx context.Context, name string) ([]byte, error) {
	provider, ok := s.providers.Provider("saml", name)
	if !ok || !provider.Enabled || !s.providers.FamilyEnabled("saml") {
		return nil, errors.New("SAML provider is unavailable")
	}
	sp, err := s.samlProvider(ctx, provider)
	if err != nil {
		return nil, err
	}
	entity, err := sp.Metadata()
	if err != nil {
		return nil, errors.New("SAML metadata could not be generated")
	}
	metadata, err := xml.MarshalIndent(entity, "", "  ")
	if err != nil {
		return nil, errors.New("SAML metadata could not be generated")
	}
	return append(metadata, '\n'), nil
}

func (s *ProtocolService) RegenerateSAMLCertificate(ctx context.Context, name string) error {
	provider, ok := s.providers.Provider("saml", name)
	if !ok {
		return errors.New("SAML provider does not exist")
	}
	if !provider.SAML.AutoGenerateCert {
		return errors.New("SAML certificate rotation is managed by the operator")
	}
	expiryDays := provider.SAML.CertExpiryDays
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	privateKey, certificate, err := generateSAMLCertificate(name, expiryDays)
	if err != nil {
		return err
	}
	provider.SAML.SPPrivateKeyPEM = privateKey
	provider.SAML.SPCertificatePEM = certificate
	return s.providers.SaveProvider(ctx, "saml", provider)
}

func (s *ProtocolService) EnsureSAMLCertificate(ctx context.Context, name string) error {
	provider, ok := s.providers.Provider("saml", name)
	if !ok || !provider.Enabled {
		return nil
	}
	if provider.SAML.SPCertificatePEM != "" && provider.SAML.SPPrivateKeyPEM != "" {
		return nil
	}
	if !provider.SAML.AutoGenerateCert {
		return errors.New("SAML SP certificate is not configured")
	}
	expiryDays := provider.SAML.CertExpiryDays
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	privateKey, certificate, err := generateSAMLCertificate(name, expiryDays)
	if err != nil {
		return err
	}
	provider.SAML.SPPrivateKeyPEM = privateKey
	provider.SAML.SPCertificatePEM = certificate
	return s.providers.SaveProvider(ctx, "saml", provider)
}

func (s *ProtocolService) UploadSAMLCertificate(ctx context.Context, name, certificatePEM, privateKeyPEM string) error {
	provider, ok := s.providers.Provider("saml", name)
	if !ok {
		return errors.New("SAML provider does not exist")
	}
	if _, err := parseSAMLKeypair(certificatePEM, privateKeyPEM); err != nil {
		return errors.New("SAML certificate and private key do not form a valid keypair")
	}
	provider.SAML.AutoGenerateCert = false
	provider.SAML.SPCertificatePEM = certificatePEM
	provider.SAML.SPPrivateKeyPEM = privateKeyPEM
	return s.providers.SaveProvider(ctx, "saml", provider)
}

func (s *ProtocolService) oidcProvider(ctx context.Context, provider ExternalProvider) (*oidc.Provider, error) {
	if err := absoluteHTTPSURL(provider.OIDC.Issuer); err != nil {
		return nil, errors.New("OIDC issuer URL is invalid")
	}
	s.mu.Lock()
	if cached, ok := s.oidcCache[provider.Name]; ok && time.Now().Before(cached.expires) {
		s.mu.Unlock()
		return cached.provider, nil
	}
	s.mu.Unlock()
	requestContext, cancel := context.WithTimeout(ctx, externalAuthTimeout)
	defer cancel()
	requestContext = oidc.ClientContext(requestContext, s.httpClient)
	providerObject, err := oidc.NewProvider(requestContext, provider.OIDC.Issuer)
	if err != nil {
		return nil, errors.New("OIDC discovery document could not be loaded")
	}
	ttl := provider.OIDC.DiscoveryCacheTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	s.mu.Lock()
	s.oidcCache[provider.Name] = cachedOIDCProvider{provider: providerObject, expires: time.Now().Add(ttl)}
	s.mu.Unlock()
	return providerObject, nil
}

func (s *ProtocolService) oauthConfig(provider ExternalProvider, endpoint oauth2.Endpoint, callbackURL string) *oauth2.Config {
	scopes := append([]string(nil), provider.OIDC.Scopes...)
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	return &oauth2.Config{ClientID: provider.OIDC.ClientID, ClientSecret: provider.OIDC.ClientSecret, Endpoint: endpoint, RedirectURL: callbackURL, Scopes: scopes}
}

func (s *ProtocolService) oidcCallbackURL(name string) string {
	return s.startupURL + "/server/auth/oidc/" + url.PathEscape(name) + "/callback"
}

func (s *ProtocolService) samlProvider(ctx context.Context, provider ExternalProvider) (*saml.SAMLServiceProvider, error) {
	if provider.SAML.SPPrivateKeyPEM == "" || provider.SAML.SPCertificatePEM == "" {
		if err := s.EnsureSAMLCertificate(ctx, provider.Name); err != nil {
			return nil, err
		}
		provider, _ = s.providers.Provider("saml", provider.Name)
	}
	digest := sha256.Sum256([]byte(provider.Name + provider.SAML.SPPrivateKeyPEM + provider.SAML.SPCertificatePEM + provider.SAML.IDPMetadataURL + provider.SAML.IDPMetadataXML + provider.SAML.SPEntityID + provider.SAML.ACSURL))
	s.mu.Lock()
	if cached, ok := s.samlCache[provider.Name]; ok && cached.digest == digest {
		s.mu.Unlock()
		return cached.provider, nil
	}
	s.mu.Unlock()
	entityID := provider.SAML.SPEntityID
	if entityID == "" {
		entityID = s.startupURL + "/server/auth/saml/" + url.PathEscape(provider.Name) + "/metadata"
	}
	acsURL := provider.SAML.ACSURL
	if acsURL == "" {
		acsURL = s.startupURL + "/server/auth/saml/" + url.PathEscape(provider.Name) + "/acs"
	}
	metadata, err := s.loadSAMLMetadata(ctx, provider)
	if err != nil {
		return nil, err
	}
	if metadata.IDPSSODescriptor == nil {
		return nil, errors.New("SAML metadata contains no identity provider")
	}
	keyPair, err := parseSAMLKeypair(provider.SAML.SPCertificatePEM, provider.SAML.SPPrivateKeyPEM)
	if err != nil {
		return nil, errors.New("SAML SP certificate is invalid")
	}
	metadataURL, err := url.Parse(entityID)
	if err != nil || metadataURL.Scheme == "" || metadataURL.Host == "" {
		return nil, errors.New("SAML SP entity ID is invalid")
	}
	acs, err := url.Parse(acsURL)
	if err != nil {
		return nil, errors.New("SAML ACS URL is invalid")
	}
	if metadata.EntityID == "" || len(metadata.IDPSSODescriptor.SingleSignOnServices) == 0 {
		return nil, errors.New("SAML metadata has no issuer or sign-in service")
	}
	sso := metadata.IDPSSODescriptor.SingleSignOnServices[0]
	for _, endpoint := range metadata.IDPSSODescriptor.SingleSignOnServices {
		if endpoint.Binding == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" {
			sso = endpoint
			break
		}
	}
	certificates := make([]*x509.Certificate, 0)
	for _, descriptor := range metadata.IDPSSODescriptor.KeyDescriptors {
		if descriptor.Use != "" && descriptor.Use != "signing" {
			continue
		}
		for _, encoded := range descriptor.KeyInfo.X509Data.X509Certificates {
			der, decodeErr := base64.StdEncoding.DecodeString(encoded.Data)
			if decodeErr != nil {
				return nil, errors.New("SAML metadata contains an invalid signing certificate")
			}
			certificate, parseErr := x509.ParseCertificate(der)
			if parseErr != nil {
				return nil, errors.New("SAML metadata contains an invalid signing certificate")
			}
			certificates = append(certificates, certificate)
		}
	}
	if len(certificates) == 0 {
		return nil, errors.New("SAML metadata contains no signing certificate")
	}
	sp := &saml.SAMLServiceProvider{
		IdentityProviderSSOURL: sso.Location, IdentityProviderSSOBinding: sso.Binding,
		IdentityProviderIssuer: metadata.EntityID, ServiceProviderIssuer: entityID,
		AssertionConsumerServiceURL: acs.String(), AudienceURI: entityID,
		IDPCertificateStore: &dsig.MemoryX509CertificateStore{Roots: certificates},
		NameIdFormat:        provider.SAML.NameIDFormat, SignAuthnRequests: provider.SAML.SignRequests,
	}
	if err := sp.SetSPKeyStore(&saml.KeyStore{Signer: keyPair.PrivateKey.(crypto.Signer), Cert: keyPair.Leaf.Raw}); err != nil {
		return nil, errors.New("SAML SP signing key could not be configured")
	}
	s.mu.Lock()
	s.samlCache[provider.Name] = cachedSAMLProvider{provider: sp, digest: digest}
	s.mu.Unlock()
	return sp, nil
}

type samlMetadataEntities struct {
	Entities []types.EntityDescriptor `xml:"EntityDescriptor"`
	Nested   []samlMetadataEntities   `xml:"EntitiesDescriptor"`
}

func (s *ProtocolService) loadSAMLMetadata(ctx context.Context, provider ExternalProvider) (*types.EntityDescriptor, error) {
	var metadata []byte
	if provider.SAML.IDPMetadataXML != "" {
		metadata = []byte(provider.SAML.IDPMetadataXML)
	} else {
		if err := absoluteHTTPSURL(provider.SAML.IDPMetadataURL); err != nil {
			return nil, errors.New("SAML metadata URL is invalid")
		}
		metadataURL, _ := url.Parse(provider.SAML.IDPMetadataURL)
		if err := validatePublicDestination(metadataURL.Hostname()); err != nil {
			return nil, errors.New("SAML metadata host must resolve to a public address")
		}
		requestContext, cancel := context.WithTimeout(ctx, externalAuthTimeout)
		defer cancel()
		request, err := http.NewRequestWithContext(requestContext, http.MethodGet, provider.SAML.IDPMetadataURL, nil)
		if err != nil {
			return nil, errors.New("SAML metadata request could not be created")
		}
		response, err := s.httpClient.Do(request)
		if err != nil {
			return nil, errors.New("SAML metadata could not be retrieved")
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return nil, errors.New("SAML metadata endpoint returned an unsuccessful status")
		}
		metadata, err = io.ReadAll(io.LimitReader(response.Body, maxSAMLMetadataSize+1))
		if err != nil || len(metadata) > maxSAMLMetadataSize {
			return nil, errors.New("SAML metadata exceeds the supported size")
		}
	}
	var direct types.EntityDescriptor
	if err := xml.Unmarshal(metadata, &direct); err == nil && direct.IDPSSODescriptor != nil {
		return &direct, nil
	}
	var entities samlMetadataEntities
	if err := xml.Unmarshal(metadata, &entities); err != nil {
		return nil, errors.New("SAML metadata XML is invalid")
	}
	if entity := findSAMLMetadataEntity(entities); entity != nil {
		return entity, nil
	}
	return nil, errors.New("SAML metadata contains no identity provider")
}

func findSAMLMetadataEntity(entities samlMetadataEntities) *types.EntityDescriptor {
	for index := range entities.Entities {
		if entities.Entities[index].IDPSSODescriptor != nil {
			return &entities.Entities[index]
		}
	}
	for _, nested := range entities.Nested {
		if entity := findSAMLMetadataEntity(nested); entity != nil {
			return entity
		}
	}
	return nil
}

func (s *ProtocolService) ldapConnection(provider ExternalProvider) (*ldap.Conn, error) {
	settings := provider.LDAP
	servers := append([]string{settings.Server}, settings.FailoverServers...)
	var lastErr error
	for _, server := range servers {
		connection, err := s.ldapConnectionToServer(settings, server)
		if err == nil {
			return connection, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("LDAP provider has no configured server")
	}
	return nil, lastErr
}

func (s *ProtocolService) ldapConnectionToServer(settings LDAPSettings, server string) (*ldap.Conn, error) {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("LDAP server URL is invalid")
	}
	mode := settings.TLSMode
	if mode == "" {
		mode = "starttls"
	}
	if mode == "none" && !isLocalLDAPHost(parsed.Hostname()) {
		return nil, errors.New("plaintext LDAP is allowed only for localhost testing")
	}
	if (mode == "ldaps" && parsed.Scheme != "ldaps") || (mode == "starttls" && parsed.Scheme != "ldap") {
		return nil, errors.New("LDAP URL scheme does not match its TLS mode")
	}
	if settings.ConnectTimeout <= 0 {
		settings.ConnectTimeout = 5 * time.Second
	}
	config := &tls.Config{ServerName: parsed.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: !settings.TLSVerify}
	var connection *ldap.Conn
	if mode == "ldaps" {
		connection, err = ldap.DialURL(server, ldap.DialWithDialer(&net.Dialer{Timeout: settings.ConnectTimeout}), ldap.DialWithTLSConfig(config))
	} else {
		connection, err = ldap.DialURL(server, ldap.DialWithDialer(&net.Dialer{Timeout: settings.ConnectTimeout}))
		if err == nil && mode == "starttls" {
			err = connection.StartTLS(config)
		}
	}
	if err != nil {
		if connection != nil {
			_ = connection.Close()
		}
		return nil, err
	}
	connection.SetTimeout(settings.RequestTimeout)
	return connection, nil
}

func (s *ProtocolService) verifyLDAPUser(provider ExternalProvider, dn, password string) error {
	connection, err := s.ldapConnection(provider)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	return connection.Bind(dn, password)
}

func (s *ProtocolService) detectLDAPUniqueID(connection *ldap.Conn) (string, error) {
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(externalAuthTimeout.Seconds()), false, "(objectClass=*)", []string{"supportedCapabilities"}, nil)
	result, err := connection.Search(request)
	if err != nil {
		return "", err
	}
	if len(result.Entries) != 0 {
		for _, value := range result.Entries[0].GetAttributeValues("supportedCapabilities") {
			if value == "1.2.840.113556.1.4.800" {
				return "objectGUID", nil
			}
		}
	}
	return "entryUUID", nil
}

func (s *ProtocolService) recordLDAPFailure(key string, delay time.Duration) {
	if delay <= 0 {
		delay = 30 * time.Second
	}
	s.mu.Lock()
	s.ldapFails[key] = time.Now().Add(delay)
	s.mu.Unlock()
}

func (s *ProtocolService) clearLDAPFailure(key string) {
	s.mu.Lock()
	delete(s.ldapFails, key)
	s.mu.Unlock()
}

func (s *ProtocolService) cleanupLocked(now time.Time) {
	for state, transaction := range s.oidcStates {
		if !now.Before(transaction.expires) {
			delete(s.oidcStates, state)
		}
	}
	for state, transaction := range s.samlStates {
		if !now.Before(transaction.expires) {
			delete(s.samlStates, state)
		}
	}
	for key, expiry := range s.replays {
		if !now.Before(expiry) {
			delete(s.replays, key)
		}
	}
}

func (s *ProtocolService) replayed(key string, expiry time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked(time.Now())
	if _, exists := s.replays[key]; exists {
		return true
	}
	s.replays[key] = expiry
	return false
}

func identityFromClaims(family, provider string, claims map[string]any, mapping map[string]string, groupsClaim string) ExternalIdentity {
	if mapping == nil {
		mapping = map[string]string{}
	}
	usernameClaim := defaultString(mapping["username"], "preferred_username")
	emailClaim := defaultString(mapping["email"], "email")
	nameClaim := defaultString(mapping["name"], "name")
	groupsClaim = defaultString(mapping["groups"], groupsClaim)
	groupsClaim = defaultString(groupsClaim, "groups")
	subjectClaim := defaultString(mapping["external_id"], "sub")
	return ExternalIdentity{
		Source: family + ":" + provider, ExternalID: claimString(claims, subjectClaim),
		Username: claimString(claims, usernameClaim), Email: claimString(claims, emailClaim),
		Name: claimString(claims, nameClaim), Groups: claimStrings(claims, groupsClaim),
	}
}

func claimString(claims map[string]any, name string) string {
	value := nestedClaim(claims, name)
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func claimStrings(claims map[string]any, name string) []string {
	value := nestedClaim(claims, name)
	result := []string{}
	switch values := value.(type) {
	case []any:
		for _, raw := range values {
			if item, ok := raw.(string); ok && strings.TrimSpace(item) != "" {
				result = append(result, item)
			}
		}
	case []string:
		result = append(result, values...)
	case string:
		if strings.TrimSpace(values) != "" {
			result = append(result, values)
		}
	}
	return uniqueStrings(result)
}

func nestedClaim(claims map[string]any, name string) any {
	var value any = claims
	for _, part := range strings.Split(name, ".") {
		mapping, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = mapping[part]
	}
	return value
}

func randomToken(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func canonicalADGUID(value []byte) string {
	if len(value) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%x", reverseBytes(value[:4]), reverseBytes(value[4:6]), reverseBytes(value[6:8]), value[8], value[9], value[10:16])
}

func reverseBytes(value []byte) []byte {
	result := append([]byte(nil), value...)
	for first, last := 0, len(result)-1; first < last; first, last = first+1, last-1 {
		result[first], result[last] = result[last], result[first]
	}
	return result
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func isLocalLDAPHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addresses, err := net.LookupIP(host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			return false
		}
	}
	return true
}

func safeProviderHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		Timeout:   externalAuthTimeout,
		CheckRedirect: func(request *http.Request, previous []*http.Request) error {
			if len(previous) >= 3 || request.URL.Scheme != "https" {
				return errors.New("provider redirect is not allowed")
			}
			return validatePublicDestination(request.URL.Hostname())
		},
	}
}

func validatePublicDestination(host string) error {
	addresses, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	if len(addresses) == 0 {
		return errors.New("provider hostname did not resolve")
	}
	for _, address := range addresses {
		if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() {
			return errors.New("provider resolves to a non-public address")
		}
	}
	return nil
}

func generateSAMLCertificate(name string, expiryDays int) (string, string, error) {
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	template := x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Casanon SAML SP " + name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Duration(expiryDays) * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(privateKey), string(certificate), nil
}

func parseSAMLKeypair(certificatePEM, privateKeyPEM string) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certificatePEM), []byte(privateKeyPEM))
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, errors.New("SAML certificate is empty")
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	return pair, nil
}
