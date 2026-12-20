package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/russellhaering/gosaml2/types"
)

type protocolTestRepository struct {
	families map[string]ProviderFamily
	saves    int
	err      error
}

func (r *protocolTestRepository) LoadExternalProviders(context.Context) (map[string]ProviderFamily, error) {
	return r.families, r.err
}

func (r *protocolTestRepository) SaveExternalProviders(_ context.Context, families map[string]ProviderFamily) error {
	r.saves++
	if r.err != nil {
		return r.err
	}
	r.families = families
	return nil
}

func newProtocolTestService(t *testing.T, families map[string]ProviderFamily) (*ProtocolService, *protocolTestRepository) {
	t.Helper()
	if families == nil {
		families = make(map[string]ProviderFamily)
	}
	repository := &protocolTestRepository{families: families}
	manager, err := NewProviderManager(context.Background(), repository)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewProtocolService(manager, "https://casanon.example")
	if err != nil {
		t.Fatal(err)
	}
	return service, repository
}

func TestNewProtocolServiceValidatesURLAndConnectsOperations(t *testing.T) {
	if _, err := NewProtocolService(nil, "https://casanon.example"); err == nil {
		t.Fatal("nil provider manager was accepted")
	}
	manager, err := NewProviderManager(context.Background(), &protocolTestRepository{families: make(map[string]ProviderFamily)})
	if err != nil {
		t.Fatal(err)
	}
	for _, startupURL := range []string{"", "/relative", "ftp://casanon.example", "https://"} {
		if _, err := NewProtocolService(manager, startupURL); err == nil {
			t.Errorf("invalid startup URL %q was accepted", startupURL)
		}
	}
	service, err := NewProtocolService(manager, "https://casanon.example/")
	if err != nil {
		t.Fatal(err)
	}
	if service.startupURL != "https://casanon.example" {
		t.Fatalf("startup URL = %q, want trailing slash removed", service.startupURL)
	}
	if _, _, err := manager.BeginOIDC(context.Background(), "missing", "https://casanon.example/callback"); err == nil {
		t.Fatal("protocol operations were not connected to the provider manager")
	}
}

func TestIdentityClaimsHonorNestedMappingsAndDeduplicateGroups(t *testing.T) {
	claims := map[string]any{
		"sub":     " stable-id ",
		"profile": map[string]any{"handle": " analyst ", "display": "Analyst"},
		"mail":    "analyst@example.test",
		"roles":   []any{"operators", "operators", "", 7, "reviewers"},
	}
	identity := identityFromClaims("oidc", "work", claims, map[string]string{
		"external_id": "sub", "username": "profile.handle", "email": "mail", "name": "profile.display", "groups": "roles",
	}, "")
	if identity.Source != "oidc:work" || identity.ExternalID != "stable-id" || identity.Username != "analyst" || identity.Email != "analyst@example.test" || identity.Name != "Analyst" {
		t.Fatalf("mapped identity = %+v", identity)
	}
	if len(identity.Groups) != 2 || identity.Groups[0] != "operators" || identity.Groups[1] != "reviewers" {
		t.Fatalf("mapped groups = %#v", identity.Groups)
	}
	defaults := identityFromClaims("saml", "directory", map[string]any{"sub": "user-1", "groups": "staff"}, nil, "")
	if defaults.ExternalID != "user-1" || len(defaults.Groups) != 1 || defaults.Groups[0] != "staff" {
		t.Fatalf("default claim mapping = %+v", defaults)
	}
}

func TestOIDCDiscoveryIsCachedAndAuthorizationUsesStateNonceAndS256(t *testing.T) {
	var discoveryRequests int
	var issuer string
	identityServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		discoveryRequests++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			"end_session_endpoint":     issuer + "/logout",
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	defer identityServer.Close()
	issuer = identityServer.URL
	provider := ExternalProvider{Name: "work", Enabled: true, OIDC: OIDCSettings{Issuer: issuer, ClientID: "casanon", DiscoveryCacheTTL: time.Hour}}
	families := map[string]ProviderFamily{"oidc": {Enabled: true, Providers: []ExternalProvider{provider}}}
	service, _ := newProtocolTestService(t, families)
	service.httpClient = identityServer.Client()

	identityProvider, err := service.oidcProvider(context.Background(), provider)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.oidcProvider(context.Background(), provider); err != nil {
		t.Fatal(err)
	}
	if discoveryRequests != 1 || identityProvider == nil {
		t.Fatalf("discovery requests = %d; provider is nil: %t", discoveryRequests, identityProvider == nil)
	}

	redirect, state, err := service.BeginOIDC(context.Background(), "work", "https://casanon.example/server/auth/oidc/work/callback")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	transaction := service.oidcStates[state]
	challenge := sha256.Sum256([]byte(transaction.verifier))
	if query.Get("state") != state || query.Get("nonce") != transaction.nonce || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatalf("authorization request omitted or changed PKCE/state/nonce: %s", parsed.Redacted())
	}
	if transaction.provider != "work" || !time.Now().Before(transaction.expires) {
		t.Fatalf("stored OIDC transaction is invalid: %+v", transaction)
	}
}

func TestOIDCTransactionsAreProviderBoundSingleUseAndExpire(t *testing.T) {
	service, _ := newProtocolTestService(t, map[string]ProviderFamily{"oidc": {Enabled: true}})
	service.oidcStates["state"] = oidcTransaction{provider: "work", nonce: "nonce", verifier: "verifier", expires: time.Now().Add(time.Minute)}
	if _, err := service.CompleteOIDC(context.Background(), "other", "state", "code"); err == nil {
		t.Fatal("OIDC state was accepted for a different provider")
	}
	if _, exists := service.oidcStates["state"]; exists {
		t.Fatal("mismatched-provider OIDC state was reusable")
	}
	service.oidcStates["expired"] = oidcTransaction{provider: "work", expires: time.Now().Add(-time.Second)}
	if _, err := service.CompleteOIDC(context.Background(), "work", "expired", "code"); err == nil {
		t.Fatal("expired OIDC transaction was accepted")
	}
	if _, err := service.CompleteOIDC(context.Background(), "work", "unknown", "code"); err == nil {
		t.Fatal("unknown OIDC state was accepted")
	}
}

func TestOIDCLogoutURLUsesAdvertisedEndpointAndConfiguredReturnURL(t *testing.T) {
	var issuer string
	identityServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"end_session_endpoint":%q,"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, issuer, issuer+"/authorize", issuer+"/token", issuer+"/keys", issuer+"/logout")
	}))
	defer identityServer.Close()
	issuer = identityServer.URL
	provider := ExternalProvider{Name: "work", DisplayName: "Work", Enabled: true, OIDC: OIDCSettings{Issuer: issuer, ClientID: "client", RPInitiatedLogout: true}}
	service, _ := newProtocolTestService(t, map[string]ProviderFamily{"oidc": {Enabled: true, Providers: []ExternalProvider{provider}}})
	service.httpClient = identityServer.Client()
	logoutURL, err := service.OIDCLogoutURL(context.Background(), "work", "https://casanon.example/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(logoutURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Path != "/logout" || parsed.Query().Get("client_id") != "client" || parsed.Query().Get("post_logout_redirect_uri") != "https://casanon.example/server/auth/login" {
		t.Fatalf("OIDC logout URL = %s", parsed.Redacted())
	}
	provider.OIDC.RPInitiatedLogout = false
	if err := service.providers.SaveProvider(context.Background(), "oidc", provider); err != nil {
		t.Fatal(err)
	}
	if value, err := service.OIDCLogoutURL(context.Background(), "work", "https://casanon.example/"); err != nil || value != "" {
		t.Fatalf("disabled RP logout = %q, %v; want empty URL", value, err)
	}
}

func TestSAMLMetadataParsingAndSSRFRejection(t *testing.T) {
	service, _ := newProtocolTestService(t, nil)
	valid := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/></IDPSSODescriptor></EntityDescriptor>`
	entity, err := service.loadSAMLMetadata(context.Background(), ExternalProvider{SAML: SAMLSettings{IDPMetadataXML: valid}})
	if err != nil || entity.EntityID != "https://idp.example" || entity.IDPSSODescriptor == nil {
		t.Fatalf("valid IdP metadata = %#v, %v", entity, err)
	}
	for _, malformed := range []string{"<EntityDescriptor", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="sp"/>`} {
		if _, err := service.loadSAMLMetadata(context.Background(), ExternalProvider{SAML: SAMLSettings{IDPMetadataXML: malformed}}); err == nil {
			t.Errorf("invalid or non-IdP metadata %q was accepted", malformed)
		}
	}
	if _, err := service.loadSAMLMetadata(context.Background(), ExternalProvider{SAML: SAMLSettings{IDPMetadataURL: "https://localhost/metadata"}}); err == nil || !strings.Contains(err.Error(), "public address") {
		t.Fatalf("loopback metadata URL error = %v, want public-address rejection", err)
	}
}

func TestSAMLTransactionsAndAssertionReplayAreSingleUse(t *testing.T) {
	service, _ := newProtocolTestService(t, map[string]ProviderFamily{"saml": {Enabled: true}})
	if _, err := service.CompleteSAML(context.Background(), "work", "missing", nil); err == nil {
		t.Fatal("unknown SAML relay state was accepted")
	}
	service.samlStates["wrong-provider"] = samlTransaction{provider: "work", request: "request", expires: time.Now().Add(time.Minute)}
	if _, err := service.CompleteSAML(context.Background(), "other", "wrong-provider", nil); err == nil {
		t.Fatal("SAML state was accepted for a different provider")
	}
	service.samlStates["expired"] = samlTransaction{provider: "work", request: "request", expires: time.Now().Add(-time.Second)}
	if _, err := service.CompleteSAML(context.Background(), "work", "expired", nil); err == nil {
		t.Fatal("expired SAML state was accepted")
	}
	if service.replayed("saml:work:assertion-1", time.Now().Add(time.Minute)) {
		t.Fatal("first SAML assertion was treated as a replay")
	}
	if !service.replayed("saml:work:assertion-1", time.Now().Add(time.Minute)) {
		t.Fatal("replayed SAML assertion was accepted")
	}
	service.mu.Lock()
	service.replays["saml:work:assertion-1"] = time.Now().Add(-time.Second)
	service.cleanupLocked(time.Now())
	service.mu.Unlock()
	if service.replayed("saml:work:assertion-1", time.Now().Add(time.Minute)) {
		t.Fatal("expired assertion replay entry was not cleaned up")
	}
}

func TestSAMLKeyGenerationAndCertificateUploadValidation(t *testing.T) {
	privateKey, certificate, err := generateSAMLCertificate("work", 1)
	if err != nil {
		t.Fatal(err)
	}
	keyPair, err := parseSAMLKeypair(certificate, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if keyPair.Leaf.Subject.CommonName != "Casanon SAML SP work" || !keyPair.Leaf.NotAfter.After(time.Now()) {
		t.Fatalf("generated SAML certificate = %+v", keyPair.Leaf)
	}
	if _, err := parseSAMLKeypair(certificate, "not a private key"); err == nil {
		t.Fatal("mismatched certificate and key were accepted")
	}
	entity := findSAMLMetadataEntity(samlMetadataEntities{Nested: []samlMetadataEntities{{Entities: []types.EntityDescriptor{{EntityID: "sp"}, {EntityID: "idp", IDPSSODescriptor: &types.IDPSSODescriptor{}}}}}})
	if entity == nil || entity.EntityID != "idp" {
		t.Fatalf("nested IdP entity = %#v", entity)
	}
	if findSAMLMetadataEntity(samlMetadataEntities{}) != nil {
		t.Fatal("metadata without an IdP descriptor produced an entity")
	}
}

func TestLDAPCredentialInputsAndConnectionTLSPolicy(t *testing.T) {
	provider := ExternalProvider{Name: "directory", Enabled: true, LDAP: LDAPSettings{Server: "ldap://127.0.0.1:1", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "none"}}
	service, _ := newProtocolTestService(t, map[string]ProviderFamily{"ldap": {Enabled: true, Providers: []ExternalProvider{provider}}})
	for _, input := range []struct{ username, password string }{{"", "secret"}, {"user", ""}, {"  ", "secret"}} {
		if _, err := service.AuthenticateLDAP(context.Background(), "directory", input.username, input.password); err == nil || err.Error() != "invalid LDAP credentials" {
			t.Errorf("empty LDAP credentials (%q) returned %v", input.username, err)
		}
	}
	if _, err := service.ldapConnectionToServer(provider.LDAP, "not-a-url"); err == nil {
		t.Fatal("malformed LDAP URL was accepted")
	}
	if _, err := service.ldapConnectionToServer(LDAPSettings{TLSMode: "ldaps"}, "ldap://localhost:389"); err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("LDAPS scheme mismatch error = %v", err)
	}
	if _, err := service.ldapConnectionToServer(provider.LDAP, provider.LDAP.Server); err == nil {
		t.Fatal("unreachable localhost LDAP server unexpectedly connected")
	}
	if !isLocalLDAPHost("localhost") || isLocalLDAPHost("") {
		t.Fatal("localhost classification did not enforce the local-only plaintext rule")
	}
}

func TestProtocolValueHelpersHandleBoundaries(t *testing.T) {
	for _, test := range []struct {
		value any
		want  float64
		ok    bool
	}{
		{value: float64(12.5), want: 12.5, ok: true},
		{value: json.Number("7"), want: 7, ok: true},
		{value: json.Number("bad")},
		{value: "7"},
	} {
		got, ok := numericClaim(test.value)
		if got != test.want || ok != test.ok {
			t.Errorf("numericClaim(%v) = %v, %t; want %v, %t", test.value, got, ok, test.want, test.ok)
		}
	}
	for _, size := range []int{0, 1, 32} {
		token, err := randomToken(size)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(decoded) != size {
			t.Errorf("randomToken(%d) decoded length = %d, err=%v", size, len(decoded), err)
		}
	}
	if got := uniqueStrings([]string{"a", "", "a", "b"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("uniqueStrings = %#v", got)
	}
	if got := canonicalADGUID([]byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("canonicalADGUID = %q", got)
	}
	if got := canonicalADGUID([]byte{1}); got != "" {
		t.Fatalf("short GUID = %q, want empty", got)
	}
	for _, test := range []struct {
		input, fallback, want string
	}{{" value ", "fallback", " value "}, {"  ", "fallback", "fallback"}} {
		if got := defaultString(test.input, test.fallback); got != test.want {
			t.Errorf("defaultString(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestProviderHTTPRedirectRejectsInsecureScheme(t *testing.T) {
	client := safeProviderHTTPClient()
	client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://localhost/private"}},
			Body:       http.NoBody,
			Request:    request,
		}, nil
	})
	request, err := http.NewRequest(http.MethodGet, "https://idp.example/metadata", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(request); err == nil || !strings.Contains(err.Error(), "provider redirect is not allowed") {
		t.Fatalf("insecure provider redirect error = %v", err)
	}
	if client.Timeout != externalAuthTimeout || client.CheckRedirect == nil {
		t.Fatal("provider HTTP client omitted its timeout or redirect policy")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
