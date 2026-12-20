package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func TestExternalAuthTextAndMappingHelpers(t *testing.T) {
	lines := splitAuthLines(" admin\r\n\noperator ")
	if strings.Join(lines, ",") != "admin,operator" {
		t.Fatalf("splitAuthLines = %#v", lines)
	}
	attributes := parseStringMap("mail: email\ninvalid\n uid : name:extra\nempty: ")
	if attributes["mail"] != "email" || attributes["uid"] != "name:extra" || len(attributes) != 2 {
		t.Fatalf("parseStringMap = %#v", attributes)
	}
	if flattened := flattenStringMap(attributes); !strings.Contains(flattened, "mail: email") || !strings.Contains(flattened, "uid: name:extra") {
		t.Fatalf("flattenStringMap = %q", flattened)
	}
	roles := parseRoleMapping("admin: operators\nuser: everyone\nunknown: ignored\nmoderator: reviewers\nadmin: owners")
	if got := strings.Join(roles["admin"], ","); got != "operators,owners" {
		t.Fatalf("admin role groups = %q", got)
	}
	flattenedRoles := flattenRoleMapping(roles)
	if !strings.Contains(flattenedRoles, "admin: operators") || !strings.Contains(flattenedRoles, "moderator: reviewers") || !strings.Contains(flattenedRoles, "user: everyone") {
		t.Fatalf("flattenRoleMapping = %q", flattenedRoles)
	}
	if got := parseRoleMapping("admin:"); len(got) != 0 {
		t.Fatalf("empty role mapping = %#v", got)
	}
}

type authProviderTestRepository struct {
	families map[string]auth.ProviderFamily
}

func (repository *authProviderTestRepository) LoadExternalProviders(context.Context) (map[string]auth.ProviderFamily, error) {
	return repository.families, nil
}

func (repository *authProviderTestRepository) SaveExternalProviders(_ context.Context, families map[string]auth.ProviderFamily) error {
	repository.families = families
	return nil
}

func TestAdminExternalAuthProviderAPIWorkflow(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "provider-admin", "provider@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	repository := &authProviderTestRepository{families: map[string]auth.ProviderFamily{
		"oidc": {Enabled: true, Providers: []auth.ExternalProvider{}},
		"ldap": {Providers: []auth.ExternalProvider{}},
		"saml": {Providers: []auth.ExternalProvider{}},
	}}
	manager, err := auth.NewProviderManager(ctx, repository)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetProtocolOperations(func(context.Context, string, auth.ExternalProvider) error { return nil }, nil, nil, nil, nil)
	handler := New(Options{Store: store, ExternalAuth: manager})
	path := "/api/v1/server/administration/security/auth/oidc/providers"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"enabled":true`) {
		t.Fatalf("provider family GET = %d %s", response.Code, response.Body.String())
	}

	input := map[string]any{"provider": auth.ExternalProvider{
		Name: "corporate", DisplayName: "Corporate", Enabled: true,
		OIDC: auth.OIDCSettings{Issuer: "https://id.example.test", ClientID: "casanon", PKCE: true},
	}, "client_secret": "first-secret"}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || strings.Contains(response.Body.String(), "first-secret") {
		t.Fatalf("provider create = %d %s", response.Code, response.Body.String())
	}

	providerPath := path + "/corporate"
	request = httptest.NewRequest(http.MethodPatch, providerPath, strings.NewReader(`{"provider":{"name":"corporate","display_name":"Corporate Login","oidc":{"issuer":"https://id.example.test","client_id":"casanon","pkce":true}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("provider update = %d %s", response.Code, response.Body.String())
	}
	provider, found := manager.Provider("oidc", "corporate")
	if !found || provider.DisplayName != "Corporate Login" || provider.OIDC.ClientSecret != "first-secret" {
		t.Fatalf("updated provider did not preserve its secret: %+v", provider)
	}

	request = httptest.NewRequest(http.MethodPost, providerPath+"/test", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":true`) {
		t.Fatalf("provider test = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodDelete, providerPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "first-secret") {
		t.Fatalf("provider delete = %d %s", response.Code, response.Body.String())
	}
	if _, found := manager.Provider("oidc", "corporate"); found {
		t.Fatal("provider remained after deletion")
	}
}

func TestExternalAuthNoJavaScriptPagesAndFamilyAction(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "provider-pages", "pages@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "provider-pages-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	manager, err := auth.NewProviderManager(ctx, &authProviderTestRepository{families: map[string]auth.ProviderFamily{
		"oidc": {Enabled: true, Providers: []auth.ExternalProvider{{Name: "work", DisplayName: "Work", Enabled: true, OIDC: auth.OIDCSettings{Issuer: "https://id.example.test", ClientID: "casanon", PKCE: true}}}},
		"ldap": {Providers: []auth.ExternalProvider{{Name: "directory", DisplayName: "Directory", LDAP: auth.LDAPSettings{Server: "ldaps://ldap.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "ldaps"}}}},
		"saml": {Providers: []auth.ExternalProvider{{Name: "staff", DisplayName: "Staff", SAML: auth.SAMLSettings{IDPMetadataXML: "<metadata/>", AutoGenerateCert: true}}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	manager.SetProtocolOperations(func(context.Context, string, auth.ExternalProvider) error { return nil }, nil, nil, nil, nil)
	handler := New(Options{Store: store, ExternalAuth: manager})
	csrf := signedTestCSRF(handler, "page-csrf")
	for _, path := range []string{"", "/oidc", "/oidc/new", "/oidc/work", "/ldap/new", "/ldap/directory", "/saml/new", "/saml/staff"} {
		t.Run("GET "+path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/administration/security/auth"+path, nil)
			request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "provider-pages-session"})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="admin-page admin-shell`) {
				t.Fatalf("provider page = %d %s", response.Code, response.Body.String())
			}
			if strings.Contains(path, "/new") && !strings.Contains(response.Body.String(), `name="csrf_token"`) {
				t.Fatal("new provider page omitted its CSRF-protected form")
			}
		})
	}
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/security/auth/oidc", strings.NewReader("csrf_token="+csrf+"&action=family_disable"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "provider-pages-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || manager.FamilyEnabled("oidc") {
		t.Fatalf("disable OIDC family = %d enabled=%v", response.Code, manager.FamilyEnabled("oidc"))
	}
	postForm := func(path, form string) *httptest.ResponseRecorder {
		t.Helper()
		form = strings.ReplaceAll(form, "page-csrf", csrf)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "provider-pages-session"})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	created := postForm("/server/administration/security/auth/oidc/new", "csrf_token=page-csrf&action=save&name=corporate&display_name=Corporate&issuer=https%3A%2F%2Fid.example.test&client_id=casanon&pkce=true&admin_groups=operators")
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create provider = %d %s", created.Code, created.Body.String())
	}
	if _, ok := manager.Provider("oidc", "corporate"); !ok {
		t.Fatal("provider form did not save the provider")
	}
	groupTest := postForm("/server/administration/security/auth/oidc/corporate", "csrf_token=page-csrf&action=test_groups&test_groups=operators")
	if groupTest.Code != http.StatusOK || !strings.Contains(groupTest.Body.String(), "group_test_granted") {
		t.Fatalf("group mapping test = %d %s", groupTest.Code, groupTest.Body.String())
	}
	disabled := postForm("/server/administration/security/auth/oidc/corporate", "csrf_token=page-csrf&action=disable")
	if disabled.Code != http.StatusSeeOther {
		t.Fatalf("disable provider = %d %s", disabled.Code, disabled.Body.String())
	}
	deleted := postForm("/server/administration/security/auth/oidc/corporate", "csrf_token=page-csrf&action=delete&confirm_name=corporate")
	if deleted.Code != http.StatusSeeOther {
		t.Fatalf("delete provider = %d %s", deleted.Code, deleted.Body.String())
	}
	if _, ok := manager.Provider("oidc", "corporate"); ok {
		t.Fatal("provider remained after the delete action")
	}
}

func TestExternalAuthProviderFormParsesEachFamily(t *testing.T) {
	tests := []struct {
		family string
		form   url.Values
		check  func(auth.ExternalProvider) bool
	}{
		{
			family: "oidc",
			form: url.Values{
				"name": {" corp "}, "display_name": {" Corporate "}, "issuer": {"https://id.example.test"},
				"client_id": {"casanon"}, "client_secret": {"secret"}, "scopes": {"openid email"},
				"groups_claim": {"groups"}, "clock_skew": {"30s"}, "discovery_cache_ttl": {"5m"},
				"pkce": {"true"}, "backchannel_logout": {"true"}, "allow_custom_username": {"true"},
			},
			check: func(provider auth.ExternalProvider) bool {
				return provider.Name == "corp" && provider.DisplayName == "Corporate" && provider.OIDC.ClientSecret == "secret" &&
					provider.OIDC.PKCE && provider.OIDC.BackchannelLogout && provider.OIDC.ClockSkew == 30*time.Second &&
					provider.OIDC.DiscoveryCacheTTL == 5*time.Minute && len(provider.OIDC.Scopes) == 2 && provider.UsernamePolicy.AllowCustom
			},
		},
		{
			family: "ldap",
			form: url.Values{
				"name": {"directory"}, "display_name": {"Directory"}, "server": {"ldaps://ldap.example.test"},
				"base_dn": {"dc=example,dc=test"}, "user_filter": {"(uid={username})"}, "tls_mode": {"ldaps"},
				"tls_verify": {"true"}, "attributes": {"mail: email\nuid: username"}, "failover_servers": {"ldaps://backup.example.test"},
				"connect_timeout": {"2s"}, "request_timeout": {"4s"}, "page_size": {"100"},
				"follow_referrals": {"true"}, "nested_groups": {"true"},
			},
			check: func(provider auth.ExternalProvider) bool {
				return provider.LDAP.Server == "ldaps://ldap.example.test" && provider.LDAP.TLSVerify && provider.LDAP.FollowReferrals &&
					provider.LDAP.NestedGroups && provider.LDAP.PageSize == 100 && provider.LDAP.Attributes["uid"] == "username" && len(provider.LDAP.FailoverServers) == 1
			},
		},
		{
			family: "saml",
			form: url.Values{
				"name": {"sso"}, "display_name": {"SAML SSO"}, "metadata_url": {"https://id.example.test/metadata"},
				"sp_entity_id": {"https://app.example.test/saml"}, "acs_url": {"https://app.example.test/acs"},
				"attributes": {"mail: email"}, "sign_requests": {"true"}, "auto_generate_cert": {"true"},
				"slo_enabled": {"true"}, "allow_idp_initiated": {"true"}, "idp_slo_url": {"https://id.example.test/logout"}, "clock_skew": {"1m"},
			},
			check: func(provider auth.ExternalProvider) bool {
				return provider.SAML.IDPMetadataURL != "" && provider.SAML.SignRequests && provider.SAML.AutoGenerateCert &&
					provider.SAML.SLOEnabled && provider.SAML.AllowIDPInitiated && provider.SAML.AttributeMapping["mail"] == "email"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.family, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(test.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			provider, err := externalAuthProviderFromForm(r, test.family, true, "")
			if err != nil || !test.check(provider) {
				t.Fatalf("parsed provider = %+v, error = %v", provider, err)
			}
		})
	}
	invalidDuration := httptest.NewRequest("POST", "/", strings.NewReader("name=x&display_name=X&issuer=https%3A%2F%2Fid.example.test&client_id=x&clock_skew=-1s"))
	invalidDuration.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	provider, err := externalAuthProviderFromForm(invalidDuration, "oidc", true, "")
	if err != nil || provider.OIDC.ClockSkew != -1 {
		t.Fatalf("negative duration should be retained for validation: provider=%+v err=%v", provider.OIDC, err)
	}
}

func TestExternalAuthSecretMergingAndRenderingHelpers(t *testing.T) {
	if got := mergeExternalAuthSecrets(auth.ExternalProvider{}, auth.ExternalProvider{OIDC: auth.OIDCSettings{ClientSecret: "keep"}}, "oidc"); got.OIDC.ClientSecret != "keep" {
		t.Fatalf("OIDC secret was not preserved: %+v", got.OIDC)
	}
	if got := mergeExternalAuthSecrets(auth.ExternalProvider{}, auth.ExternalProvider{LDAP: auth.LDAPSettings{BindPassword: "keep"}}, "ldap"); got.LDAP.BindPassword != "keep" {
		t.Fatalf("LDAP password was not preserved: %+v", got.LDAP)
	}
	if got := mergeExternalAuthSecrets(auth.ExternalProvider{}, auth.ExternalProvider{SAML: auth.SAMLSettings{SPPrivateKeyPEM: "private", SPCertificatePEM: "certificate"}}, "saml"); got.SAML.SPPrivateKeyPEM != "private" || got.SAML.SPCertificatePEM != "certificate" {
		t.Fatalf("SAML keypair was not preserved: %+v", got.SAML)
	}
	if !validExternalAuthFamily("oidc") || !validExternalAuthFamily("ldap") || !validExternalAuthFamily("saml") || validExternalAuthFamily("oauth") {
		t.Fatal("external authentication family validation is incorrect")
	}
	if nameOrNew("") != "new" || nameOrNew("provider") != "provider" || authRequired(true) != " required" || authRequired(false) != "" || authChecked(true) != " checked" || authChecked(false) != "" {
		t.Fatal("external authentication form helpers returned incorrect values")
	}
	var body strings.Builder
	writeAuthTextField(&body, "issuer", "issuer", "Issuer", "https://id.example.test/?x=\"", "url", true, false)
	writeAuthTextField(&body, "secret", "secret", "Secret", "", "password", false, true)
	writeAuthTextField(&body, "mode", "mode", "Mode", "ldaps", "tls_mode", true, false)
	writeAuthTextField(&body, "metadata", "metadata", "Metadata", "<xml>", "textarea", false, false)
	writeAuthCheck(&body, "enabled", "enabled", "Enabled", true)
	for _, expected := range []string{`type="url"`, `required`, `readonly`, `<option value="ldaps" selected>`, `&lt;xml&gt;`, ` checked`, `&#34;`} {
		if !strings.Contains(body.String(), expected) {
			t.Errorf("rendered fields are missing %q", expected)
		}
	}
	writeExternalAuthStatus(&body, "<unsafe>", true, func(key string) string { return key })
	if !strings.Contains(body.String(), "&lt;unsafe&gt;") {
		t.Fatal("external auth status was not escaped")
	}
	if got := parseExternalDuration("invalid"); got != -1 {
		t.Fatalf("invalid duration = %s", got)
	}
	if got := parseExternalDuration(" "); got != 0 {
		t.Fatalf("empty duration = %s", got)
	}
	if got := parseExternalInt("-1"); got != 0 {
		t.Fatalf("negative integer = %d", got)
	}
	if got := parseExternalInt("invalid"); got != 0 {
		t.Fatalf("invalid integer = %d", got)
	}
}

func TestExternalAuthCSRFAndMethodHelpers(t *testing.T) {
	server := &Server{csrfSecret: []byte("01234567890123456789012345678901")}
	token := signedTestCSRF(server, "token")
	r := httptest.NewRequest("POST", "/", strings.NewReader("csrf_token="+token))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	if !server.validExternalAuthAdminCSRF(r) {
		t.Fatal("matching CSRF cookie and form value were rejected")
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader("csrf_token=other"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	if server.validExternalAuthAdminCSRF(r) {
		t.Fatal("mismatched CSRF token was accepted")
	}
	if got := authStatusProblem(httptest.NewRequest("GET", "/?status=tested", nil)); got == "" {
		t.Fatal("tested status was not translated")
	}
	if got := authStatusProblem(httptest.NewRequest("GET", "/?status=unknown", nil)); got == "" {
		t.Fatal("unknown status did not map to the generic save error")
	}
	response := httptest.NewRecorder()
	authMethodNotAllowed(response, httptest.NewRequest("PUT", "/", nil), "GET", "POST")
	if response.Code != 405 || response.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("method response = %d, Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}
