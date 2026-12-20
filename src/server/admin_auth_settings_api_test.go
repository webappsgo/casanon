package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminAuthSettingsAPIIsPartialAndCredentialSafe(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "auth-settings-admin", "auth-settings@example.test", "unused-password-hash")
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
		"oidc": {Enabled: true, Providers: []auth.ExternalProvider{{Name: "work", DisplayName: "Work", Enabled: true, OIDC: auth.OIDCSettings{ClientSecret: "must-not-leak"}}}},
		"ldap": {Providers: []auth.ExternalProvider{}},
		"saml": {Providers: []auth.ExternalProvider{}},
	}}
	manager, err := auth.NewProviderManager(ctx, repository)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, ExternalAuth: manager, SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	path := "/api/v1/server/administration/security/auth"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"work"`) || strings.Contains(response.Body.String(), "must-not-leak") {
		t.Fatalf("auth settings GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"security":{"password":{"min_length":14},"mfa":{"methods":["totp","passkey"]}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["security.password.min_length"] != 14 {
		t.Fatalf("auth settings PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	request = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"security":{"mfa":{"methods":[]}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty MFA methods response = %d %s", response.Code, response.Body.String())
	}
}

func TestOIDCRefreshTokensAreEncryptedAtRest(t *testing.T) {
	server := New(Options{SecurityEncryptionKey: []byte("01234567890123456789012345678901")})
	encoded, err := server.encryptOIDCRefreshToken("refresh-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encoded, "refresh-secret") {
		t.Fatal("encoded OIDC refresh token contains plaintext")
	}
	decoded, err := server.decryptOIDCRefreshToken(encoded)
	if err != nil || decoded != "refresh-secret" {
		t.Fatalf("refresh token round trip = %q, %v", decoded, err)
	}
}

func TestOIDCRefreshSessionHandlesMissingStoreAndProvider(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if (&Server{}).refreshAdminOIDCSession(request, storage.Admin{}, "session") {
		t.Fatal("refresh succeeded without an authentication store")
	}
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "oidc-refresh-admin", "oidc-refresh@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, SecurityEncryptionKey: []byte("01234567890123456789012345678901")})
	encrypted, err := server.encryptOIDCRefreshToken("refresh-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSessionWithOIDCIdentity(ctx, admin, "oidc-refresh-session", "127.0.0.1", "test", "oidc", "oidc:removed", "session-id", "subject", encrypted); err != nil {
		t.Fatal(err)
	}
	manager, err := auth.NewProviderManager(ctx, &authProviderTestRepository{families: map[string]auth.ProviderFamily{}})
	if err != nil {
		t.Fatal(err)
	}
	server.externalAuth = manager
	if !server.refreshAdminOIDCSession(request, admin, "oidc-refresh-session") {
		t.Fatal("session for a removed provider should follow provider-deletion revocation policy")
	}
	if _, err := store.AdminForSession(ctx, "oidc-refresh-session"); err != nil {
		t.Fatalf("missing provider unexpectedly revoked the session: %v", err)
	}
}
