package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminSSLRenewAPIRenewsOnlyManagedCertificatesAndReportsFailure(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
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
	expiresAt := time.Date(2027, 12, 22, 12, 0, 0, 0, time.UTC)
	renewCalls := 0
	handler := New(Options{Store: store, AdminPath: "administration", CertificateSource: "app", RenewCertificate: func(context.Context) (time.Time, error) {
		renewCalls++
		return expiresAt, nil
	}})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || renewCalls != 1 || !strings.Contains(response.Body.String(), `"renewed":true`) || !strings.Contains(response.Body.String(), expiresAt.Format(time.RFC3339)) {
		t.Fatalf("managed renewal = %d, calls %d, body %s", response.Code, renewCalls, response.Body.String())
	}

	handler = New(Options{Store: store, AdminPath: "administration", CertificateSource: "system", RenewCertificate: func(context.Context) (time.Time, error) {
		t.Fatal("system certificate invoked app renewal")
		return time.Time{}, nil
	}})
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "system") {
		t.Fatalf("system certificate renewal = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET certificate renewal = %d %s", response.Code, response.Body.String())
	}

	handler = New(Options{Store: store, AdminPath: "administration", CertificateSource: "app", RenewCertificate: func(context.Context) (time.Time, error) {
		return time.Time{}, errors.New("private provider credential")
	}})
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "private provider credential") || !strings.Contains(response.Body.String(), "ACME_RENEWAL_FAILED") {
		t.Fatalf("failed renewal = %d %s", response.Code, response.Body.String())
	}
	notifications, err := store.AdminNotifications(ctx, admin.ID, false, 30)
	foundFailure, foundSuccess := false, false
	for _, notification := range notifications {
		foundFailure = foundFailure || notification.Title == "Certificate renewal failed"
		foundSuccess = foundSuccess || notification.Title == "Certificate renewed"
	}
	if err != nil || len(notifications) != 2 || !foundFailure || !foundSuccess {
		t.Fatalf("renewal failure notifications = %+v, err = %v", notifications, err)
	}

	handler = New(Options{Store: store, AdminPath: "administration", CertificateSource: "app", RenewCertificate: func(context.Context) (time.Time, error) {
		return time.Time{}, nil
	}})
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "RENEWAL_FAILED") {
		t.Fatalf("renewal without expiry = %d %s", response.Code, response.Body.String())
	}
}

func TestValidateSSLSettings(t *testing.T) {
	for _, test := range []struct {
		name   string
		values map[string]any
		valid  bool
	}{
		{name: "valid domains", values: map[string]any{"ssl.letsencrypt.domains": []string{"example.test", "www.example.test"}}, valid: true},
		{name: "valid wildcard domain", values: map[string]any{"ssl.letsencrypt.domains": []string{"*.example.test"}}, valid: true},
		{name: "empty domains uses detected names", values: map[string]any{"ssl.letsencrypt.domains": []string{}}, valid: true},
		{name: "duplicate domain", values: map[string]any{"ssl.letsencrypt.domains": []string{"example.test", "EXAMPLE.TEST"}}},
		{name: "invalid hostname", values: map[string]any{"ssl.letsencrypt.domains": []string{"https://example.test"}}},
		{name: "unknown provider fields are not writable", values: map[string]any{"ssl.letsencrypt.dns_credentials": map[string]string{"CF_DNS_API_TOKEN": "secret"}}},
		{name: "invalid challenge", values: map[string]any{"ssl.letsencrypt.challenge": "unsupported"}},
		{name: "invalid email", values: map[string]any{"ssl.letsencrypt.email": "bad address"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateSSLSettings(test.values); (err == nil) != test.valid {
				t.Fatalf("validateSSLSettings() error = %v, valid = %t", err, test.valid)
			}
		})
	}
}

func TestAdminSSLAPIPersistsNestedSettingsAndRejectsSecrets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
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
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("ssl:\n  enabled: false\n  letsencrypt:\n    enabled: false\n    challenge: http-01\n    domains: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	handler := New(Options{
		Store: store, ConfigDir: configDir, AdminPath: "administration",
		CertificateSource: "app", CertificateExpiresAt: expiresAt,
		ServerSettings:     map[string]any{"ssl.enabled": false, "ssl.letsencrypt.enabled": false, "ssl.letsencrypt.challenge": "http-01", "ssl.letsencrypt.domains": []string{}},
		SaveServerSettings: func(values map[string]any) error { return config.WriteServerSettings(configDir, nil, values) },
	})
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(`{"settings":{"ssl":{"enabled":true,"letsencrypt":{"enabled":true,"email":"admin@example.test","challenge":"tls-alpn-01","domains":["example.test"]}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("SSL PATCH = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/ssl", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"certificate_source":"app"`) || !strings.Contains(response.Body.String(), `"expires_at":"2027-01-15T12:00:00Z"`) {
		t.Fatalf("SSL status API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(`{"settings":{"ssl":{"letsencrypt":{"dns_credentials":{"CF_DNS_API_TOKEN":"secret"}}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "secret") {
		t.Fatalf("secret PATCH = %d %s", response.Code, response.Body.String())
	}
}
