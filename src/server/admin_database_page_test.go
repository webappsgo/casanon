package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminDatabasePageActionsRespectCSRFAndKeepSecretsPrivate(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "database-admin", "database@example.test")
	if err := store.CreateSession(ctx, admin, "database-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	testCalls := 0
	handler := New(Options{
		Store: store, AdminPath: "administration", Version: "test",
		ReadDatabaseSettings: func() (map[string]any, error) {
			return map[string]any{
				"db.driver": "sqlite", "db.url": "", "db.host": "", "db.port": int64(0),
				"db.name": "", "db.username": "", "db.password": "configured-secret",
				"db.token": "", "db.password_configured": true, "db.token_configured": false,
				"db.url_secret": false,
			}, nil
		},
		SaveDatabaseSettings: func(values map[string]any) error {
			saved = values
			return nil
		},
		TestDatabaseConnection: func(context.Context, map[string]any) error {
			testCalls++
			return nil
		},
	})
	csrf := signedTestCSRF(handler, "database-csrf")
	request := httptest.NewRequest(http.MethodGet, "/server/administration/database?driver=postgres", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "database-admin-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "name=\"password\"") || strings.Contains(response.Body.String(), "configured-secret") {
		t.Fatalf("database page = %d %s", response.Code, response.Body.String())
	}

	form := url.Values{
		"csrf_token": {csrf}, "driver": {"sqlite"}, "url": {""}, "host": {""},
		"port": {"0"}, "name": {""}, "username": {""}, "ssl_mode": {""},
		"ssl_ca": {""}, "ssl_cert": {""}, "ssl_key": {""},
		"password": {""}, "token": {""},
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/database/test", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "database-admin-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || testCalls != 1 || !strings.Contains(response.Body.String(), "Connection test succeeded") || saved != nil {
		t.Fatalf("database connection-test page = %d, calls=%d, saved=%#v: %s", response.Code, testCalls, saved, response.Body.String())
	}

	request = sameOriginTestRequest(http.MethodPost, "/server/administration/database", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "database-admin-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/database?saved=1") || saved["db.driver"] != "sqlite" {
		t.Fatalf("database settings page-save = %d %q, values=%#v: %s", response.Code, response.Header().Get("Location"), saved, response.Body.String())
	}
	if value, exists := saved["db.password"]; exists {
		t.Fatalf("empty password must be unchanged and omitted from save values: %#v", value)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/database", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "database-admin-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("database form without CSRF = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestAdminDatabaseSettingsAPIHidesSecretsAndReturnsGenericTestFailure(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "database-api-admin", "database-api@example.test")
	token, err := store.CreateNamedAdminToken(ctx, admin.ID, "database-test", "global", nil)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{
		Store: store, AdminPath: "administration",
		ReadDatabaseSettings: func() (map[string]any, error) {
			return map[string]any{"db.driver": "sqlite", "db.url": "", "db.host": "", "db.port": int64(0), "db.name": "", "db.username": "", "db.password": "", "db.token": "", "db.sslmode": ""}, nil
		},
		SaveDatabaseSettings: func(values map[string]any) error {
			saved = values
			return nil
		},
		TestDatabaseConnection: func(context.Context, map[string]any) error {
			return errors.New("authentication failed for password=must-not-leak")
		},
	})
	body := `{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","password":"must-not-leak","token":null,"ssl_mode":"","ssl_ca":"","ssl_cert":"","ssl_key":""}`
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/settings/database", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required":true`) || strings.Contains(response.Body.String(), "must-not-leak") {
		t.Fatalf("database settings API-save = %d %s", response.Code, response.Body.String())
	}
	if saved["db.password"] != "must-not-leak" || saved["db.token"] != nil {
		t.Fatalf("database secrets were not forwarded with value/null semantics: %#v", saved)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/settings/database/test", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || strings.Contains(response.Body.String(), "must-not-leak") {
		t.Fatalf("database connection-test API = %d %s", response.Code, response.Body.String())
	}
}

func TestDecodeDatabaseSettingsRequestSecretSemantics(t *testing.T) {
	for _, test := range []struct {
		name       string
		body       string
		wantSecret bool
		wantNil    bool
	}{
		{name: "omitted leaves unchanged", body: `{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","ssl_mode":"","ssl_ca":"","ssl_cert":"","ssl_key":""}`},
		{name: "empty leaves unchanged", body: `{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","password":"","token":"","ssl_mode":"","ssl_ca":"","ssl_cert":"","ssl_key":""}`},
		{name: "null clears", body: `{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","password":null,"token":null,"ssl_mode":"","ssl_ca":"","ssl_cert":"","ssl_key":""}`, wantSecret: true, wantNil: true},
		{name: "value replaces", body: `{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","password":"replacement","token":"replacement-token","ssl_mode":"","ssl_ca":"","ssl_cert":"","ssl_key":""}`, wantSecret: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("PUT", "/", strings.NewReader(test.body))
			got, err := decodeDatabaseSettingsRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			_, passwordExists := got.values["db.password"]
			_, tokenExists := got.values["db.token"]
			if passwordExists != test.wantSecret || tokenExists != test.wantSecret {
				t.Fatalf("secret presence = (%t, %t), want %t", passwordExists, tokenExists, test.wantSecret)
			}
			if test.wantNil && (got.values["db.password"] != nil || got.values["db.token"] != nil) {
				t.Fatal("null secrets must remain explicit nil values")
			}
			if got.passwordSet != test.wantSecret || got.tokenSet != test.wantSecret {
				t.Fatalf("secret set flags = (%t, %t), want %t", got.passwordSet, got.tokenSet, test.wantSecret)
			}
		})
	}
}

func TestValidateDatabaseSettings(t *testing.T) {
	base := map[string]any{"db.driver": "postgres", "db.url": "", "db.host": "db.example", "db.port": int64(5432), "db.name": "app", "db.username": "app", "db.sslmode": "verify-full"}
	if err := validateDatabaseSettings(base); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{name: "unsupported driver", change: func(v map[string]any) { v["db.driver"] = "oracle" }},
		{name: "port outside range", change: func(v map[string]any) { v["db.port"] = int64(65536) }},
		{name: "unsupported ssl mode", change: func(v map[string]any) { v["db.sslmode"] = "allow" }},
		{name: "control character", change: func(v map[string]any) { v["db.host"] = "db\n.example" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := completeDatabaseSettings(nil, base)
			test.change(values)
			if err := validateDatabaseSettings(values); err == nil {
				t.Fatal("invalid settings were accepted")
			}
		})
	}
}

func TestDatabaseStringDoesNotCoerceOtherValues(t *testing.T) {
	if got := databaseString(12); got != "" {
		t.Fatalf("databaseString(12) = %q, want empty", got)
	}
}
